#!/usr/bin/env python3
"""
audit_rootfs.py - show exactly what a repack changed compared with the official Armbian image.

  audit_rootfs.py --official <official rootfs dir> --new <repacked rootfs dir> \
                  [--new-boot <repacked BOOT partition dir>] --out <report dir>

It never executes anything from the images. It only reads, hashes and diffs.
Output (in --out): report.md plus the raw lists it summarises.
"""
import argparse, collections, difflib, glob, hashlib, os, re, stat, sys

SKIP_TOP = {"proc", "sys", "dev", "run", "tmp", "lost+found", "boot"}   # /boot is audited separately
LIST_CAP = 150                                                          # lines per section in report.md

RISK = [
    ("accounts / auth", r"^/etc/(passwd|shadow|group|gshadow|sudoers(\.d/.*)?|pam\.d/.*|security/.*|login\.defs)$"),
    ("ssh", r"^/etc/ssh/.*|^/(root|home/[^/]+)/\.ssh/.*"),
    ("autostart / boot hooks", r"^/etc/(rc\.local|rc[0-9S]\.d/.*|init\.d/.*|cron.*|crontab|anacrontab|profile|profile\.d/.*|bash\.bashrc|environment|ld\.so\.preload|ld\.so\.conf(\.d/.*)?|custom_service/.*|xdg/autostart/.*)$"
                         r"|^/var/spool/cron/.*|^/etc/systemd/.*|^/usr/lib/systemd/(system|user)/.*|^/(root|home/[^/]+)/\.(bashrc|profile|bash_profile)$"),
    ("apt / package trust", r"^/etc/apt/.*|^/usr/share/keyrings/.*|^/etc/dpkg/.*|^/var/lib/dpkg/info/.*\.(pre|post)(inst|rm)$"),
    ("network / dns", r"^/etc/(hosts|resolv\.conf|netplan/.*|network/.*|NetworkManager/.*|hostname|nsswitch\.conf)$"),
    ("udev / modules / initramfs", r"^/etc/(udev|modprobe\.d|modules-load\.d|initramfs-tools)/.*|^/usr/lib/(udev|modprobe\.d)/.*"),
    ("executables (sbin/bin)", r"^/usr/(local/)?(s?bin)/.*|^/(s?bin)/.*|^/usr/lib/armbian/.*|^/usr/share/(ophub|armbian)[^/]*/.*"),
]
RISK = [(n, re.compile(p)) for n, p in RISK]

SCAN_SKIP = re.compile(
    r"^/(usr/lib/firmware/|usr/share/(doc|man|locale|info|zoneinfo|icons|mime)/|var/(cache|log)/|usr/lib/modules/|usr/src/)"
    r"|^/var/lib/dpkg/info/(?!.*\.(pre|post)(inst|rm)$)"
    r"|\.(png|jpe?g|gif|gz|xz|zst|bz2|so(\..*)?|ko|a|o|mo|po|pyc|bin|dtb|dtbo|hcd)$")
SUSPICIOUS = re.compile(
    r"(\b(curl|wget|nc|ncat|netcat|socat|telnet|tftp)\b|/dev/tcp/|base64\s+(-d|--decode)|\beval\b|\bbash\s+-c\b|\bsh\s+-c\b"
    r"|python3?\s+-c|\|\s*(ba)?sh\b|chmod\s+[0-9]*\+?s|authorized_keys|ssh-(rsa|ed25519)|crontab|NOPASSWD|useradd|chpasswd"
    r"|\bpasswd\b|iptables|\bnft\b|insmod|systemctl\s+(enable|mask)|dd\s+if=|mkfs|pip3?\s+install|apt(-get)?\s+(install|update))")
URL = re.compile(r"https?://[^\s\"'<>)\]\\]+")
ETC_DIFF = re.compile(r"^/(etc|usr/sbin|usr/bin|usr/lib/armbian|usr/lib/systemd)/")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk(root):
    out = {}

    def rec(d, rel):
        try:
            entries = list(os.scandir(d))
        except OSError:
            return
        for e in entries:
            if rel == "" and e.name in SKIP_TOP:
                continue
            r = rel + "/" + e.name
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            m = st.st_mode
            ent = {"mode": stat.S_IMODE(m), "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size, "link": None, "sha": None}
            if stat.S_ISLNK(m):
                ent["t"] = "l"
                ent["link"] = os.readlink(e.path)
            elif stat.S_ISDIR(m):
                ent["t"] = "d"
            elif stat.S_ISREG(m):
                ent["t"] = "f"
                try:
                    ent["sha"] = sha256(e.path)
                except OSError:
                    ent["sha"] = "unreadable"
            else:
                ent["t"] = "o"
            out[r] = ent
            if ent["t"] == "d":
                rec(e.path, r)
    rec(root, "")
    return out


def is_text(path, limit=512 * 1024):
    try:
        if os.path.getsize(path) > limit:
            return False
        with open(path, "rb") as f:
            return b"\0" not in f.read(8192)
    except OSError:
        return False


def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def read_text(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def read_shadow(root):
    d = {}
    for line in read_text(os.path.join(root, "etc/shadow")).splitlines():
        f = line.split(":")
        if len(f) >= 2:
            d[f[0]] = f[1]
    return d


def pw_state(h):
    if h is None:
        return "absent"
    if h == "":
        return "EMPTY (login without password!)"
    if h[0] in "!*":
        return "locked"
    return "set"


def passwd_users(root):
    d = {}
    for line in read_text(os.path.join(root, "etc/passwd")).splitlines():
        f = line.split(":")
        if len(f) >= 7:
            d[f[0]] = (f[2], f[6])
    return d


def cap(lines, n=LIST_CAP):
    lines = list(lines)
    if len(lines) <= n:
        return lines
    return lines[:n] + [f"... ({len(lines) - n} more, see the raw file)"]


def write(out, name, lines):
    with open(os.path.join(out, name), "w") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--official", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--new-boot")
    ap.add_argument("--official-boot")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    off_boot = a.official_boot or os.path.join(a.official, "boot")

    print("[1/5] hashing official rootfs ...", file=sys.stderr)
    off = walk(a.official)
    print("[2/5] hashing repacked rootfs ...", file=sys.stderr)
    new = walk(a.new)

    added = sorted(p for p in new if p not in off)
    removed = sorted(p for p in off if p not in new)
    modified, meta = [], []
    for p in sorted(set(off) & set(new)):
        o, n = off[p], new[p]
        if o["t"] != n["t"] or o["sha"] != n["sha"] or o["link"] != n["link"]:
            modified.append(p)
        elif (o["mode"], o["uid"], o["gid"]) != (n["mode"], n["uid"], n["gid"]):
            meta.append(p)
    # directories only differing by being new are noise for the "added" list of files
    added_files = [p for p in added if new[p]["t"] != "d"]
    changed = [("A", p) for p in added_files] + [("M", p) for p in modified if new[p]["t"] != "d"]

    write(a.out, "added.txt", [f"{new[p]['t']} {oct(new[p]['mode'])[2:]:>5} {new[p]['sha'] or ''} {p}" for p in added_files])
    write(a.out, "removed.txt", [f"{off[p]['t']} {p}" for p in removed])
    write(a.out, "modified.txt", [f"{new[p]['t']} {off[p]['sha'] or off[p]['link'] or ''} -> {new[p]['sha'] or new[p]['link'] or ''} {p}" for p in modified if new[p]["t"] != "d"])
    write(a.out, "meta_only.txt", [f"{oct(off[p]['mode'])[2:]}->{oct(new[p]['mode'])[2:]} {off[p]['uid']}:{off[p]['gid']}->{new[p]['uid']}:{new[p]['gid']} {p}" for p in meta])

    print("[3/5] scanning changed files ...", file=sys.stderr)
    risk_hits = collections.defaultdict(list)
    for st, p in changed:
        for name, rx in RISK:
            if rx.search(p):
                risk_hits[name].append(f"{st} {p}")
                break

    setuid = [f"{st} {oct(new[p]['mode'])[2:]} {p}" for st, p in changed if new[p]["t"] == "f" and new[p]["mode"] & 0o6000]
    elfs, scan_lines, url_pairs = [], [], set()
    for st, p in changed:
        if new[p]["t"] != "f":
            continue
        real = os.path.join(a.new, p.lstrip("/"))
        if p.startswith("/usr/lib/firmware/") or p.startswith("/usr/lib/modules/"):
            continue
        if is_elf(real):
            elfs.append(f"{st} {new[p]['sha']} {p}")
            continue
        if SCAN_SKIP.search(p) or not is_text(real):
            continue
        for i, line in enumerate(read_text(real).splitlines(), 1):
            if SUSPICIOUS.search(line):
                scan_lines.append(f"{st} {p}:{i}: {line.strip()[:200]}")
            for u in URL.findall(line):
                url_pairs.add((u.rstrip(".,;"), p))
    write(a.out, "setuid_changed.txt", setuid)
    write(a.out, "elf_changed.txt", elfs)
    write(a.out, "scan_hits.txt", scan_lines)
    write(a.out, "urls.txt", [f"{u}  <- {p}" for u, p in sorted(url_pairs)])
    domains = collections.Counter(re.sub(r"^https?://([^/:]+).*", r"\1", u) for u, _ in url_pairs)

    # unified diffs of modified text files that matter
    diffs, total = [], 0
    for p in modified:
        if new[p]["t"] != "f" or off[p]["t"] != "f" or not ETC_DIFF.search(p):
            continue
        ro, rn = os.path.join(a.official, p.lstrip("/")), os.path.join(a.new, p.lstrip("/"))
        if not (is_text(ro, 200 * 1024) and is_text(rn, 200 * 1024)):
            continue
        if p == "/etc/shadow":
            continue                                        # never print password hashes
        d = list(difflib.unified_diff(read_text(ro).splitlines(), read_text(rn).splitlines(), f"official{p}", f"repacked{p}", lineterm=""))
        if d and total < 3000:
            diffs.extend(d + [""])
            total += len(d)
    write(a.out, "text_diffs.patch", diffs)

    fw = [p for p in added_files if p.startswith("/usr/lib/firmware/")]
    fw_mod = [p for p in modified if p.startswith("/usr/lib/firmware/") and new[p]["t"] == "f"]
    write(a.out, "firmware.sha256", [f"{new[p]['sha']}  {p}" for p in fw + fw_mod])
    fw_size = sum(new[p]["size"] for p in fw)

    # accounts
    so, sn = read_shadow(a.official), read_shadow(a.new)
    acct = []
    for u in sorted(set(so) | set(sn)):
        s_o, s_n = pw_state(so.get(u)), pw_state(sn.get(u))
        same = "same-hash" if so.get(u) is not None and so.get(u) == sn.get(u) else "DIFFERENT-or-new"
        if s_o != s_n or same != "same-hash" or s_n.startswith("EMPTY") or s_n == "set":
            acct.append(f"{u:<16} official={s_o:<9} repacked={s_n:<9} {same}")
    po, pn = passwd_users(a.official), passwd_users(a.new)
    new_users = [f"{u} uid={pn[u][0]} shell={pn[u][1]}" for u in sorted(pn) if u not in po]
    first_login_o = os.path.lexists(os.path.join(a.official, "root/.not_logged_in_yet"))
    first_login_n = os.path.lexists(os.path.join(a.new, "root/.not_logged_in_yet"))

    # kernel / boot integrity
    print("[4/5] checking kernel, initrd, dtb, modules ...", file=sys.stderr)
    kern = []
    boot_other = []
    verdict_kernel = None
    if a.new_boot:
        vm = sorted(glob.glob(off_boot + "/vmlinuz-*"))
        if not vm:
            kern.append("official /boot has no vmlinuz-* -> cannot compare the kernel")
        else:
            vmf = os.path.realpath(vm[-1])
            ver = os.path.basename(vm[-1])[len("vmlinuz-"):]
            h_off = sha256(vmf)
            ok = True
            for name in ("zImage", f"vmlinuz-{ver}"):
                pth = os.path.join(a.new_boot, name)
                if os.path.exists(pth):
                    same = sha256(pth) == h_off
                    ok &= same
                    kern.append(f"{'OK      ' if same else 'MISMATCH'} {name} == official vmlinuz-{ver}")
                else:
                    kern.append(f"MISSING  {name}")
                    ok = False
            ui = os.path.join(off_boot, f"uInitrd-{ver}")
            for name in ("uInitrd", f"uInitrd-{ver}"):
                pth = os.path.join(a.new_boot, name)
                if os.path.exists(ui) and os.path.exists(pth):
                    same = sha256(pth) == sha256(os.path.realpath(ui))
                    ok &= same
                    kern.append(f"{'OK      ' if same else 'MISMATCH'} {name} == official uInitrd-{ver}")
                elif os.path.exists(pth):
                    kern.append(f"NOTE     {name} present, official uInitrd-{ver} not found (regenerated with mkimage?)")
            od = [d for d in glob.glob(off_boot + "/dtb*/amlogic") if os.path.isdir(d)]
            nd = os.path.join(a.new_boot, "dtb/amlogic")
            if od and os.path.isdir(nd):
                same_n = diff_n = 0
                for f in sorted(os.listdir(nd)):
                    pf, of = os.path.join(nd, f), os.path.join(od[0], f)
                    if os.path.isfile(pf) and os.path.isfile(of):
                        if sha256(pf) == sha256(of): same_n += 1
                        else: diff_n += 1; kern.append(f"MISMATCH dtb/amlogic/{f} differs from official")
                ok &= diff_n == 0
                kern.append(f"{'OK      ' if diff_n == 0 else 'MISMATCH'} dtb/amlogic: {same_n} identical, {diff_n} different")
            mods = [p for p in added + modified + removed if p.startswith("/usr/lib/modules/") and not re.search(r"/(build|source)$", p)]
            kern.append(f"{'OK      ' if not mods else 'MISMATCH'} /usr/lib/modules: {len(mods)} differences vs official")
            ok &= not mods
            verdict_kernel = ok
        known = re.compile(r"^(zImage|vmlinuz-.*|uInitrd(-.*)?|config-.*|System\.map-.*|dtb/amlogic/.*)$")
        for dp, _, fs in os.walk(a.new_boot):
            for f in fs:
                rel = os.path.relpath(os.path.join(dp, f), a.new_boot)
                if not known.match(rel):
                    boot_other.append(f"{sha256(os.path.join(dp, f))}  {rel}")
        write(a.out, "bootfs_not_from_official.sha256", sorted(boot_other, key=lambda s: s.split("  ", 1)[1]))

    # ---- report ----
    print("[5/5] writing report ...", file=sys.stderr)
    R = ["# Repack audit report", "",
         f"- official rootfs files: {len(off)}, repacked rootfs files: {len(new)}",
         f"- added files: {len(added_files)}  |  removed: {len(removed)}  |  content/type changed: {len([p for p in modified if new[p]['t'] != 'd'])}  |  permission/owner only: {len(meta)}",
         f"- firmware blobs added under /usr/lib/firmware: {len(fw)} files, {fw_size/1048576:.1f} MiB", ""]
    R += ["## 1. Kernel / initrd / dtb / modules vs the official image", ""]
    if verdict_kernel is None:
        R += ["(--new-boot not given, skipped)"]
    else:
        R += [f"**{'ALL IDENTICAL to the official image' if verdict_kernel else 'DIFFERENCES FOUND - see below'}**", ""] + [f"- {k}" for k in kern]
    R += ["", "## 2. Boot-partition files that do NOT come from the official image", "",
          "These run before/while the kernel starts. Their provenance must be checked by hand (hash vs. upstream repo).", ""]
    R += [f"- `{l}`" for l in cap(boot_other)] or ["- none"]
    R += ["", "## 3. Accounts and passwords", "",
          f"- `/root/.not_logged_in_yet` (forces the first-login password change): official={'present' if first_login_o else 'absent'}, repacked={'present' if first_login_n else 'ABSENT'}", ""]
    R += [f"- {l}" for l in acct] or ["- no differences"]
    R += [f"- NEW account: {l}" for l in new_users]
    R += ["", "## 4. High-risk paths that were added/changed", ""]
    for name, _ in RISK:
        if risk_hits[name]:
            R += [f"### {name} ({len(risk_hits[name])})"] + [f"- {l}" for l in cap(risk_hits[name])] + [""]
    if not any(risk_hits.values()):
        R += ["- none"]
    R += ["## 5. New / changed setuid-setgid files", ""] + ([f"- {l}" for l in setuid] or ["- none"])
    R += ["", "## 6. New / changed ELF binaries (outside firmware and modules)", "", "Binaries cannot be read, only provenance-checked.", ""]
    R += [f"- {l}" for l in cap(elfs)] or ["- none"]
    R += ["", f"## 7. Suspicious-pattern hits in added/changed scripts ({len(scan_lines)} lines)", "",
          "Patterns: network fetch, eval, pipes to sh, ssh keys, cron, user/password changes ... A hit is a reason to READ the file, not proof of harm.", ""]
    R += [f"- {l}" for l in cap(scan_lines)] or ["- none"]
    R += ["", f"## 8. Hosts referenced by added/changed files ({len(domains)} domains)", ""]
    R += [f"- {d} ({c})" for d, c in domains.most_common(60)] or ["- none"]
    R += ["", "## 9. Files in this directory", "",
          "`added.txt` `removed.txt` `modified.txt` `meta_only.txt` `text_diffs.patch` (every changed config/script as a diff) "
          "`scan_hits.txt` `urls.txt` `elf_changed.txt` `setuid_changed.txt` `firmware.sha256` `bootfs_not_from_official.sha256`"]
    with open(os.path.join(a.out, "report.md"), "w") as f:
        f.write("\n".join(R) + "\n")
    print(f"done -> {a.out}/report.md", file=sys.stderr)


if __name__ == "__main__":
    main()
