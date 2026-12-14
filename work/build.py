#!/usr/bin/env python3
"""Build a hardened ZenWiFi BQ16 Pro firmware.

Removes/disables ASUS cloud, remote-control and Trend Micro features and
restricts router management to the LAN. Starts from the pristine .pkgtb every
time, so it is safe to re-run.

Usage: python3 build.py [original.pkgtb]
"""
import glob, hashlib, os, shutil, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
ROOT = os.path.join(BUILD, "root")
OVERLAY = os.path.join(HERE, "overlay")

# ---------------------------------------------------------------- changes ---
STUB = "#!/bin/sh\n# Disabled by ZenWiFi hardening\nexit 0\n"

STUBS = {
    # ASUS Router app remote access / Alexa / IFTTT / notifications
    "usr/sbin/aaews": STUB, "usr/sbin/mastiff": STUB, "usr/sbin/awsiot": STUB,
    "usr/sbin/nt_center": STUB, "usr/sbin/nt_monitor": STUB,
    # ASUS hotfix/health service, debug-log upload, feedback upload
    "usr/sbin/ahs": STUB, "usr/sbin/dblog": STUB, "sbin/sendfeedback": STUB,
    # AiCloud (WebDAV server) and cloud sync clients
    "usr/sbin/lighttpd": STUB, "usr/sbin/lighttpd-monitor": STUB,
    "usr/sbin/lighttpd-arpping": STUB, "usr/sbin/asuswebstorage": STUB,
    "usr/sbin/dropbox_client": STUB, "usr/sbin/google_client": STUB,
    "usr/sbin/webdav_client": STUB, "usr/sbin/ftpclient": STUB,
    "usr/sbin/sambaclient": STUB, "usr/sbin/usbclient": STUB,
    # ASUS DDNS token refresh
    "sbin/update_asus_ddns_token": STUB,
    # Trend Micro engine, daemons and UI helpers
    "usr/sbin/dcd": STUB, "usr/sbin/wred": STUB, "usr/sbin/wred_set_conf": STUB,
    "usr/sbin/wred_set_wbl": STUB, "usr/sbin/tdts_rule_agent": STUB,
    "usr/sbin/bwdpi_sqlite": STUB, "usr/sbin/AiProtectionMonitor": STUB,
    "usr/sbin/TrafficAnalyzer": STUB, "usr/sbin/WebHistory": STUB,
    "usr/sbin/shn_ctrl": STUB,
    "usr/sbin/sig_update.sh": "#!/bin/sh\n# Disabled by ZenWiFi hardening\n"
        "nvram set sig_state_flag=0\nnvram set sig_state_error=1\n"
        "nvram set sig_state_update=1\nexit 0\n",
    "usr/sbin/sig_upgrade.sh": "#!/bin/sh\n# Disabled by ZenWiFi hardening\n"
        "nvram set sig_state_upgrade=1\nexit 0\n",
    # ASUS firmware check / auto-upgrade (would also overwrite this firmware)
    "usr/sbin/webs_update.sh": "#!/bin/sh\n# Disabled by ZenWiFi hardening\n"
        "nvram set webs_state_flag=0\nnvram set webs_state_error=1\n"
        "nvram set webs_state_update=1\nexit 0\n",
    "sbin/firmware_check_update": "#!/bin/sh\n# Disabled by ZenWiFi hardening\n"
        "nvram set webs_state_flag=0\nnvram set webs_state_error=1\n"
        "nvram set webs_state_update=1\nexit 0\n",
    "usr/sbin/webs_upgrade.sh": "#!/bin/sh\n# Disabled by ZenWiFi hardening\n"
        "nvram set webs_state_error=1\nnvram set webs_state_upgrade=1\nexit 0\n",
    "sbin/firmware_webs_update": "#!/bin/sh\n# Disabled by ZenWiFi hardening\n"
        "nvram set webs_state_error=1\nnvram set webs_state_upgrade=1\nexit 0\n",
    "usr/sbin/webs_note.sh": STUB,
    # ASUS Security Daemon: downloads and dlopen()s updatable native code
    # (/jffs/asd/libasd.so) and reports device identity. rc's watchdog stops
    # restarting it once nvram no_asd=1 (set by zw_harden.sh).
    "usr/bin/asd": STUB,
    # USB application framework (Download Master etc.): runs init scripts
    # from any USB stick as root, points /opt (first in PATH) at the stick,
    # and installs packages over plain HTTP without integrity checks.
    "rom/.asusrouter": STUB,
    "usr/sbin/app_init_run.sh": STUB, "usr/sbin/app_base_link.sh": STUB,
    "usr/sbin/app_install.sh": STUB, "usr/sbin/app_update.sh": STUB,
    "usr/sbin/app_upgrade.sh": STUB, "usr/sbin/app_base_packages.sh": STUB,
    "usr/sbin/app_base_library.sh": STUB, "usr/sbin/app_switch.sh": STUB,
    # USB Application features: Samba (smbd/nmbd symlink here) + WS-Discovery,
    # FTP (AiDisk), DLNA / iTunes media servers, printer server, Time Machine,
    # 3G/4G USB modem tools. Also switched off in nvram by zw_harden.sh.
    "usr/sbin/samba_multicall": STUB, "usr/sbin/wsdd2": STUB,
    "usr/sbin/vsftpd": STUB,
    "usr/sbin/minidlna": STUB, "usr/sbin/mt-daapd": STUB,
    "usr/sbin/u2ec": STUB, "usr/sbin/lpd": STUB,
    "usr/sbin/afpd": STUB, "usr/sbin/cnid_metad": STUB, "usr/sbin/cnid_dbd": STUB,
    "usr/sbin/usb_modeswitch": STUB, "bin/comgt": STUB, "usr/sbin/uqmi": STUB,
}

# Trend Micro kernel modules, signatures and keys
DELETE = ["usr/bwdpi/tdts.ko", "usr/bwdpi/tdts_udb.ko", "usr/bwdpi/tdts_udbfw.ko",
          "usr/bwdpi/rule.trf", "usr/bwdpi/key.enc", "usr/bwdpi/model.enc",
          "usr/bwdpi/shn.pem", "usr/bwdpi/ntdasus2014.cert"]

SYMLINKS = {"usr/sbin/zw/crond": "/bin/busybox"}

# Same-length hostname replacements in rc (.invalid never resolves, RFC 2606)
RC_PATCHES = [
    (b"router.uu.163.com", b"localhost.invalid"),            # UU plugin download+exec
    (b"dlcdnets.asus.com", b"localhost.invalid"),            # firmware live update
    (b"routerfeedback.asus.com", b"xrouterfeedback.invalid"),  # feedback upload
    (b"ns1.asuscomm.com", b"asuscomm.invalid"),              # ASUS DDNS
    (b"ns1.asuscomm.cn", b"asuscom.invalid"),                # ASUS DDNS (CN)
    (b"sh /tmp/mnt/sda1/auto_test.sh\0",                      # USB autorun script
     b"true" + b"\0" * (len(b"sh /tmp/mnt/sda1/auto_test.sh\0") - 4)),
    # Default environment for every process rc starts: system dirs before /opt
    # so nothing on a USB stick can shadow iptables-restore, sh tools, etc.
    (b"PATH=/opt/usr/bin:/opt/bin:/opt/usr/sbin:/opt/sbin:/usr/bin:/bin:/usr/sbin:/sbin",
     b"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/usr/bin:/opt/bin:/opt/usr/sbin:/opt/sbin"),
]

# Text patches to web UI files: (file, old, new); old must occur exactly once.
WWW_PATCHES = [
    # SSH from WAN is blocked by zw_fw.sh and reset by zw_harden.sh: drop the option
    ("www/Advanced_System_Content.asp",
     '<option value="1" <% nvram_match("sshd_enable", "1", "selected"); %>>LAN & WAN</option>\n',
     ''),
    # Telnet is forced off by zw_harden.sh: hide its Yes/No row
    ("www/Advanced_System_Content.asp",
     '<tr>\n<th width="40%">\n<div>\n<#2245#>',
     '<tr style="display:none">\n<th width="40%">\n<div>\n<#2245#>'),
    # Firmware page: hide "Security Upgrade" (asd, stubbed) and the online
    # "Check" update controls (firmware_check_update is stubbed). CSS so it
    # also covers the AiMesh layout the page builds in JavaScript.
    ("www/Advanced_FirmwareUpgrade_Content.asp",
     '</head>',
     '<style>#secur_stab_setting,#update_div,#check_beta_div,#linkpage_div,'
     '#amas_update,.checkNewFW{display:none !important}</style>\n</head>'),
    # USB Application menu (AiDisk, Samba, FTP, media server, printer, 3G/4G,
    # Time Machine): all disabled, so always hide the menu. rc_support "usbX"
    # is left alone because rc and the AiMesh cfg_* daemons also read it.
    ("www/require/modules/menuTree.js",
     'if(!usb_support){\nretArray.push("menu_APP");',
     'if(1){\nretArray.push("menu_APP");'),
]

# Instruction patches in rc (ARM32). Each pattern must occur exactly once.
NOP = bytes.fromhex("0000a0e1")  # mov r0, r0
RC_CODE_PATCHES = [
    # Watchdog: "if (!pids("awsiot")) restart awsiot" runs every tick with no
    # nvram gate; with awsiot stubbed it would respawn forever. NOP the call
    # (bl at 0x9a2a8; next insn reloads r0, so the return value is unused).
    (bytes.fromhex("0000001a8541ffebdbe9ffebd0019fe5"),
     bytes.fromhex("0000001a8541ffeb") + NOP + bytes.fromhex("d0019fe5")),
]


# ------------------------------------------------------------------ FDT -----
def fdt_props(blob):
    """Yield (path, name, value_offset, length) for every property."""
    _, tot, so, ss, _, _, _, _, szs, szt = struct.unpack(">10I", blob[:40])
    strs = blob[ss:ss + szs]
    p, path = so, []
    while True:
        tag = struct.unpack(">I", blob[p:p + 4])[0]; p += 4
        if tag == 1:
            e = blob.index(b"\0", p); path.append(blob[p:e].decode()); p = (e + 4) & ~3
        elif tag == 2:
            path.pop()
        elif tag == 3:
            ln, no = struct.unpack(">II", blob[p:p + 8])
            name = strs[no:strs.index(b"\0", no)].decode()
            yield "/".join(path), name, p + 8, ln
            p = (p + 8 + ln + 3) & ~3
        elif tag == 9:
            return


def run(*cmd):
    subprocess.run(cmd, check=True)


def perm_bits(s):
    """'-rwsr-xr-x' -> 0o4755"""
    m = 0
    for i, (r, w, x) in enumerate(((1, 2, 3), (4, 5, 6), (7, 8, 9))):
        sh = 6 - 3 * i
        m |= (s[r] == "r") << (sh + 2) | (s[w] == "w") << (sh + 1) | (s[x] in "xst") << sh
    m |= (s[3] in "sS") << 11 | (s[6] in "sS") << 10 | (s[9] in "tT") << 9
    return m


def original_modes(sqsh):
    """Map relative path -> mode for non-symlink entries of a squashfs image.
    Needed because unsquashfs run as non-root drops setuid/setgid bits."""
    out = subprocess.run(["unsquashfs", "-lln", sqsh], check=True,
                         capture_output=True, text=True).stdout
    modes = {}
    for line in out.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or parts[0][0] in "lcbps" or not parts[5].startswith("squashfs-root"):
            continue
        rel = parts[5][len("squashfs-root"):].lstrip("/")
        modes[rel] = perm_bits(parts[0])
    return modes


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else next(
        f for f in sorted(glob.glob(os.path.join(HERE, "..", "*.pkgtb")))
        if "hardened" not in f)
    data = bytearray(open(src, "rb").read())
    hdr_size = struct.unpack(">I", data[4:8])[0]
    props = {(pa, n): (o, l) for pa, n, o, l in fdt_props(data)}
    rf = "/images/nand_squashfs"
    bf = "/images/bootfs_6813_a0+"
    base = (hdr_size + 3) & ~3

    def u32(key):
        o, _ = props[key]; return struct.unpack(">I", data[o:o + 4])[0]

    boot_size = u32((bf, "data-size"))
    rf_off, rf_size = u32((rf, "data-offset")), u32((rf, "data-size"))
    bootfs = bytes(data[base:base + boot_size])
    rootfs = bytes(data[base + rf_off:base + rf_off + rf_size])
    o, _ = props[(rf + "/hash-1", "value")]
    assert hashlib.sha256(rootfs).digest() == bytes(data[o:o + 32]), "source rootfs hash mismatch"
    assert len(data) == base + rf_off + rf_size, "unexpected trailing data"

    # -- unpack
    shutil.rmtree(BUILD, ignore_errors=True); os.makedirs(BUILD)
    orig = os.path.join(BUILD, "rootfs.orig.sqsh")
    open(orig, "wb").write(rootfs)
    run("unsquashfs", "-q", "-n", "-d", ROOT, orig)
    modes = original_modes(orig)
    for rel, mode in modes.items():
        p = os.path.join(ROOT, rel)
        if not os.path.islink(p):
            os.chmod(p, mode)

    # -- modify
    for rel, body in STUBS.items():
        p = os.path.join(ROOT, rel)
        assert os.path.lexists(p), f"missing {rel}"
        os.remove(p)
        open(p, "w").write(body)
        os.chmod(p, modes.get(rel, 0o755) | 0o500)
    for rel in DELETE:
        os.remove(os.path.join(ROOT, rel))
    for dirpath, _, files in os.walk(OVERLAY):
        for f in files:
            s = os.path.join(dirpath, f)
            d = os.path.join(ROOT, os.path.relpath(s, OVERLAY))
            os.makedirs(os.path.dirname(d), exist_ok=True)
            if os.path.lexists(d):
                os.remove(d)
            shutil.copy(s, d); os.chmod(d, 0o755)
    for rel, target in SYMLINKS.items():
        p = os.path.join(ROOT, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(target, p)
    for dirpath, dirs, _ in os.walk(ROOT):
        for dn in dirs:
            rel = os.path.relpath(os.path.join(dirpath, dn), ROOT)
            if rel not in modes and not os.path.islink(os.path.join(ROOT, rel)):
                os.chmod(os.path.join(ROOT, rel), 0o755)

    for rel, old, new in WWW_PATCHES:
        p = os.path.join(ROOT, rel)
        txt = open(p, "rb").read()
        assert txt.count(old.encode()) == 1, f"{rel}: {old}"
        open(p, "wb").write(txt.replace(old.encode(), new.encode()))

    rc_path = os.path.join(ROOT, "sbin/rc")
    rc_mode = os.stat(rc_path).st_mode & 0o7777
    rc = open(rc_path, "rb").read()
    for old, new in RC_PATCHES:
        assert len(old) == len(new) and rc.count(old) >= 1, old
        rc = rc.replace(old, new)
    for old, new in RC_CODE_PATCHES:
        assert len(old) == len(new) and rc.count(old) == 1, old.hex()
        rc = rc.replace(old, new)
    os.chmod(rc_path, 0o700)
    open(rc_path, "wb").write(rc)
    os.chmod(rc_path, rc_mode)

    # -- repack (match original: xz, 128K blocks, all files root-owned)
    new_sqsh = os.path.join(BUILD, "rootfs.new.sqsh")
    run("mksquashfs", ROOT, new_sqsh, "-comp", "xz", "-b", "131072",
        "-all-root", "-no-xattrs", "-noappend", "-quiet")
    newrf = open(new_sqsh, "rb").read()

    # -- reassemble pkgtb: patch rootfs size + sha256 in the outer FIT header
    hdr = bytearray(data[:base])
    o, _ = props[(rf, "data-size")]; hdr[o:o + 4] = struct.pack(">I", len(newrf))
    o, _ = props[(rf + "/hash-1", "value")]; hdr[o:o + 32] = hashlib.sha256(newrf).digest()
    out = bytes(hdr) + bootfs + newrf

    name = os.path.basename(src).replace(".pkgtb", "_hardened.pkgtb")
    dst = os.path.join(os.path.dirname(os.path.abspath(src)), name)
    open(dst, "wb").write(out)

    # -- verify
    chk = {(pa, n): (o, l) for pa, n, o, l in fdt_props(out)}
    for img, blob in ((bf, bootfs), (rf, newrf)):
        o, _ = chk[(img + "/hash-1", "value")]
        assert out[o:o + 32] == hashlib.sha256(blob).digest()
    assert out[base + rf_off:base + rf_off + len(newrf)] == newrf
    assert out[base:base + boot_size] == bootfs
    new_modes = original_modes(new_sqsh)
    touched = set(STUBS) | set(DELETE) | {
        os.path.relpath(os.path.join(dp, f), OVERLAY)
        for dp, _, fs in os.walk(OVERLAY) for f in fs}
    bad = [r for r, m in modes.items() if r not in touched and new_modes.get(r) != m]
    assert not bad, f"mode/presence changed unexpectedly: {bad[:10]}"
    print(f"OK: {dst}\n  rootfs {rf_size:#x} -> {len(newrf):#x} bytes, "
          f"sha256 {hashlib.sha256(newrf).hexdigest()}")


if __name__ == "__main__":
    main()
