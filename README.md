# ZenWiFi BQ16 Pro – Hardened Firmware: Summary of Changes

| | |
|---|---|
| Source image | `ZenWiFi_BQ16_Pro_3.0.0.6_102_39442-g818c303_1641-gb3952_BB0B_nand_squashfs.pkgtb` (never modified) |
| Output image | `ZenWiFi_BQ16_Pro_3.0.0.6_102_39442-g818c303_1641-gb3952_BB0B_nand_squashfs_hardened.pkgtb` |
| Build | `python3 work/build.py` (always starts again from the original image, so you can run it again) |
| Tests | 66/66 end-to-end checks passed. The scripts ran on the firmware's own ARM busybox under qemu, against a mock network and the PC's iptables. After the TAP-VPN fix: 41/41 firewall checks (LAN, TAP-VPN and WAN clients over IPv4/IPv6, against the PC's ebtables-nft). After the faster `zw_harden.sh`: 7/7 checks with identical results to the previous version (all wrong, all correct, empty nvram, mixed, values containing spaces/`=`, duplicate keys). |

## Goals

1. Remove ASUS cloud features.
2. Remove all remote-control features.
3. Remove Trend Micro features.
4. Make the web admin page reachable only from the local network.
5. Fix the security issues found in the review.
6. Apply the performance optimizations.

---

## 1. ASUS cloud and remote control

| Component | Action |
|---|---|
| ASUS Router app remote access, Alexa, IFTTT (`aaews`, `mastiff`, `awsiot`) | Replaced with a no-op stub. `aae_disable_force=1`, `aae_enable=0` |
| Notification center (`nt_center`, `nt_monitor`) | Stubbed |
| ASUS hotfix/health service (`ahs`), debug-log upload (`dblog`), feedback upload (`sendfeedback`) | Stubbed. `dblog_enable=0` |
| AiCloud / WebDAV (`lighttpd`, `lighttpd-monitor`, `lighttpd-arpping`) | Stubbed. `enable_webdav=0`, `webdav_aidisk=0`, `webdav_proxy=0` |
| Cloud sync (`asuswebstorage`, `dropbox_client`, `google_client`, `webdav_client`, `ftpclient`, `sambaclient`, `usbclient`) | Stubbed. `enable_cloudsync=0` |
| ASUS DDNS (asuscomm.com) and its token refresh | `update_asus_ddns_token` stubbed. DDNS is switched off only when the provider is ASUS; other DDNS providers still work |
| Firmware auto-check and auto-upgrade (`webs_update.sh`, `webs_upgrade.sh`, `firmware_check_update`, `firmware_webs_update`, `webs_note.sh`) | Stubbed so they report "no update", which stops ASUS overwriting this firmware. `webs_update_enable=0` |
| ASUS Security Daemon (`asd`) | Stubbed. `no_asd=1`, `asd_en=0`. The code it had already downloaded is deleted from `/jffs/asd`, `/jffs/.asdbk` and `/jffs/asd_json` |
| USB Application features: Samba (`samba_multicall`, which `smbd`/`nmbd` link to, plus `wsdd2`), FTP (`vsftpd`), DLNA and iTunes media servers (`minidlna`, `mt-daapd`), printer server (`u2ec`, `lpd`), Time Machine (`afpd`, `cnid_metad`, `cnid_dbd`), 3G/4G USB modem (`usb_modeswitch`, `comgt`, `uqmi`) | Stubbed. `enable_samba=0`, `smbd_enable=0`, `enable_ftp=0`, `dms_enable=0`, `daapd_enable=0`, `usb_printer=0`, `timemachine_enable=0`, `modem_enable=0`. The USB Application menu is hidden |

**Hostnames in `/sbin/rc`** (each replaced with an unresolvable name of the same length):

| Original | Replacement | Used for |
|---|---|---|
| `router.uu.163.com` | `localhost.invalid` | UU game-booster plugin download |
| `dlcdnets.asus.com` | `localhost.invalid` | Firmware live update |
| `routerfeedback.asus.com` | `xrouterfeedback.invalid` | Feedback upload |
| `ns1.asuscomm.com` | `asuscomm.invalid` | ASUS DDNS |
| `ns1.asuscomm.cn` | `asuscom.invalid` | ASUS DDNS (China) |

## 2. Trend Micro

- **Daemons and helpers stubbed:**
  - `dcd`, `wred`, `wred_set_conf`, `wred_set_wbl`, `tdts_rule_agent`, `bwdpi_sqlite`, `AiProtectionMonitor`, `TrafficAnalyzer`, `WebHistory`, `shn_ctrl`.
  - `sig_update.sh` and `sig_upgrade.sh` now just report "no update".
- **Deleted from `/usr/bwdpi/`:**
  - Kernel modules: `tdts.ko`, `tdts_udb.ko`, `tdts_udbfw.ko`.
  - Signatures and keys: `rule.trf`, `key.enc`, `model.enc`, `shn.pem`, `ntdasus2014.cert`.
- **Settings turned off:**
  - `TM_EULA` and the AiProtection settings (`wrs_*`).
  - `bwdpi_db_enable`, `apps_analysis`, `bwdpi_wh_enable`.
  - Adaptive QoS is switched off, but only when it was the active QoS type.

## 3. Web UI cleanup

The capability flags in `rc_support` that make the UI show the removed features are stripped:

- **Trend Micro:** bwdpi, dpi_*, traffic_analyzer, adaptive_qos, webs/apps filters.
- **Cloud and remote:** cloudsync, aicloudipk, webdav, ifttt, alexa, Instant_Guard, account_binding, nt_center.
- **Game accelerators:** uu_accel, wtfast, tencent_qmacc.
- **Upload and update:** frs_feedback, dblog, afwupg, betaupg, letsencrypt.
- **USB apps:** appnet, appbase.

`noasusddns` and `nocloudsync` are added.

The **LAN & WAN** choice is removed from the *Enable SSH* drop-down on *Administration > System* (`Advanced_System_Content.asp`); only *No* and *LAN only* remain.

Also hidden:

- the *Enable Telnet* row on *Administration > System*;
- on *Administration > Firmware Upgrade*: the **Security Upgrade** switch (`asd`), and the online **Check** update button with its beta checkbox, ASUS help link and AiMesh *Upgrade* button. Manual firmware upload still works.

The firmware page is hidden with an injected CSS rule, because the page builds a different layout in JavaScript for AiMesh routers.

## 4. Management only from the local network

- `misc_http_x=0`, so web admin from the internet is off. If SSH was set to "LAN + WAN", it is changed to LAN only.
- **Firewall guard (`zw_fw.sh`)** for IPv4 and IPv6:
  - **Ports covered:** 21, 22, 23, 80, 443 and 8443, plus any custom HTTP, HTTPS, SSH, FTP or WebDAV ports set in nvram. Only numeric values are accepted.
  - **Allowed:** traffic arriving on loopback or on the main LAN bridge (`lan_ifname`, normally `br0`).
  - **Dropped:** everything else, including WAN, guest/IoT networks and VPN-server clients. In router mode, WAN interfaces are dropped explicitly first, which also covers bridged WAN setups.
  - **OpenVPN server in TAP (bridged) mode:** the `tapNN` interface joins `br0`, so its clients would otherwise look like LAN traffic. The kernel has no `physdev` match, so the guard also blocks them at the bridge layer:
    - an ebtables chain `ZW_TAP` (policy RETURN, in the filter table) drops TCP to every admin port, for IPv4 and IPv6;
    - it is jumped to from the top of the bridge `INPUT` chain with `-i tap+`;
    - VPN clients keep DHCP, DNS and all other services.
    - The chain is rebuilt only when it differs from the last applied state (`/tmp/.zw_eb`). New rules are added before old ones are removed, so there is no gap. `rc` never flushes the ebtables filter table.
- **How it stays applied:**
  - `iptables-restore` and `ip6tables-restore` are wrapped. After `rc` rebuilds the firewall, the wrapper puts the guard back.
  - The `crond` wrapper applies all settings and the guard at boot.
  - A cron job runs every 10 minutes as a safety net, in case a setting is turned back on from the UI, the app or a config restore.

## 5. Security review fixes

| Issue | Fix |
|---|---|
| USB "asusware" apps run init scripts from any USB stick as root. `/opt` (on the stick) came first in `rc`'s PATH | The app framework is stubbed (`/rom/.asusrouter`, `app_*.sh`). The PATH in `rc` is reordered so system directories come before `/opt` |
| App packages were downloaded over plain HTTP with no integrity check | Removed together with the app framework |
| USB autorun `sh /tmp/mnt/sda1/auto_test.sh` in `rc` | Replaced with `true` |
| FTP reachable from the WAN | `ftp_wanac=0`; the FTP ports are also covered by the guard |
| Guest networks could reach the admin page (the old rule matched every `br+` bridge) | The guard now allows only the exact main LAN bridge |
| Telnet (root login in cleartext) | `telnetd_enable=0` and the option is hidden; port 23 is also covered by the guard |
| `asd` downloads native code, loads it and runs it | Stubbed and disabled; its files on `/jffs` are deleted; its UI switch is hidden |
| UPnP/NAT-PMP lets LAN devices open inbound ports | Not enforced: UPnP stays under user control (ASUS default / your setting) |
| OpenVPN server clients in TAP (bridged) mode reached the admin page and SSH, because `tapNN` is a port of `br0` | ebtables `ZW_TAP` chain drops admin-port TCP from `tap+` at the bridge layer (section 4) |
| Hook scripts used the inherited PATH | Every wrapper and script sets a fixed `PATH=/bin:/usr/bin:/sbin:/usr/sbin` |

## 6. Performance fixes

| Issue | Fix |
|---|---|
| `rc`'s watchdog restarted `awsiot` on every check without looking at any setting. With `awsiot` stubbed, it would restart forever | That single call is replaced with a no-op (`mov r0,r0`) at address `0x9a2a8` in `/sbin/rc`. Checked in a disassembler |
| About 10 separate rules at the top of INPUT were checked for every packet sent to the router | One `multiport` rule (15 ports per rule) sends only admin-port traffic to `ZW_MGMT_CHK`. Other packets go through a single rule check |
| About 40 separate `iptables` calls per reload, with a moment where the guard was open after the chain was flushed | Everything is applied in one `iptables-restore --noflush` call per IP version, so the guard is never open |
| The cron job and every firewall reload rebuilt the rules even when nothing had changed | The script compares the live rules first and exits if they already match |
| `zw_harden.sh` ran about 31 separate `nvram get` calls on each run (at boot, on every firewall reload and every 10 minutes) | One `nvram show` pass parsed by awk. When nothing needs changing, a run makes 2 nvram calls (`show` and `get rc_support`). If `show` fails, the script falls back to one `get` per key. A key that appears twice in the dump (a multi-line value can contain a `key=...` line) is re-checked with `nvram get` |

---

## Files

**Added (overlay)**

- `/usr/sbin/zw_harden.sh`: applies the settings (only commits nvram when a value changed), cleans up the UI flags, deletes the `asd` files and installs the cron job.
- `/usr/sbin/zw_fw.sh`: the LAN-only management firewall (iptables/ip6tables, plus the ebtables `ZW_TAP` chain for bridged VPN clients).
- `/usr/sbin/iptables-restore` and `/usr/sbin/ip6tables-restore`: wrappers that re-apply the guard.
- `/usr/sbin/crond`: wrapper that runs the hardening at boot, then starts the real `crond`.
- `/usr/sbin/zw/crond`: symlink to busybox, so the process is still named `crond`.

**Modified:** `/www/Advanced_System_Content.asp` (SSH "LAN & WAN" option removed, Telnet row hidden), `/www/Advanced_FirmwareUpgrade_Content.asp` (Security Upgrade and Check update hidden), `/www/require/modules/menuTree.js` (USB Application menu always hidden) and `/sbin/rc` (only same-length string and instruction patches; nothing is moved).

**Stubbed:** 59 programs (listed above), each replaced with a script that just exits.

**Deleted:** 8 Trend Micro files in `/usr/bwdpi/`.

## Image integrity

- Only the root filesystem is changed. The boot image (kernel and device tree) is identical to the original, byte for byte.
- The rootfs size and SHA-256 in the image header are updated, and the build checks both.
- File permissions match the original, including the setuid bit on busybox. The build checks that every untouched file keeps its original mode.

## Deliberately kept

- Local device discovery: `infosvr` and `asusdiscovery`.
- AiMesh.
- Third-party DDNS providers.
- VPN server and client.
- Ookla speed test.
- The networkmap device-type database download.

## Behaviour changes to expect

- VPN-server clients (TUN and TAP modes) and guest/IoT networks can't open the admin page. Use the main LAN or connect over SSH from the LAN.
- USB apps such as Download Master are no longer available.
- USB file sharing (Samba, FTP), media servers, the printer server, Time Machine and USB 3G/4G modems are off, and the USB Application menu is hidden. A USB drive is still mounted but nothing shares it.
- Telnet is off and its option is hidden; use SSH from the LAN.
- UPnP is not touched; manage it in the web UI (WAN > Internet Connection).
- The firmware no longer updates itself. Install newer ASUS firmware manually, then run `build.py` on it again.
- Recovery: flashing the original ASUS `.pkgtb` restores stock behaviour.
- `zw_harden.sh` limitation: if one of its keys is completely **unset** and a multi-line value of another key contains a line with that key's desired value, the key is left unset. This can't happen on a real router, because all these keys have firmware defaults.
- The firewall tests ran against the PC's iptables and ebtables (nftables versions), not the router's older ones. The router's ebtables supports every option used; this was checked against its help strings, but the binary couldn't be run against the PC kernel. The guard's on-device behaviour isn't confirmed until you flash it. To check after flashing: `ebtables -L INPUT` should show `-i tap+ -j ZW_TAP` first, and `ebtables -L ZW_TAP` should show two DROP rules per admin port.
