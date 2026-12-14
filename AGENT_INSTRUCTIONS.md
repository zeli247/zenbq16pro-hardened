# Agent Instructions: Harden a New ZenWiFi Firmware Release

You are an AI coding agent. Your job is to apply the same hardening to a **new ASUS ZenWiFi firmware file** (`.pkgtb`) that was applied to `3.0.0.6_102_39442`. Read `CHANGES.md` in this folder first: it says what the hardening does and why.

The working implementation is in `work/`:

| File | Purpose |
|---|---|
| `work/build.py` | Reproducible build. Unpacks the image, applies the changes, repacks it and checks the result. |
| `work/overlay/usr/sbin/zw_harden.sh` | Applies the nvram settings (desired values in `WANT`, one `nvram show` pass parsed by awk), cleans the UI flags and installs the cron safety net. |
| `work/overlay/usr/sbin/zw_fw.sh` | LAN-only management firewall, applied atomically with multiport rules, plus an ebtables `ZW_TAP` chain that blocks bridged (TAP) OpenVPN clients. |
| `work/overlay/usr/sbin/{iptables-restore,ip6tables-restore,crond}` | Hook wrappers that re-apply the hardening. |

## Hard rules

1. **Never modify the original `.pkgtb`.** The build writes `*_hardened.pkgtb` next to it.
2. **Never flash the router yourself** and never tell the user a build is safe to flash unless every check below has passed.
3. **Only the rootfs may change.** The bootfs (kernel and device tree) must stay byte-identical; `build.py` checks this.
4. **Binary patches to `/sbin/rc` must be the same length.** Every instruction-patch pattern must match **exactly once**. Never relax these assertions to make a build pass; investigate instead.
5. Don't remove any feature listed under "Deliberately kept" in `CHANGES.md`.
6. If something can't be matched safely, stop and report it to the user. Don't guess.
7. Keep answers to the user short and in plain language. When a decision is needed, ask before acting.

## 1. Tooling (Linux)

```bash
sudo apt install squashfs-tools binutils-arm-linux-gnueabi qemu-user-static \
                 iptables iproute2 python3-pip
pip install capstone pyelftools
# optional: binwalk (for inspecting an unfamiliar image format)
```

`sudo` needs the user's password. If a tool is missing, ask the user to install it.

## 2. Try the build as-is

```bash
cd <firmware folder>/work
python3 build.py ../<NEW_FIRMWARE>.pkgtb
```

If the build prints `OK: …` with no assertion errors, go to **section 4 (Verify)**. Then review **section 3** anyway, because a new release may **add** cloud or remote features that the current lists don't know about.

## 3. Fixing the build when the new firmware differs

Unpack the new rootfs for inspection. The build leaves it in `work/build/root` even when it fails after the unpack step. If it fails before that, use `unsquashfs` on the rootfs part of the image.

### 3a. Image format (FIT/FDT container)

`build.py` expects these images and properties in the FIT header:

- `/images/bootfs_6813_a0+` and `/images/nand_squashfs`
- `data-offset`, `data-size` and `hash-1/value` (SHA-256) for each image

Only per-image SHA-256 hashes are checked; there is no signature. Check this with:

```bash
dtc -I dtb -O dts <(head -c 4096 NEW.pkgtb) 2>/dev/null | less
```

- If the image node names changed (for example a different SoC suffix), update `bf` and `rf` in `main()`.
- **If a `signature` node or RSA data appears, stop.** The router would reject a modified image; tell the user.

The rootfs must be SquashFS with xz and 128 KiB blocks. Check with `unsquashfs -s`. If the compression or block size changed, adjust the `mksquashfs` arguments to match.

### 3b. `STUBS` and `DELETE` (missing files)

An assertion such as `missing usr/sbin/xyz` means the file was renamed or removed.

- Search the new rootfs for the replacement:
  ```bash
  find build/root -iname '*xyz*'
  ```
- Also search for the strings that `rc` uses to start it:
  ```bash
  strings build/root/sbin/rc | grep -i xyz
  ```
- If the feature is gone completely, remove the entry. If it was renamed, update the entry.

**Look for new features to remove.** Compare the list of programs in the new firmware with the old one:

```bash
unsquashfs -lls OLD_rootfs | awk '{print $NF}' | sort > /tmp/old.txt
unsquashfs -lls NEW_rootfs | awk '{print $NF}' | sort > /tmp/new.txt
comm -13 /tmp/old.txt /tmp/new.txt
```

Signs that a new program belongs to the cloud, remote or Trend Micro group:

- names containing `aae`, `mastiff`, `awsiot`, `ahs`, `nt_`, `tdts`, `bwdpi`, `wrs`, `cloud`, `webdav`, `alexa`, `ifttt`, `instant_guard` or `uu`;
- hostnames ending in `*.asus.com`, `*.asuscomm.com`, `*.trendmicro.com` or AWS IoT endpoints;
- code that downloads files and then runs or loads them.

Show any candidates to the user before stubbing them.

Stubs replace the file with `#!/bin/sh … exit 0`. Use the existing stubs that set `webs_state_*` and `sig_state_*` values as the template when the UI waits for a status.

### 3c. `RC_PATCHES` (strings in `/sbin/rc`)

These replace hostnames, the USB autorun command and the default `PATH` with strings of the **same length**. If a pattern isn't found:

```bash
strings -a build/root/sbin/rc | grep -nE 'asus|asuscomm|uu\.163|auto_test|PATH=/'
```

- **New ASUS hostname:** replace it with a name of the same length ending in `.invalid` (RFC 2606). Pad with a leading `x` if needed.
- **`PATH=` string changed:** build a same-length reordered version with the system directories (`/usr/bin:/bin:/usr/sbin:/sbin`) **before** any `/opt` directories.

### 3c-2. `WWW_PATCHES` (web UI text)

Each entry is a `(file, old, new)` text replacement, and `old` must occur exactly once. Current entries:

| Page | Change | Anchor |
|---|---|---|
| `Advanced_System_Content.asp` | Remove the SSH **LAN & WAN** option | `<option value="1" … sshd_enable … >LAN & WAN</option>` line |
| `Advanced_System_Content.asp` | Hide the Telnet row (Telnet is forced off) | the `<tr>` whose label is the Telnet dictionary token (`<#2245#>` in 102_39442; the row holding `name="telnetd_enable"` radios) |
| `Advanced_FirmwareUpgrade_Content.asp` | Hide **Security Upgrade** (`asd`) and the online **Check** update controls | a `<style>` injected before `</head>` hiding `#secur_stab_setting`, `#update_div`, `#check_beta_div`, `#linkpage_div`, `#amas_update`, `.checkNewFW` |
| `require/modules/menuTree.js` | Always hide the **USB Application** menu (`menu_APP`) | `if(!usb_support){\nretArray.push("menu_APP");` becomes `if(1){…`. Don't strip `usbX` from `rc_support` instead: `rc` and the AiMesh `cfg_server`/`cfg_client` daemons read it too |

Dictionary token numbers (`<#NNNN#>`) change between releases. If a match fails, find the elements again:

```bash
grep -n -E 'sshd_enable|telnetd_enable' build/root/www/Advanced_System_Content.asp
grep -n -E 'secur_stab_setting|securityUpdate|update_div|detect_update|check_beta|linkpage|amas_update|checkNewFW' \
     build/root/www/Advanced_FirmwareUpgrade_Content.asp
```

Then update the anchors. Check that the CSS IDs still exist, because a missing ID fails silently and leaves the control visible. Note that the firmware page rebuilds `update_div` in JavaScript for AiMesh routers, which is why CSS is used there.

### 3d. `RC_CODE_PATCHES`: the `awsiot` watchdog NOP

**Why it exists:** `rc`'s watchdog routine checks `pids("awsiot")` on every tick, with no nvram setting controlling it. If no process is found, it restarts `/usr/sbin/awsiot`. With `awsiot` stubbed, it would restart it forever. The fix replaces the single `bl <awsiot_check>` call in the watchdog with `mov r0,r0` (`0000a0e1`).

In the new firmware, the byte pattern will almost certainly differ, because addresses shift between releases. To find the call again:

1. **Find the string addresses.** Locate `"awsiot"` and `"/usr/sbin/awsiot"` in `.rodata`:
   ```bash
   readelf -SW rc
   python3 -c "d=open('build/root/sbin/rc','rb').read(); import re; [print(hex(m.start())) for m in re.finditer(rb'/usr/sbin/awsiot\0|\0awsiot\0', d)]"
   ```
   The text segment maps file offset 0 to vaddr `0x10000`. Confirm this with `readelf -lW`.
2. **Disassemble** `.text` with capstone (`CS_ARCH_ARM`, `CS_MODE_ARM`). `rc` is stripped ARM32, so do two things:
   - **Resolve string references.** They are loaded with `ldr rX,[pc,#n]` followed by `add rX,pc,rX`, so target = literal + address of the `add` + 8.
   - **Resolve PLT calls.** PLT entries are 12 bytes each, starting just after the PLT header. GOT address = entry + 8 + ror_imm(w0) + ror_imm(w1) + (w2 & 0xfff). Map that address to a function name using the `R_ARM_JUMP_SLOT` entries from `readelf -rW rc`.
3. **Find the restart function.** It calls `_eval` with `"/usr/sbin/awsiot"`.
4. **Find the check function `C`.** It calls `pids("awsiot")` and then calls the restart function (or a kill-then-restart) when nothing is found.
5. **Find every caller of `C`.** The one to NOP is in the large watchdog function, the one that makes many similar `pids`/check calls in a row.
6. **Check before patching:**
   - The call has **no** nvram check (`nvram_get_int`/`nvram_match`) in front of it. If an nvram setting now controls it, set that value in `zw_harden.sh` instead of patching code.
   - The instruction right after the `bl` doesn't use `r0` (the return value). If it does, stop and ask.
7. **Add the patch to `RC_CODE_PATCHES`.** Use the `bl` plus 4–8 bytes of surrounding context as the pattern, so that it occurs **exactly once**. Replace only the 4 bytes of the `bl` with `NOP`.
8. **Check the result.** Disassemble the patched address and confirm it now reads `mov r0, r0`.

**Check the other stubbed daemons as well.** For each one, confirm whether `rc` restarts it without an nvram check. In 102_39442 these were controlled by nvram and needed no code patch:

| Daemon | Controlled by |
|---|---|
| `mastiff` | `aae_disable_force` |
| `asd` | `no_asd` (stubbed; UI switch hidden) |
| webdav / cloudsync | `enable_webdav` / `enable_cloudsync` |
| `nt_center` | stop-only |
| Samba, FTP, DLNA, iTunes, printer, Time Machine, modem | `enable_samba`/`smbd_enable`, `enable_ftp`, `dms_enable`, `daapd_enable`, `usb_printer`, `timemachine_enable`, `modem_enable` (all stubbed; set to 0) |

If a new release starts restarting one of them without an nvram check, handle it the same way as `awsiot`.

### 3e. nvram keys (`zw_harden.sh`)

Confirm that each key the script sets is still used by the new firmware:

```bash
strings -a build/root/sbin/rc build/root/usr/sbin/httpd | grep -x KEY
```

You can also search `www/*.asp`.

- New fixed keys go in the `WANT` list. Conditional rules (`sshd_enable`, `qos_type`, ASUS DDNS) need both the awk `END` block and the `cond()` fallback.
- Look for **new** keys controlling cloud, remote, DDNS or Trend Micro features. Search for `enable`, `aae`, `wrs`, `bwdpi`, `ddns` and `cloud`, and diff against the old firmware.
- Check the `rc_support` flags. Find them in the web UI with `grep -o 'isSupport("[^"]*")' -r build/root/www | sort -u`. Add any new flag that shows a removed feature to the strip list in `zw_harden.sh`.

### 3f. Firewall (`zw_fw.sh`)

- Check the iptables binary:
  - It is `/usr/sbin/xtables-multi`.
  - It supports `iptables-restore --noflush`.
  - The `multiport` match is available, either built into the kernel or as `libxt_multiport.so`.
- Check that `rc` still calls `iptables-restore`/`ip6tables-restore` by name, so the wrappers keep working:
  ```bash
  strings -a rc | grep -E 'ip6?tables-restore'
  ```
- Check that `rc` still starts `crond`, which runs the boot hook.
- Check that the nvram names for the LAN interface, WAN interfaces, admin ports and `sw_mode` are unchanged.
- **Bridged VPN (ebtables) part:**
  - `/usr/sbin/ebtables` exists.
  - `ebtables`, `ebtable_filter`, `ebt_ip` and `ebt_ip6` are in `lib/modules/*/modules.builtin`.
  - The help strings in `usr/lib/libebtc.so.0` (the extensions are built in) still offer `--ip-dport`, `--ip6-dport`, `--concurrent`, the `+` wildcard and `-D chain rulenum`.
  - `rc` still doesn't flush the ebtables filter table (`strings -a rc | grep -x -- -F` finds nothing in 102_39442).
  - Use hex ethertypes (`0x0800`, `0x86DD`); `/etc/ethertypes` is missing.
  - Never delete by range (`-D chain 1:N`): ebtables-nft removes every other rule.

## 4. Verify (required before telling the user it's ready)

1. **`build.py` succeeds.** It already checks the source hash, the new hashes, that bootfs is identical, the rc patch counts, and that untouched files keep their original modes (including setuid on busybox).
2. **Inspect the image:**
   ```bash
   unsquashfs -lln work/build/rootfs.new.sqsh | grep -E 'bin/busybox|sbin/rc|zw_'
   ```
   - busybox must still be setuid (`-rwsr-xr-x`).
   - The `zw_*` scripts and wrappers must be executable.
3. **Disassemble each `RC_CODE_PATCHES` location** in the patched `rc` and confirm it's correct.
4. **Run the end-to-end tests (rebuild the harness).** The previous harness was temporary; recreate it in `/tmp/zwmock`:
   - Run scripts with the firmware's own ARM busybox through qemu-user: `qemu-arm -L build/root build/root/bin/busybox sh`.
   - Mock `nvram` with a key=value file, mock `cru`, and mock `xtables-multi` by forwarding to the host's `iptables`/`ip6tables` (log each `-restore` call).
   - Run inside `unshare -rnm --propagation private` with these network namespaces:
     - `lanc` on `br0` (LAN);
     - `gstc` on `br1` (guest);
     - `wanc` on `eth0` (WAN).
   - Start TCP listeners on the admin ports.
   - Check each of the following:
     - LAN can reach every admin port, including custom nvram ports.
     - Run a second bridge port named `tap21` (namespace `vpnc`) on `br0`. It must be blocked on every admin port over IPv4 and IPv6, but still reach other ports. Mock `ebtables` by forwarding to the host's `ebtables-nft`.
       - This busybox has no `chroot` applet, so the mocks must call the host's chroot through the host loader: `/host/lib64/ld-linux-x86-64.so.2 --library-path /host/lib/x86_64-linux-gnu /host/usr/bin/chroot /host …`.
     - ebtables fast path (only `-L` calls on a second run). The jump is restored to the top after a deletion or after a foreign rule is inserted above it. The chain is refilled after a flush. After a port change, the chain has no stale or duplicate rules.
     - Guest and WAN are blocked on every admin port.
     - Other ports are not affected.
     - Running the script twice produces **no** second restore (fast path).
     - After a flush, a rule inserted above the guard, or a port change, the rules are rebuilt in **one** atomic restore.
     - Malicious nvram values (`;`, spaces, `$(...)`) are ignored.
     - `zw_harden.sh` sets every nvram key, is idempotent (no commit on the second run), strips `rc_support` and installs the cron job once.
     - Compare `zw_harden.sh` with the previous per-key version on several nvram states; the results must match (nvram, commit, cron). Also cover the duplicate-key path, the fallback when `nvram show` fails, and each conditional rule.
     - The wrappers pass through the original exit code.
   - All checks must pass. Delete the harness afterwards.
5. **Clean up:** delete `work/build/` and anything in `/tmp` you created.

## 5. Report to the user

Keep the report short:

- the output file name and its SHA-256;
- what changed compared with the previous hardening (new stubs, removed entries, new `rc` patch offsets, new nvram keys or UI flags);
- anything you weren't able to handle;
- the test result;
- a reminder that on-device behaviour isn't confirmed until they flash it, and that flashing the original `.pkgtb` reverts the change.

Update `CHANGES.md` (the version and any new items) and commit `build.py` and the overlay changes if `work/` is under git. Add the trailer `Co-authored-by: Copilot App <223556219+Copilot@users.noreply.github.com>`.
