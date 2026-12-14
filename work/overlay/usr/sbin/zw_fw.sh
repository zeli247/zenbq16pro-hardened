#!/bin/sh
# ZenWiFi hardening: allow router management ports (web UI, SSH, telnet,
# FTP, WebDAV) only from loopback and the main LAN bridge. Everything else --
# WAN, guest/IoT networks, VPN server tunnels (TUN and bridged TAP) -- is
# dropped. Usage: zw_fw.sh 4|6
#
# One multiport rule at the top of INPUT sends only management-port traffic to
# ZW_MGMT_CHK, so other packets pay a single rule match. Rules are applied in
# one atomic iptables-restore --noflush transaction, and skipped entirely when
# the live rules already match.

PATH=/bin:/usr/bin:/sbin:/usr/sbin
export PATH
N=/bin/nvram
X=/usr/sbin/xtables-multi
if [ "$1" = "6" ]; then T=ip6tables; else T=iptables; fi

ports=""
for p in 21 22 23 80 443 8443 $($N get vts_ftpport) \
	$($N get http_lanport) $($N get https_lanport) \
	$($N get misc_httpport_x) $($N get misc_httpsport_x) \
	$($N get sshd_port) $($N get sshd_port_x) \
	$($N get webdav_http_port) $($N get webdav_https_port); do
	case "$p" in ''|*[!0-9]*) continue ;; esac
	case " $ports " in *" $p "*) ;; *) ports="$ports $p" ;; esac
done

# OpenVPN server in TAP (bridged) mode adds tapNN to the LAN bridge, so its
# clients would arrive as "-i $lan" below. This kernel has no physdev /
# br_netfilter, so drop them at the bridge layer (ebtables filter INPUT).
# New rules are appended before old ones are removed, so there is no gap.
E="/usr/sbin/ebtables --concurrent -t filter"
if [ -x /usr/sbin/ebtables ]; then
	eb=""
	for p in $ports; do eb="$eb
-p 0x0800 --ip-proto tcp --ip-dport $p -j DROP
-p 0x86DD --ip6-proto tcp --ip6-dport $p -j DROP"; done
	S=/tmp/.zw_eb
	cur="$eb
$($E -L INPUT 2>/dev/null)
$($E -L ZW_TAP 2>/dev/null)"
	if [ "$(cat $S 2>/dev/null)" != "$cur" ]; then
		old=$($E -L ZW_TAP 2>/dev/null | grep -c -e ' -j ')
		$E -N ZW_TAP -P RETURN 2>/dev/null || $E -P ZW_TAP RETURN
		echo "$eb" | while read -r r; do
			[ -n "$r" ] && $E -A ZW_TAP $r
		done
		while [ "$old" -gt 0 ]; do $E -D ZW_TAP 1; old=$((old - 1)); done
		while $E -D INPUT -i tap+ -j ZW_TAP 2>/dev/null; do :; done
		$E -I INPUT 1 -i tap+ -j ZW_TAP
		printf '%s\n%s\n%s\n' "$eb" "$($E -L INPUT 2>/dev/null)" \
			"$($E -L ZW_TAP 2>/dev/null)" > $S
	fi
fi

lan="$($N get lan_ifname)"
case "$lan" in ''|*[!A-Za-z0-9._-]*) lan=br0 ;; esac

# Desired ZW_MGMT_CHK contents
chk="-A ZW_MGMT_CHK -i lo -j RETURN"
if [ "$($N get sw_mode)" = "1" ]; then
	# Router mode: explicitly drop WAN interfaces first (covers bridged WANs)
	wans=""
	for i in 0 1; do
		for w in $($N get wan${i}_ifname) $($N get wan${i}_pppoe_ifname) $($N get wan${i}_gw_ifname); do
			case "$w" in ''|lo|*[!A-Za-z0-9._-]*) continue ;; esac
			[ "$w" = "$lan" ] && continue
			case " $wans " in *" $w "*) ;; *) wans="$wans $w" ;; esac
		done
	done
	for w in $wans; do chk="$chk
-A ZW_MGMT_CHK -i $w -j DROP"; done
fi
chk="$chk
-A ZW_MGMT_CHK -i $lan -j RETURN
-A ZW_MGMT_CHK -j DROP"

# Desired INPUT jumps (multiport takes at most 15 ports per rule)
jumps=""; list=""; n=0
for p in $ports; do
	list="$list${list:+,}$p"; n=$((n + 1))
	if [ $n = 15 ]; then
		jumps="$jumps${jumps:+
}-A INPUT -p tcp -m multiport --dports $list -j ZW_MGMT_CHK"
		list=""; n=0
	fi
done
[ -n "$list" ] && jumps="$jumps${jumps:+
}-A INPUT -p tcp -m multiport --dports $list -j ZW_MGMT_CHK"
nj=$(echo "$jumps" | wc -l)

# Fast path: live rules already identical -> nothing to do
cur_in="$($X $T -S INPUT 2>/dev/null)"
cur_jumps="$(echo "$cur_in" | sed -n "2,$((nj + 1))p")"
cur_chk="$($X $T -S ZW_MGMT_CHK 2>/dev/null | grep -v '^-N ')"
if [ "$cur_jumps" = "$jumps" ] && [ "$cur_chk" = "$chk" ] &&
	[ "$(echo "$cur_in" | grep -c ZW_MGMT)" = "$nj" ]; then
	exit 0
fi

# Atomic rebuild: (re)declare+flush chain, drop old jumps, insert new at top
{
	echo "*filter"
	echo ":ZW_MGMT_CHK - [0:0]"
	echo "$cur_in" | grep -e '-j ZW_MGMT' | sed 's/^-A /-D /'
	echo "$chk"
	echo "$jumps" | sed -n '1!G;h;$p' | sed 's/^-A INPUT /-I INPUT 1 /'
	echo "COMMIT"
} | $X $T-restore --noflush
