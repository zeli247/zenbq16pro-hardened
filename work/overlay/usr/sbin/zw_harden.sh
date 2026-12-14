#!/bin/sh
# ZenWiFi hardening: keep ASUS cloud, remote-control and Trend Micro
# features switched off and hidden from the web UI. Idempotent; safe to
# run repeatedly (from the firewall wrapper, crond wrapper and cron).

PATH=/bin:/usr/bin:/sbin:/usr/sbin
export PATH
N=/bin/nvram

# Desired values (key=value, whitespace separated)
WANT="
misc_http_x=0
telnetd_enable=0 ftp_wanac=0
no_asd=1 asd_en=0
enable_samba=0 smbd_enable=0 enable_ftp=0 dms_enable=0 daapd_enable=0
usb_printer=0 timemachine_enable=0 modem_enable=0
aae_disable_force=1 aae_enable=0
enable_webdav=0 enable_cloudsync=0 webdav_aidisk=0 webdav_proxy=0
TM_EULA=0 wrs_enable=0 wrs_protect_enable=0 wrs_mals_enable=0 wrs_cc_enable=0
wrs_vp_enable=0 wrs_app_enable=0 bwdpi_db_enable=0 apps_analysis=0
bwdpi_wh_enable=0
webs_update_enable=0 dblog_enable=0
"
# What each setting means:
#  misc_http_x            web admin from WAN off (SSH: LAN only, below)
#  telnetd/ftp_wanac      Telnet off, FTP from WAN off (UPnP left to the user)
#  no_asd/asd_en          ASUS Security Daemon off (rc watchdog won't restart it)
#  enable_samba..modem    USB Application features (daemons are also stubbed)
#  aae_*                  ASUS Router app remote tunnel (AAE / mastiff / awsiot)
#  *webdav*/cloudsync     AiCloud / cloud sync / WebDAV
#  TM_EULA..bwdpi_wh      Trend Micro (AiProtection, Adaptive QoS, Traffic
#                         Analyzer, Web History)
#  webs_update/dblog      ASUS firmware auto-update and debug-log upload
# Conditional: sshd_enable 1 (LAN & WAN) -> 2 (LAN only); Adaptive QoS
# (qos_type 1) -> QoS off; ASUS DDNS (asuscomm.com) -> DDNS off.

# One "nvram show" pass instead of a "nvram get" per key. awk prints the
# key=value pairs that must change; keys seen more than once (a multi-line
# value can contain "key=..." lines) are printed as "?key=value" and
# re-checked with nvram get.
fix="$($N show 2>/dev/null | awk -v want="$WANT" '
BEGIN { n = split(want, a); for (i = 1; i <= n; i++) {
		e = index(a[i], "="); w[substr(a[i], 1, e - 1)] = substr(a[i], e + 1) }
	c["sshd_enable"] = c["qos_type"] = c["ddns_server_x"] = c["ddns_enable_x"] = 1 }
{ e = index($0, "="); if (e < 2) next; k = substr($0, 1, e - 1)
	if (!(k in w) && !(k in c)) next
	if (k in v) dup[k] = 1; else v[k] = substr($0, e + 1); seen++ }
function want_(k, x) { if (k in dup) print "?" k "=" x; else if (v[k] != x) print k "=" x }
END {
	if (!seen) { print "!"; exit }
	for (k in w) want_(k, w[k])
	if ("sshd_enable" in dup) print "?sshd_enable"; else if (v["sshd_enable"] == "1") print "sshd_enable=2"
	if ("qos_type" in dup) print "?qos_type"; else if (v["qos_type"] == "1") { print "qos_enable=0"; print "qos_type=0" }
	if ("ddns_server_x" in dup || "ddns_enable_x" in dup) print "?ddns"
	else if (v["ddns_server_x"] ~ /^WWW\.ASUS\.COM/ && v["ddns_enable_x"] != "0") print "ddns_enable_x=0"
}')"

changed=0
setv() {
	[ "$($N get "$1")" = "$2" ] && return
	$N set "$1=$2"
	changed=1
}
cond() {
	case "$1" in
	sshd_enable) [ "$($N get sshd_enable)" = "1" ] && setv sshd_enable 2 ;;
	qos_type) [ "$($N get qos_type)" = "1" ] && { setv qos_enable 0; setv qos_type 0; } ;;
	ddns) case "$($N get ddns_server_x)" in WWW.ASUS.COM*) setv ddns_enable_x 0 ;; esac ;;
	esac
}

if [ "$fix" = "!" ]; then
	# nvram show gave nothing usable: fall back to one get per key
	for kv in $WANT; do setv "${kv%%=*}" "${kv#*=}"; done
	for k in sshd_enable qos_type ddns; do cond $k; done
else
	set -f
	for kv in $fix; do
		case "$kv" in
		"?"*=*) kv="${kv#?}"; setv "${kv%%=*}" "${kv#*=}" ;;
		"?"*) cond "${kv#?}" ;;
		*) $N set "$kv"; changed=1 ;;
		esac
	done
	set +f
fi

# Drop ASUS Security Daemon code downloaded to /jffs (survives flashes)
rm -rf /jffs/asd /jffs/.asdbk /jffs/asd_json 2>/dev/null

[ $changed = 1 ] && $N commit

# Hide removed features in the web UI (rc_support is regenerated each boot)
rcs="$($N get rc_support)"
new=""
for t in $rcs; do
	case "$t" in
	bwdpi|dpi_mals|dpi_vp|dpi_cc|traffic_analyzer|adaptive_qos|webs_filter|\
	apps_filter|QISBWDPI|ForceBWDPI|MaxRule_bwdpi_wrs|cloudsync|aicloudipk|\
	webdav|ifttt|alexa|Instant_Guard|ig_site2site|gu_accel|uu_accel|wtfast|\
	wtfast_v2|wtf_redeem|tencent_qmacc|account_binding|nt_center|nt_center_ui|\
	frs_feedback|dblog|afwupg|betaupg|letsencrypt|appnet|appbase|\
	noasusddns|nocloudsync) ;;
	*) new="$new $t" ;;
	esac
done
new="${new# } noasusddns nocloudsync"
[ "$new" != "$rcs" ] && $N set rc_support="$new"

# Re-enforce every 10 minutes in case a setting or firewall flush slips through
if ! /usr/sbin/cru l 2>/dev/null | grep -q '#zwharden#'; then
	mkdir -p /var/spool/cron/crontabs
	/usr/sbin/cru a zwharden "*/10 * * * * /usr/sbin/zw_harden.sh; /usr/sbin/zw_fw.sh 4; /usr/sbin/zw_fw.sh 6"
fi

exit 0
