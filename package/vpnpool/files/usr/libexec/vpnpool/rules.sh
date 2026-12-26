#!/bin/sh
# vpnpool: the site and address lists (Iranian sites, ads, malware, phishing, cryptominers and the
# ready-made lists) of https://github.com/Chocolate4U/Iran-sing-box-rules, kept on the router.
#   rules.sh seed     put the copies saved in flash back into RAM (build.sh, before the generator)
#   rules.sh update   download the lists the config needs that are missing or a day old (the
#                     daemon, every few minutes: nothing due = exits at once)
#   rules.sh update --now <file>   all of them, whatever their age ("Update now" on the Routes
#                     page); <file> gets the outcome {total, changed, failed: [names]}
# The lists live in RAM ($RULES_DIR); sing-box re-reads a file that changed by itself. When a list
# arrives that was not there before, the daemon is signalled to build the config with it.
# GitHub is unreliable from Iran, so sing-box never downloads anything itself (a remote rule-set
# that can't be fetched stops it at start). The ways are tried in turn: through the tunnel,
# directly, then the jsDelivr copy of the same repository directly and through the tunnel.
# A copy in flash (only where there is room, rewritten at most once a week) serves after a reboot.
. /usr/libexec/vpnpool/lib.sh

RULES_DIR=${VPNPOOL_RULES_DIR:-/tmp/vpnpool/rules}
STORE=${VPNPOOL_RULES_STORE:-/usr/share/vpnpool/rules}
GH=https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set
CDN=https://cdn.jsdelivr.net/gh/chocolate4u/Iran-sing-box-rules@rule-set
MAX_AGE=86400          # refresh a list once a day (the lists are published daily)
STORE_AGE=604800       # rewrite the flash copy at most once a week
STORE_FREE_KB=8192     # keep at least this much flash free
MAX_BYTES=8388608      # the biggest list is ~1 MB
MISSING="$RULES_DIR/.missing"

older_than() {   # $1=file $2=seconds -> 0 when the file is older (or its date is in the future)
	local now t
	now=$(date +%s); t=$(date -r "$1" +%s 2>/dev/null || echo 0)
	[ $((now - t)) -ge "$2" ] || [ "$t" -gt $((now + 3600)) ]
}

mkdir -p "$RULES_DIR"
if [ "$1" = seed ]; then
	for f in "$STORE"/*.srs; do
		[ -s "$f" ] || continue
		t="$RULES_DIR/${f##*/}"
		[ -s "$t" ] || { cp -p "$f" "$t.tmp.$$" && mv -f "$t.tmp.$$" "$t"; }
	done
	exit 0
fi
[ "$1" = update ] || { echo "usage: rules.sh seed | update [--now <result file>]" >&2; exit 2; }
RESULT=""; [ "${2:-}" = --now ] && RESULT=${3:?}

NEED=$(ucode "$MODEL" lists 2>/dev/null)
TODO=""
for f in $NEED; do
	if [ -n "$RESULT" ] || [ ! -s "$RULES_DIR/$f.srs" ] || older_than "$RULES_DIR/$f.srs" "$MAX_AGE"; then TODO="$TODO $f"; fi
done
CHANGED=0
result() {   # the outcome for the page (TODO = what could not be downloaded)
	[ -n "$RESULT" ] || return 0
	# shellcheck disable=SC2086
	jq -nc --argjson t "$(echo $NEED | wc -w)" --argjson c "$CHANGED" --arg f "$TODO" \
		'{total: $t, changed: $c, failed: ($f | split(" ") | map(select(. != "")))}' > "$RESULT.tmp.$$" && mv -f "$RESULT.tmp.$$" "$RESULT"
}
[ -n "$TODO" ] || { rm -f "$MISSING"; result; exit 0; }

LOCK="$RULES_DIR/.lock"
clear_stale_lock "$LOCK"
# the daemon's own update is running: the asked one waits for it, a planned one is not needed
until ( set -C; echo $$ > "$LOCK" ) 2>/dev/null; do
	[ -n "$RESULT" ] || exit 0
	sleep 2
	clear_stale_lock "$LOCK"
done
NEW="$RULES_DIR/.new.srs"
trap 'rm -f "$LOCK" "$NEW"' EXIT
trap 'exit 143' INT TERM HUP

# a real list: the engine that will use it can read it (a block page or half a file can't be read)
valid() { "$(sb_bin)" rule-set match -f binary "$1" example.com >/dev/null 2>&1; }

store() {   # $1=list: the copy in flash
	local t="$STORE/$1.srs" free
	[ -s "$t" ] && ! older_than "$t" "$STORE_AGE" && return 0
	mkdir -p "$STORE" 2>/dev/null || return 0
	free=$(df -k "$STORE" 2>/dev/null | awk 'END { print $(NF - 2) }')
	case "$free" in ''|*[!0-9]*) return 0 ;; esac
	[ $((free - $(wc -c < "$RULES_DIR/$1.srs") / 1024)) -ge "$STORE_FREE_KB" ] || return 0
	cp "$RULES_DIR/$1.srs" "$t.tmp.$$" 2>/dev/null && mv -f "$t.tmp.$$" "$t" || rm -f "$t.tmp.$$"
}

ARRIVED=0
get_all() {   # $1=base address [$2=proxy]: takes what it can from TODO, leaves the rest there
	local f rc dead=0 left=""
	for f in $TODO; do
		if [ "$dead" = 1 ]; then left="$left $f"; continue; fi
		rm -f "$NEW"
		if [ -n "${2:-}" ]; then curl -sfL --connect-timeout 8 -m 90 --max-filesize "$MAX_BYTES" --proxy "$2" -o "$NEW" "$1/$f.srs" 2>/dev/null
		else curl -sfL --connect-timeout 8 -m 90 --max-filesize "$MAX_BYTES" -o "$NEW" "$1/$f.srs" 2>/dev/null; fi
		rc=$?
		if [ "$rc" = 0 ] && [ -s "$NEW" ] && valid "$NEW"; then
			[ -s "$RULES_DIR/$f.srs" ] || ARRIVED=1
			if cmp -s "$NEW" "$RULES_DIR/$f.srs"; then touch "$RULES_DIR/$f.srs"
			else mv -f "$NEW" "$RULES_DIR/$f.srs"; CHANGED=$((CHANGED + 1)); fi
			store "$f"
			continue
		fi
		left="$left $f"
		# no connection this way (not an HTTP error for this one file): don't wait for every file
		case "$rc" in 0|22) ;; *) dead=1 ;; esac
	done
	TODO=$left
}

TP=$(uci -q get vpnpool.main.test_port); TUNNEL="socks5h://127.0.0.1:${TP:-1605}"
for way in tunnel direct cdn cdn-tunnel; do
	[ -n "$TODO" ] || break
	case "$way" in
		tunnel)     get_all "$GH" "$TUNNEL" ;;
		direct)     get_all "$GH" ;;
		cdn)        get_all "$CDN" ;;
		cdn-tunnel) get_all "$CDN" "$TUNNEL" ;;
	esac
done

# a list nobody needs any more leaves the flash
for f in "$STORE"/*.srs; do
	[ -f "$f" ] || continue
	n=${f##*/}; printf '%s\n' "$NEED" | grep -Fxq "${n%.srs}" || rm -f "$f"
done

if [ -n "$TODO" ]; then
	# said once, not every few minutes
	[ "$(cat "$MISSING" 2>/dev/null)" = "$TODO" ] || log "lists: could not download$TODO - trying again later"
	echo "$TODO" > "$MISSING"
else
	rm -f "$MISSING"
	log "lists: up to date"
fi
result
if [ "$ARRIVED" = 1 ]; then
	log "lists: new lists have arrived, rebuilding the config"
	signal_daemon USR1
fi
exit 0
