# suite: rules — the site and address lists (sourced by run.sh)
#   generator: what gets into the config and in which order, only lists that are on the router;
#   the real sing-box: where a connection goes;
#   rules.sh: which lists are fetched, the ways in turn, a broken file, the copy in flash;
#   iranlists.uc: the lists of the versions for Russian networks.
LX=/usr/libexec/vpnpool
RW="$T_STATE/rules"; mkdir -p "$RW"
RD=/tmp/vpnpool/rules
export VPNPOOL_RULES_STORE="$RW/flash"
GHR=https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set
CDNR=https://cdn.jsdelivr.net/gh/chocolate4u/Iran-sing-box-rules@rule-set
echo '[{"type":"shadowsocks","tag":"N1","id":"0123456789ab","server":"203.0.113.5","server_port":443,"method":"aes-128-gcm","password":"x"}]' > "$RW/n.json"
gen() { ucode $LX/generator.uc "$RW/n.json"; }
srs() {   # <file> <domain>: a real list with this one domain
	printf '{"version":1,"rules":[{"domain_suffix":["%s"]}]}' "$2" > "$RW/src.json"
	sing-box rule-set compile -o "$1" "$RW/src.json"
}
srs "$RW/good.srs" one.example
lists_on() { mkdir -p "$RD"; for f in $(ucode $LX/model.uc lists); do cp "$RW/good.srs" "$RD/$f.srs"; done; }
order() {   # the routing rules in order, one word each (without sniffing and the test inbounds)
	jq -r '.route.rules[] | select(.inbound == null and (.action == null or .action == "reject"))
		| if .action == "reject" then "reject" else "\((.rule_set // .domain_suffix // [ .protocol // "turn" ])[0])>\(.outbound)" end' | tr '\n' ' '
}

# ---- generator ----
reset_state
_g=$(gen)
begin "rules/no-files-yet"
expect_eq "no rule-sets, .ir direct" "$(printf '%s' "$_g" | order)" ".ir>direct stun>proxy turn>proxy "
expect_jq "no list named, the rest through the VPN" "$_g" '(.route.rule_set // []) == [] and .route.final=="proxy"'
expect_jq "counted" "$(ucode $LX/model.uc lists-state)" '.present==0 and .needed==8'
end
lists_on; _g=$(gen)
begin "rules/default-config"
expect_eq "order" "$(printf '%s' "$_g" | order)" "reject .ir>direct geosite-ir>direct stun>proxy turn>proxy "
expect_jq "the block rule names all six lists, refused at once every time" "$_g" \
	'[.route.rules[] | select(.action=="reject")] | length==1 and (.[0].rule_set|length)==6 and .[0].no_drop==true'
expect_jq "both Iranian lists, sites and addresses" "$_g" 'any(.route.rules[]; .outbound=="direct" and .rule_set==["geosite-ir","geoip-ir"])'
expect_jq "the rest through the VPN" "$_g" '.route.final=="proxy"'
end
uci set vpnpool.main.mode=selective; uci add_list vpnpool.routing.domain=own.example; uci add_list vpnpool.routing.community=telegram; uci commit vpnpool
lists_on; _g=$(gen)
begin "rules/selective"
expect_eq "own sites, blocking, Iran, lists" "$(printf '%s' "$_g" | order)" "own.example>proxy reject .ir>direct geosite-ir>direct geosite-telegram>proxy stun>proxy turn>proxy "
expect_jq "the rest direct" "$_g" '.route.final=="direct"'
end
for o in iran_direct block_ads block_malware block_phishing block_cryptominers; do uci set "vpnpool.main.$o=0"; done; uci commit vpnpool
begin "rules/all-switched-off"
expect_eq "only the own site, the list and WebRTC" "$(gen | order)" "own.example>proxy geosite-telegram>proxy stun>proxy turn>proxy "
end

# ---- where a connection goes: the real sing-box ----
reset_state; lists_on
srs "$RD/geosite-category-ads-all.srs" ads.example; srs "$RD/geosite-ir.srs" iranian.example
srs "$RD/geosite-malware.srs" bad.example; srs "$RD/geosite-phishing.srs" fake.example; srs "$RD/geosite-cryptominers.srs" miner.example
printf '{"version":1,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}' > "$RW/src.json"; sing-box rule-set compile -o "$RD/geoip-ir.srs" "$RW/src.json"
gen | jq '.log={level:"debug",timestamp:false} | .inbounds=[{type:"mixed",tag:"tproxy-in",listen:"127.0.0.1",listen_port:18099}]
	| .route.rules |= map(select(.inbound==null)) | del(.experimental)' > "$RW/run.json"
sing-box run -c "$RW/run.json" -D "$RW" >> "$RW/run.log" 2>&1 & _rp=$!
sleep 2
where() {   # <host> [address] -> direct | proxy | refused: the last rule sing-box says it matched
	_n=$(wc -l < "$RW/run.log")
	/usr/bin/curl -sk -m2 -o /dev/null --socks5 127.0.0.1:18099 --resolve "$1:443:${2:-203.0.113.9}" "https://$1/" 2>/dev/null
	msleep 200
	tail -n +$((_n + 1)) "$RW/run.log" > "$RW/one.log"
	if grep -q 'match\[.*reject' "$RW/one.log"; then echo refused
	elif grep -q 'outbound/direct\[.*outbound connection' "$RW/one.log"; then echo direct
	elif grep -q 'outbound/shadowsocks\[.*outbound connection' "$RW/one.log"; then echo proxy
	else echo none; fi
}
begin "rules/where-connections-go"
expect_eq "a .ir site" "$(where shop.ir)" direct
expect_eq "a listed Iranian site" "$(where www.iranian.example)" direct
expect_eq "an Iranian address under a foreign name" "$(where foreign.example 198.51.100.7)" direct
expect_eq "ads" "$(where x.ads.example)" refused
expect_eq "malware" "$(where bad.example)" refused
expect_eq "phishing" "$(where fake.example)" refused
expect_eq "cryptominer" "$(where miner.example)" refused
expect_eq "anything else" "$(where plain.example)" proxy
end
kill "$_rp" 2>/dev/null; wait "$_rp" 2>/dev/null

# ---- rules.sh: downloading ----
upd() { sh $LX/rules.sh update >/dev/null 2>&1; URC=$?; }
have() { ls "$RD" 2>/dev/null | gcount '\.srs$'; }
reset_state; rm -rf "$RW/flash"; mock_on
mock_rule "P GET $GHR/*" 200 "$RW/good.srs"
daemon_start; upd
begin "rules/update-through-the-tunnel"
expect_eq "exit code" "$URC" 0
expect_eq "all eight lists" "$(have)" 8
expect_eq "one request each, nothing past the tunnel" "$(mock_calls '^P GET ')/$(mock_calls '^GET ')" 8/0
expect_eq "the daemon rebuilds the config" "$(signals_seen USR1)" 1
expect_eq "copies in flash" "$(ls "$RW/flash" | gcount '\.srs$')" 8
expect_true "no leftovers" sh -c '[ ! -e "$1/.lock" ] && [ ! -e "$1/.new.srs" ] && [ ! -e "$1/.missing" ]' _ "$RD"
end
: > /tmp/curlmock/calls.log; : > "$FAKED_LOG"; upd
begin "rules/update-nothing-due"
expect_eq "no request" "$(mock_calls GET)" 0
end
touch -d '2020-01-01 00:00:00' "$RD/geosite-ir.srs"; upd
begin "rules/update-refreshes-an-old-list"
expect_eq "only that one" "$(mock_calls GET)" 1
expect_eq "sing-box re-reads it itself: no rebuild" "$(signals_seen USR1)" 0
end
# "Update now": everything, whatever its age
srs "$RW/newer.srs" two.example
now() { rm -f "$RW/res"; sh $LX/rules.sh update --now "$RW/res" >/dev/null 2>&1; NOWR=$(cat "$RW/res" 2>/dev/null); }
: > /tmp/curlmock/calls.log; now
begin "rules/update-now-asks-for-every-list"
expect_eq "all eight, none of them due" "$(mock_calls GET)" 8
expect_eq "outcome: nothing new" "$NOWR" '{"total":8,"changed":0,"failed":[]}'
end
mock_on; mock_rule "P GET $GHR/geoip-ir.srs" 200 "$RW/newer.srs"; mock_rule "P GET $GHR/geosite-ir.srs" 404; mock_rule "GET $GHR/geosite-ir.srs" 404
mock_rule "GET $CDNR/geosite-ir.srs" 404; mock_rule "P GET $CDNR/geosite-ir.srs" 404; mock_rule "P GET $GHR/*" 200 "$RW/good.srs"
touch -d '2026-01-02 00:00:00' "$RD/geosite-ir.srs"; _old=$(date -r "$RD/geosite-ir.srs" +%s); now
begin "rules/update-now-says-what-came-and-what-failed"
expect_eq "outcome" "$NOWR" '{"total":8,"changed":1,"failed":["geosite-ir"]}'
expect_true "the new version is in place" cmp -s "$RW/newer.srs" "$RD/geoip-ir.srs"
expect_true "the list that failed stays in use" [ -s "$RD/geosite-ir.srs" ]
expect_jq "the page's date is that of the oldest one" "$(ucode $LX/model.uc lists-state)" ".present==8 and .checked_at==$_old"
end
sleep 4 & _lp=$!; echo "$_lp" > "$RD/.lock"; _t0=$(date +%s); now; _t1=$(date +%s)
begin "rules/update-now-waits-for-the-running-one"
expect_true "waited" [ $((_t1 - _t0)) -ge 3 ]
expect_jq "and did its own" "$NOWR" '.total==8'
end
rm -rf "$RD"; mkdir -p "$RD"; sh $LX/rules.sh seed
begin "rules/seed-after-a-reboot"
expect_eq "the flash copies are back" "$(have)" 8
end

reset_state; rm -rf "$RW/flash"; mock_on
mock_rule "GET $CDNR/*" 200 "$RW/good.srs"
upd
begin "rules/update-falls-back-to-the-mirror"
expect_eq "all eight lists" "$(have)" 8
expect_eq "a way without a connection is tried once, not per file" "$(mock_calls "GET $GHR/")" 2
end

reset_state; rm -rf "$RW/flash"; mock_on
echo '<html>blocked</html>' > "$RW/page.html"
mock_rule "GET $GHR/geosite-ir.srs" 200 "$RW/page.html"
mock_rule "GET $GHR/*" 200 "$RW/good.srs"
daemon_start; upd; _h=$(have); upd
begin "rules/update-a-block-page-is-not-a-list"
expect_true "not taken" [ ! -e "$RD/geosite-ir.srs" ]
expect_eq "the others are" "$_h" 7
expect_true "named as missing" grep -q geosite-ir "$RD/.missing"
expect_eq "arrivals signalled once, not on every try" "$(signals_seen USR1)" 1
expect_jq "the config runs on the seven" "$(gen)" '[.route.rule_set[].tag] | length==7 and index("geosite-ir")==null'
end
daemon_stop

# ---- iranlists.uc: configs of the versions for Russian networks ----
conv() {   # <mode> <lists> [own site] -> "mode|lists|sites" after the conversion
	reset_state
	uci set "vpnpool.main.mode=$1"; for c in $2; do uci add_list "vpnpool.routing.community=$c"; done
	[ -z "${3:-}" ] || uci add_list "vpnpool.routing.domain=$3"
	uci commit vpnpool
	sh $LX/migrate.sh >/dev/null 2>&1
	echo "$(uci -q get vpnpool.main.mode)|$(uci -q get vpnpool.routing.community)|$(uci -q get vpnpool.routing.domain)"
}
begin "rules/old-lists-converted"
expect_eq "the untouched starter set -> the new default" "$(conv selective 'telegram russia_inside')" 'exclude||'
expect_true "in the journal" grep -q 'ready-made lists:' /etc/vpnpool/migrate.log
expect_eq "with a site of one's own the mode stays" "$(conv selective 'telegram russia_inside' my.example)" 'selective|telegram sanctioned social ai youtube|my.example'
expect_eq "exclude: only removed" "$(conv exclude 'russia_outside telegram block')" 'exclude|telegram|'
expect_eq "new lists untouched" "$(conv selective telegram)" 'selective|telegram|'
end
unset VPNPOOL_RULES_STORE
