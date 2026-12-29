# suite: dns — the DNS servers of the devices (sourced by run.sh)
#   the config for every choice; which server a name is asked at, with the real sing-box and
#   made-up servers; the redirect (route.sh, real nft); the daemon's check; what set_config takes.
LX=/usr/libexec/vpnpool
DW="$T_STATE/dns"; mkdir -p "$DW"
RD=/tmp/vpnpool/rules
echo '[{"type":"socks","tag":"N1","id":"0123456789ab","server":"127.0.0.1","server_port":5303}]' > "$DW/n.json"
echo '[{"type":"socks","tag":"N1","server":"127.0.0.1","server_port":5303},{"type":"wireguard","tag":"W1","private_key":"YBk0FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAk=","address":["10.0.0.2/32"],"peers":[{"address":"203.0.113.7","port":51820,"public_key":"YBk0FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAk=","allowed_ips":["0.0.0.0/0"]}]}]' > "$DW/w.json"
gen() { ucode $LX/generator.uc "$DW/${1:-n}.json"; }
srs() { printf '{"version":1,"rules":[{"domain_suffix":["%s"]}]}' "$2" > "$DW/src.json"; sing-box rule-set compile -o "$RD/$1.srs" "$DW/src.json"; }
lists_on() { mkdir -p "$RD"; for f in $(ucode $LX/model.uc lists); do srs "$f" "unused.example"; done; srs geosite-ir iranian.example; srs geosite-category-ads-all ads.example; }
choose() { for _c in "$@"; do uci set "vpnpool.main.dns_$_c"; done; uci commit vpnpool; }

# ---- the config ----
reset_state; lists_on
_g=$(gen)
begin "dns/default-config"
expect_jq "Cloudflare over HTTPS through the VPN; the provider for direct sites" "$_g" \
	'[.dns.servers[].tag]==["local","dns-vpn"] and (.dns.servers[1] | .type=="https" and .server=="1.1.1.1" and .detour=="proxy" and .tls.server_name=="cloudflare-dns.com")'
expect_jq "VPN server names never depend on the choice" "$_g" '.route.default_domain_resolver=="local"'
expect_jq "no group of its own without WireGuard nodes" "$_g" 'all(.outbounds[]; .tag!="dns-nodes") and .dns.final=="dns-vpn"'
end
gen w > "$DW/wg.json"
begin "dns/wireguard-nodes-lookups-do-not-hang-on-the-node-in-use"
expect_jq "own group, checked by address" "$(cat "$DW/wg.json")" \
	'.dns.final=="dns-own" and any(.dns.servers[]; .tag=="dns-own" and .detour=="dns-nodes" and .server=="1.1.1.1") and any(.outbounds[]; .tag=="dns-nodes" and .url=="http://1.1.1.1/" and (.outbounds|length)==2)'
expect_true "sing-box takes it" sing-box check -c "$DW/wg.json"
end
_bad=""; _n=0
for k in direct vpn; do for p in google cloudflare quad9 opendns shecan custom; do for t in udp doh dot; do
	case "$k$p" in vpnshecan) continue ;; esac
	a='dns.example.com:5353'; [ $t = doh ] && a='https://dns.example.com/q'
	choose "$k=$p" "${k}_proto=$t" "${k}_server=$a"
	gen > "$DW/c.json"; _n=$((_n + 1))
	w=udp; [ $t = doh ] && w=https; [ $t = dot ] && w=tls
	{ sing-box check -c "$DW/c.json" >/dev/null 2>&1 && jq -e --arg t "dns-$k" --arg w $w 'any(.dns.servers[]; .tag==$t and .type==$w)' "$DW/c.json" >/dev/null; } || _bad="$_bad $k/$p/$t"
done; done; done
begin "dns/every-choice-makes-a-valid-config"
expect_eq "choices tried" "$_n" 33
expect_eq "refused" "$_bad" ""
end
choose split=0
begin "dns/off-leaves-the-dns-alone"
expect_jq "no DNS inbound, only the router's DNS" "$(gen)" 'all(.inbounds[]; .tag!="dns-in") and [.dns.servers[].tag]==["local"] and (.dns.rules==null)'
end

# ---- who is asked: three made-up servers (127.0.0.2:53 = the router's own, 5301 = direct, 5302 =
# behind the node 5303), each answers every name with its own address ----
reset_state; lists_on
choose direct=custom direct_server=127.0.0.1:5301 vpn=custom vpn_proto=udp vpn_server=127.0.0.1:5302
uci add_list vpnpool.routing.domain=mine.example; uci commit vpnpool
cp /etc/config/dhcp "$DW/dhcp.bak" 2>/dev/null
printf "config dnsmasq\n\toption domain 'home'\n\tlist address '/nas.example/192.168.1.9'\n" > /etc/config/dhcp
cat > "$DW/fake.json" <<'EOF'
{"log":{"level":"error"},"dns":{"servers":[{"type":"local","tag":"l"}],"rules":[
 {"inbound":["r"],"action":"predefined","answer":["x.example. IN A 192.0.2.53"]},
 {"inbound":["d"],"action":"predefined","answer":["x.example. IN A 192.0.2.1"]},
 {"inbound":["v"],"action":"predefined","answer":["x.example. IN A 192.0.2.2"]}]},
 "inbounds":[{"type":"direct","tag":"r","listen":"127.0.0.2","listen_port":53},{"type":"direct","tag":"d","listen":"127.0.0.1","listen_port":5301},
 {"type":"direct","tag":"v","listen":"127.0.0.1","listen_port":5302},{"type":"socks","tag":"node","listen":"127.0.0.1","listen_port":5303}],
 "outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"rules":[{"inbound":["r","d","v"],"action":"hijack-dns"}],"final":"direct","default_domain_resolver":"l"}}
EOF
cp /etc/resolv.conf "$DW/resolv.bak"; echo 'nameserver 127.0.0.2' > /etc/resolv.conf
gen | jq '(.inbounds[] | select(.tag=="dns-in")) |= (.listen="127.0.0.1" | .listen_port=53)' > "$DW/app.json"
sing-box run -c "$DW/fake.json" -D "$DW" > "$DW/fake.log" 2>&1 & _p1=$!
sing-box run -c "$DW/app.json" -D "$DW" > "$DW/app.log" 2>&1 & _p2=$!
sleep 3
asked() {   # <name> -> router | direct | vpn | none
	case "$(nslookup -type=${2:-a} "$1" 127.0.0.1 2>&1)" in
		*192.0.2.53*) echo router ;; *192.0.2.1*) echo direct ;; *192.0.2.2*) echo vpn ;; *NXDOMAIN*) echo none ;; *) echo "?" ;; esac
}
begin "dns/who-is-asked"
expect_eq "a .ir site" "$(asked shop.ir)" direct
expect_eq "a listed Iranian site" "$(asked www.iranian.example)" direct
expect_eq "one's own site (goes directly in this mode)" "$(asked mine.example)" direct
expect_eq "any other site" "$(asked www.youtube.com)" vpn
expect_eq "an advertising address: no such name" "$(asked x.ads.example)" none
expect_eq "a device of the network" "$(asked printer.lan)" router
expect_eq "the router's local domain" "$(asked tv.home)" router
expect_eq "a name set in the router's DNS" "$(asked nas.example)" router
expect_eq "a bare name" "$(asked printer)" router
expect_eq "an address backwards" "$(asked 5.1.168.192.in-addr.arpa ptr)" router
end
. $LX/lib.sh
# the VPN's DNS given by NAME (NextDNS), with a provider that answers every name falsely (127.0.0.2
# = 192.0.2.53): the name must be looked up through the VPN. 5304 stands for 'dns-own'.
kill "$_p2" 2>/dev/null; wait "$_p2" 2>/dev/null
cat > "$DW/own.json" <<'EOF'
{"log":{"level":"error"},"dns":{"servers":[{"type":"local","tag":"l"}],"rules":[{"action":"predefined","answer":["x.example. IN A 127.0.0.1"]}]},
 "inbounds":[{"type":"direct","tag":"o","listen":"127.0.0.1","listen_port":5304}],"outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"rules":[{"inbound":["o"],"action":"hijack-dns"}],"final":"direct","default_domain_resolver":"l"}}
EOF
sing-box run -c "$DW/own.json" -D "$DW" > "$DW/own.log" 2>&1 & _p3=$!
named() {   # <nodes file>: the app with a DNS named vpndns.example; WireGuard played by a socks node
	choose vpn_server=vpndns.example:5302
	gen "$1" | jq '(.inbounds[] | select(.tag=="dns-in")) |= (.listen="127.0.0.1" | .listen_port=53)
		| (.dns.servers |= map(if .tag=="dns-own" then {type:"udp",tag,server:"127.0.0.1",server_port:5304,detour} else . end))
		| .outbounds += [(.endpoints // [])[] | {type:"socks",tag,server:"127.0.0.1",server_port:5303}] | del(.endpoints)' > "$DW/named.json"
	sing-box run -c "$DW/named.json" -D "$DW" > "$DW/named.log" 2>&1 & _p2=$!
	sleep 2
}
for _f in n w; do
	named $_f
	begin "dns/server-by-name-is-found-past-a-lying-provider-$_f"
	expect_eq "a site through the VPN" "$(asked www.youtube.com)" vpn
	expect_true "the daemon's question reaches the chosen server" sh -c '. /usr/libexec/vpnpool/lib.sh; dns_ask "$(dns_new_name example.com)"'
	end
	kill "$_p2" 2>/dev/null; wait "$_p2" 2>/dev/null
done
# WireGuard nodes and a chosen server that is silent: sing-box's own lookups (the checks of the
# nodes) still work, and the daemon sees that the chosen one is silent
choose vpn_server=127.0.0.1:5399
gen w | jq '(.dns.servers |= map(if .tag=="dns-own" then {type:"udp",tag,server:"127.0.0.1",server_port:5304,detour} else . end))
	| .outbounds += [.endpoints[] | {type:"socks",tag,server:"127.0.0.1",server_port:5303}] | del(.endpoints)' > "$DW/silent.json"
sing-box run -c "$DW/silent.json" -D "$DW" > "$DW/silent.log" 2>&1 & _p2=$!
sleep 2
begin "dns/a-silent-server-does-not-take-the-vpn-down"
expect_true "sing-box finds the names of its checks" sh -c '. /usr/libexec/vpnpool/lib.sh; dns_ask "$(dns_new_name checks.example)"'
expect_true "the daemon is told the truth about the chosen one" sh -c '. /usr/libexec/vpnpool/lib.sh; ! dns_ask "$(dns_new_name example.com)"'
end
kill "$_p2" "$_p3" 2>/dev/null; wait "$_p2" "$_p3" 2>/dev/null
sing-box run -c "$DW/app.json" -D "$DW" > "$DW/app.log" 2>&1 & _p2=$!
sleep 2
begin "dns/dns_ask-tells-an-answer-from-silence"
expect_true "both servers answer" sh -c '. /usr/libexec/vpnpool/lib.sh; dns_ask "$(dns_new_name example.com)" && dns_ask "$(dns_new_name ir)"'
kill "$_p1"; wait "$_p1" 2>/dev/null
expect_true "nobody there: no answer" sh -c '. /usr/libexec/vpnpool/lib.sh; ! dns_ask "$(dns_new_name example.com)"'
end
kill "$_p2" 2>/dev/null; wait "$_p2" 2>/dev/null
cat "$DW/resolv.bak" > /etc/resolv.conf
if [ -f "$DW/dhcp.bak" ]; then cp "$DW/dhcp.bak" /etc/config/dhcp; else rm -f /etc/config/dhcp; fi

# ---- the redirect (route.sh on real nft) ----
reset_state
ip link add br-lan type bridge 2>/dev/null; ip link set br-lan up 2>/dev/null
uci set vpnpool.main.lan_if=br-lan; uci commit vpnpool
up() { sh $LX/route.sh up >/dev/null 2>&1; URC=$?; }
redirected() { nft list chain inet vpnpool dns 2>/dev/null | grep -q 'dport 53 redirect to :1607'; }
gen > /tmp/vpnpool/sing-box.json; up
begin "dns/redirect-with-the-routing"
expect_eq "rc" "$URC" 0
expect_true "port 53 of the LAN" redirected
expect_true "closed for the other networks" sh -c 'nft list chain inet vpnpool dnsguard | grep -q "dport 1607 drop"'
sh $LX/route.sh down >/dev/null 2>&1
expect_true "gone with the routing" sh -c '! nft list table inet vpnpool'
end
# ---- WebRTC: STUN on any UDP port and what follows on its connection go through the VPN ----
stun() { nft list chain inet vpnpool prerouting 2>/dev/null | grep -c '@th,96,32 0x2112a442 ct mark set ct mark | 0x00400000\|udp ct mark & 0x00400000 == 0x00400000 meta mark set\|dport { 3478, 5349 } meta mark set'; }
lists_on
ways() { gen | jq -c '[.route.rules[] | select(.protocol=="stun" or .port==[3478,5349]) | .outbound]'; }
up
begin "dns/webrtc-goes-through-the-vpn"
expect_eq "rc" "$URC" 0
expect_eq "the connection of a STUN packet is marked, TURN over TCP too" "$(stun)" 3
expect_eq "to the VPN" "$(ways)" '["proxy","proxy"]'
expect_jq "Iranian addresses are decided first" "$(gen)" '[.route.rules[] | if .protocol=="stun" then "stun" elif (.rule_set // [] | index("geoip-ir")) then "ir" else empty end]==["ir","stun"]'
uci set vpnpool.main.mode=selective; uci commit vpnpool
expect_eq "also with only the chosen sites" "$(ways)" '["proxy","proxy"]'
uci set vpnpool.main.mode=exclude; uci set vpnpool.main.webrtc_protect=0; uci commit vpnpool; up
expect_eq "off: no marks" "$URC $(stun)" "0 0"
expect_eq "off: no rules" "$(ways)" '[]'
uci delete vpnpool.main.webrtc_protect; uci commit vpnpool; up
expect_eq "a configuration without the option: on" "$(stun)" 3
end
begin "dns/redirect-only-when-it-can-be-answered"
: > /tmp/vpnpool/.dns_down; up
expect_true "not while the chosen server is silent" sh -c '! nft list chain inet vpnpool dns'
expect_true "the routing itself stays" nft list chain inet vpnpool prerouting
rm -f /tmp/vpnpool/.dns_down; echo '{}' > /tmp/vpnpool/sing-box.json; up
expect_true "not with a config that has no DNS inbound" sh -c '! nft list chain inet vpnpool dns'
gen > /tmp/vpnpool/sing-box.json; nft add table inet PodkopTable; up
expect_true "not next to podkop" sh -c '! nft list chain inet vpnpool dns'
nft delete table inet PodkopTable; up
expect_true "control: back again" redirected
end
uci set vpnpool.main.client_mode=include; uci add_list vpnpool.main.client=192.168.1.50; uci add_list vpnpool.main.client_dev=aa:bb:cc:dd:ee:01; uci commit vpnpool; up
begin "dns/redirect-only-for-the-chosen-devices"
expect_eq "rc" "$URC" 0
expect_true "IPv4: by address or device" sh -c 'nft list chain inet vpnpool dns | grep -q "ip saddr != @clients ether saddr != @clients_mac return"'
expect_true "IPv6: by device" sh -c 'nft list chain inet vpnpool dns | grep -q "meta nfproto ipv6 ether saddr != @clients_mac return"'
end
sh $LX/route.sh down >/dev/null 2>&1

# ---- the daemon: a silent server gives the devices the router's DNS back ----
reset_state
(
	VPNPOOLD_NO_MAIN=1; . $LX/vpnpoold
	log() { :; }; routing_up() { echo up >> "$DW/ups"; }
	dns_ask() { [ -e "$DW/answers" ]; }
	: > "$DW/ups"; rm -f "$DW/answers"; ROUTED=1; WD_HEALTHY=1
	st() { [ -e "$DNS_DOWN" ] && echo down || echo ok; }
	dns_check 100; dns_check 115; echo "two $(st)"
	dns_check 130; echo "three $(st) $(wc -l < "$DW/ups")"
	: > "$DW/answers"; dns_check 400; echo "back $(st) $(wc -l < "$DW/ups")"
	rm -f "$DW/answers"; WD_HEALTHY=0; dns_check 500; dns_check 600; dns_check 700; echo "deadtunnel $(st)"
	WD_HEALTHY=1; : > "$DNS_DOWN"; uci set vpnpool.main.dns_split=0; dns_check 750; echo "off $(st)"; uci set vpnpool.main.dns_split=1
	killswitch_on() { return 0; }; dns_check 800; dns_check 900; dns_check 1000; echo "killswitch $(st)"
) > "$DW/check.out" 2>/dev/null
begin "dns/daemon-check"
expect_eq "two failures: nothing yet" "$(sed -n 1p "$DW/check.out")" "two ok"
expect_eq "the third: the router's DNS, routing applied once" "$(sed -n 2p "$DW/check.out")" "three down 1"
expect_eq "it answers again: back" "$(sed -n 3p "$DW/check.out")" "back ok 2"
expect_eq "a dead tunnel is not judged" "$(sed -n 4p "$DW/check.out")" "deadtunnel ok"
expect_eq "with the kill-switch nothing goes past the VPN" "$(sed -n 6p "$DW/check.out")" "killswitch ok"
expect_eq "turned off in Settings: the mark is gone, no restart needed" "$(sed -n 5p "$DW/check.out")" "off ok"
end

# ---- set_config / status ----
reset_state
try() { rcall set_config "$(jq -nc --argjson s "$1" '{settings:$s}')"; printf '%s' "$R" | jq -r 'if .ok then "ok" else (.errors | to_entries | map(.key + "=" + .value) | join(",")) end'; }
begin "dns/set_config"
expect_eq "a custom server without an address" "$(try '{"dns_vpn":"custom"}')" dns_vpn_server=bad_dns
expect_eq "a DoH address for plain DNS" "$(try '{"dns_direct":"custom","dns_direct_proto":"udp","dns_direct_server":"https://dns.example.com/dns-query"}')" dns_direct_server=bad_dns
expect_eq "not an address" "$(try '{"dns_direct_server":"8.8.8"}')" dns_direct_server=bad_dns
expect_eq "Shecan is for direct sites only" "$(try '{"dns_vpn":"shecan"}')" dns_vpn=bad_value
expect_eq "nothing written" "$(uci -q get vpnpool.main.dns_vpn)" cloudflare
expect_eq "DoH" "$(try '{"dns_vpn":"custom","dns_vpn_proto":"doh","dns_vpn_server":"https://dns.example.com/dns-query"}')" ok
expect_eq "the protocol alone no longer fits it" "$(try '{"dns_vpn_proto":"dot"}')" dns_vpn_server=bad_dns
expect_eq "address with a port" "$(try '{"dns_direct":"custom","dns_direct_proto":"udp","dns_direct_server":"10.202.10.10:5353"}')" ok
expect_eq "IPv6" "$(try '{"dns_direct_server":"[2620:fe::fe]:53"}')" ok
end
rcall status
begin "dns/status"
expect_jq "WebRTC: on by itself" "$R" '.settings.webrtc_protect==true'
expect_jq "the choices" "$R" '.settings | .dns_split==true and .dns_vpn=="custom" and .dns_vpn_proto=="doh" and .dns_direct_server=="[2620:fe::fe]:53"'
end
