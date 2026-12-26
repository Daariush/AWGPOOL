#!/usr/bin/ucode
// vpnpool: the ready-made lists of the versions made for Russian networks -> the Iranian ones.
// Run by migrate.sh (journal). Does nothing unless routing.community names a list this version no
// longer has (common.uc OLD_COMMUNITY); prints one line about what it did.
//   - the untouched starter set ("only the lists that are blocked in Russia go through the VPN", no
//     sites of the user's own) -> the new default: everything through the VPN except Iran;
//   - mode selective otherwise: the mode and the user's own sites stay, every old list gives way
//     to the ones that take its place (OLD_COMMUNITY);
//   - mode exclude: the old lists only go away. They named what goes past the VPN; putting blocked
//     services there would close them.
'use strict';

import { cursor } from 'uci';
import { VALID_COMMUNITY, OLD_COMMUNITY, as_list } from './common.uc';

const STARTER = { telegram: 1, russia_inside: 1 };
let u = cursor();
let have = as_list(u.get('vpnpool', 'routing', 'community'), true);
let old = filter(have, (c) => OLD_COMMUNITY[c] != null);
if (!length(old)) exit(0);

let own = as_list(u.get('vpnpool', 'routing', 'domain'), true);
let exclude = (u.get('vpnpool', 'main', 'mode') == 'exclude');
let now = [], note;
if (!exclude && !length(own) && index(have, 'russia_inside') >= 0 && !length(filter(have, (c) => !STARTER[c]))) {
	u.set('vpnpool', 'main', 'mode', 'exclude');
	note = 'the starter set is replaced: everything goes through the VPN except Iranian sites';
} else {
	for (let c in have) {
		let to = VALID_COMMUNITY[c] ? [ c ] : (exclude ? [] : (OLD_COMMUNITY[c] ?? []));
		for (let t in to) if (index(now, t) < 0) push(now, t);
	}
	note = join(', ', old) + ' -> ' + (length(now) ? join(', ', now) : 'removed');
}
if (length(now)) u.set('vpnpool', 'routing', 'community', now);
else u.delete('vpnpool', 'routing', 'community');
if (!u.commit('vpnpool')) { warn('iranlists: the config could not be written\n'); exit(1); }
print(note, '\n');
