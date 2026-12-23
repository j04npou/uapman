#!/usr/bin/ucode
// uapman: apunta en /tmp/uapman-names el nombre que da cada equipo al pedir su IP (DHCP). Solo escucha; no contesta a nadie.
'use strict';
import * as socket from 'socket';
import { writefile, rename } from 'fs';
const FILE = '/tmp/uapman-names', MAX = 200;
let names = {};
// Solo los mensajes a toda la red: los dirigidos al AP (renovaciones de los invitados) siguen llegando a su servidor DHCP
let s = socket.create(socket.AF_INET, socket.SOCK_DGRAM);
if (!s) { warn('socket: ', socket.error(), '\n'); exit(1); }
s.setopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, true);
s.setopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, true);
if (!s.bind({ family: socket.AF_INET, address: '255.255.255.255', port: 67 })) { warn('bind: ', socket.error(), '\n'); exit(1); }
while (true) {
	let d = s.recv(1500);
	if (d == null) break;
	// petición (1) de Ethernet (1, 6) con la marca de DHCP
	if (length(d) < 244 || ord(d, 0) != 1 || ord(d, 1) != 1 || ord(d, 2) != 6 || hexenc(substr(d, 236, 4)) != '63825363') continue;
	let mac = join(':', map([28, 29, 30, 31, 32, 33], (i) => sprintf('%02x', ord(d, i)))), name = null;
	for (let i = 240; i + 1 < length(d) && ord(d, i) != 255; ) {
		if (ord(d, i) == 0) { i++; continue; }
		let n = ord(d, i + 1);
		if (ord(d, i) == 12) name = substr(d, i + 2, n);
		i += 2 + n;
	}
	name = name ? replace(name, /[^A-Za-z0-9._ -]/g, '') : '';
	if (!length(name) || names[mac] == name) continue;
	delete names[mac];
	names[mac] = substr(name, 0, 63);
	if (length(names) > MAX) delete names[keys(names)[0]];
	writefile(FILE + '.tmp', join('', map(keys(names), (m) => `${m} ${names[m]}\n`)));
	rename(FILE + '.tmp', FILE);
}
