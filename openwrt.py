"""AP con OpenWrt: qué se les pide por SSH y cómo se interpreta.

No se conecta a nada por sí mismo: server.py ejecuta las órdenes y le pasa el texto. La salida va en bloques que empiezan por «@@nombre»; un bloque
que falte (un paquete que ese AP no tiene) deja sus datos vacíos, no da error.
"""
import ipaddress
import json
import re
import shlex

MARK = "@@openwrt\n"
# /proc/ubnthal solo existe con el firmware de Ubiquiti, que también deriva de OpenWrt.
IS_OPENWRT = "[ -f /etc/openwrt_release ] && [ ! -d /proc/ubnthal ]"
# MAC con la que el AP sale en la tabla ARP: la del puente de la LAN
_BASE = ("echo @@openwrt; echo @@mac; cat /sys/class/net/br-lan/address 2>/dev/null || cat /sys/class/net/eth0/address; "
         "echo @@board; ubus call system board; echo @@info; ubus call system info; "
         "echo @@wireless; ubus call network.wireless status; echo @@uci; uci -X show wireless; uci -X show system; uci -X show network; ")
_IFACES = ("for h in $(ubus list 'hostapd.*' 2>/dev/null); do i=${h#hostapd.}; "
           "echo \"@@if $i info\"; ubus call iwinfo info \"{\\\"device\\\":\\\"$i\\\"}\"; "
           "echo \"@@if $i assoc\"; ubus call iwinfo assoclist \"{\\\"device\\\":\\\"$i\\\"}\"; "
           "%s done; ")
_STATS = ("echo \"@@if $i clients\"; ubus call $h get_clients; "
          "echo \"@@if $i survey\"; ubus call iwinfo survey \"{\\\"device\\\":\\\"$i\\\"}\"; "
          "echo \"@@if $i bytes\"; cat /sys/class/net/$i/statistics/tx_bytes /sys/class/net/$i/statistics/rx_bytes; ")
# Lo que admite cada radio (también apagada), el LED de estado, si hay un cambio a medio confirmar y cómo está la red del AP
_CAPS = ("echo @@uci2; uci -X show firewall; uci -X show dhcp; echo @@ifaces; ubus call network.interface dump; "
         "echo @@services; for s in firewall dnsmasq; do /etc/init.d/$s enabled && echo $s; done; "
         "pgrep -f 'dnsmasq[.]conf' >/dev/null && echo dns; nft list chain inet fw4 forward_uinvitados | grep -q 192.168.0.0 && echo filter; "
         "echo @@switch; uci -q get network.@switch_vlan[0].device >/dev/null && swconfig dev switch0 help | head -n 1; "
         "for r in $(uci -q show wireless | sed -n 's/^wireless\\.\\([^.=]*\\)=wifi-device$/\\1/p'); do "
         "for w in info freqlist txpowerlist; do echo \"@@if $r cap_$w\"; ubus call iwinfo $w \"{\\\"device\\\":\\\"$r\\\"}\"; done; done; "
         "echo @@led; [ -f /lib/functions/leds.sh ] && ( . /lib/functions/leds.sh; get_dt_led running ); "
         "echo @@led_off; uci -q get system.uapman_led.sysfs; "
         "echo @@change; ls -d /tmp/uapman.*/pending /tmp/uapman.*/reverted; ")
# Nombres de los clientes: los dicen al pedir su IP, y esas peticiones llegan a todos los AP. Las apunta el dnsmasq que ya trae
# OpenWrt, en un proceso aparte que solo vive en memoria: con ese rango (de una red que no existe) y dhcp-ignore no contesta a
# nadie. Si uapman deja de leerlo, se cierra solo al llenar 256 KB (ulimit). No se arranca si el propio AP reparte las IP de la LAN.
# Para no perder ninguna mientras se leen, hay dos ficheros: antes de cerrar un proceso ya escucha el otro.
_NAMES = ("D=/tmp/uapman-dhcp; echo @@dhcp; if [ \"$(uci -q get dhcp.lan.ignore)\" = 1 ] || ! uci -q get dhcp.lan >/dev/null; then "
          "run() { ( ulimit -f 512; exec dnsmasq -k --conf-file=/dev/null --port=0 --interface=br-lan --bind-interfaces "
          "--dhcp-range=192.0.2.0,static --dhcp-ignore=tag:!nadie --dhcp-leasefile=/dev/null --pid-file= --dumpfile=$D.$1 "
          "--dumpmask=0x1000 --log-facility=- ) >/dev/null 2>&1 </dev/null & }; "
          "out() { [ -s $D.$1 ] && { hexdump -ve '1/1 \"%02x\"' $D.$1 | head -c 200000; echo; }; rm -f $D.$1; }; "
          "A=$(pgrep -f 'dumpfile=/tmp/uapman[-]dhcp.0'); B=$(pgrep -f 'dumpfile=/tmp/uapman[-]dhcp.1'); "
          "if [ -z \"$A$B\" ]; then out 0; out 1; run 0; "
          "else if [ -n \"$A\" ]; then N=0; M=1; P=$A; else N=1; M=0; P=$B; fi; "
          "[ -n \"$A\" ] && [ -n \"$B\" ] && { kill $B; out 1; }; "   # no debería: una lectura anterior se cortó a medias
          "[ $(wc -c < $D.$N) -gt 24 ] && { rm -f $D.$M; run $M; sleep 1; "   # 24: la cabecera; hay peticiones que leer
          "[ -s $D.$M ] && { kill $P; out $N; }; }; fi; fi; ")
INFO_CMD = "{ " + _BASE + _CAPS + _IFACES % "" + "} 2>/dev/null; true"
STATS_CMD = ("{ " + _BASE + "echo @@cpu; head -n 1 /proc/stat; echo @@hosts; ubus call luci-rpc getHostHints; " + _NAMES
             + _IFACES % _STATS + "} 2>/dev/null; true")
BACKUP_CMD = "uci export"

ISO = {"724": "ES", "250": "FR", "620": "PT", "276": "DE", "826": "GB", "840": "US"}   # como los numera Ubiquiti
COUNTRIES = {"ES": "España", "FR": "Francia", "PT": "Portugal", "DE": "Alemania", "GB": "Reino Unido", "US": "Estados Unidos"}
BANDS = {"2g": "2,4 GHz", "5g": "5 GHz", "6g": "6 GHz"}
PACKAGES = ("wireless", "system", "network", "firewall", "dhcp")   # los ficheros de /etc/config que se pueden cambiar
MAX_NETS = 3   # además de la principal
GUEST, GUEST_ZONE, GUEST_BR = "uapman_guest", "uinvitados", "br-uguest"
# Lo que no pueden ver los invitados: las redes privadas, la de los operadores y las direcciones locales
PRIVATE = ["192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16"]


def either(owrt_cmd, ubnt_cmd):
    """Una sola conexión para los dos firmwares: el propio AP decide qué orden le toca."""
    return f"if {IS_OPENWRT}; then {owrt_cmd}; else {ubnt_cmd}; fi"


def is_openwrt(out):
    return out.startswith(MARK)


def blocks(out):
    """{"board": texto, …, "if": {"phy0-ap0": {"info": texto, …}}}"""
    b, cur = {"if": {}}, None
    for line in out.splitlines():
        if line.startswith("@@if "):
            _, dev, what = line.split(" ", 2)
            tgt, cur = b["if"].setdefault(dev, {}), what
            tgt[cur] = ""
        elif line.startswith("@@"):
            tgt, cur = b, line[2:]
            tgt[cur] = ""
        elif cur:
            tgt[cur] += line + "\n"
    return b


def js(text):
    try:
        d = json.loads(text or "")
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def integer(x):
    return x if isinstance(x, int) and not isinstance(x, bool) else None


def uci_dict(text):
    """Salida de «uci -X show» → {paquete: {sección: {".type": tipo, opción: valor}}}, en el orden del fichero. Las listas
    quedan separadas por espacios."""
    out = {p: {} for p in PACKAGES}
    for line in text.splitlines():
        m = re.match(r"(wireless|system|network|firewall|dhcp)\.([^.=]+)(?:\.([^.=]+))?=(.*)", line)
        if not m:
            continue
        try:
            val = " ".join(shlex.split(m[4]))
        except ValueError:
            val = m[4].strip("'")
        out[m[1]].setdefault(m[2], {})[m[3] or ".type"] = val
    return out


def config_text(out):
    """La configuración leída con INFO_CMD, tal cual la da uci."""
    b = blocks(out)
    return b.get("uci", "") + b.get("uci2", "")


def config(out):
    return uci_dict(config_text(out))


def technical(out):
    """Lo que se compara clave por clave con la copia guardada: lo que uapman maneja, no toda la red del AP."""
    return "\n".join(x for x in config_text(out).splitlines() if re.match(r"wireless\.|system\.|\w+\.uapman_", x))


def section(pkg, kind):
    """Primera sección de ese tipo: (nombre, opciones)."""
    return next(((k, v) for k, v in pkg.items() if v.get(".type") == kind), ("", {}))


def band_of(mhz):
    return None if not mhz else "2g" if mhz < 3000 else "5g" if mhz < 5925 else "6g"


def security(enc):
    e = (enc or "none").lower()
    if e in ("none", "owe"):
        return "abierta" if e == "none" else "abierta cifrada (OWE)"
    if e.startswith("sae-mixed"):
        return "WPA2/WPA3"
    if e.startswith("sae"):
        return "WPA3"
    if e.startswith("psk-mixed"):
        return "WPA/WPA2"
    if e.startswith("psk2"):
        return "WPA2"
    return "WPA" if e.startswith("psk") else e


def read(out):
    """Lo común a las dos lecturas: identidad del AP, radios y redes (con lo configurado y lo que está en el aire)."""
    b = blocks(out)
    board, info = js(b.get("board")), js(b.get("info"))
    mac = (b.get("mac") or "").strip().lower()
    uci = uci_dict(b.get("uci", ""))
    cfg, live = uci["wireless"], js(b.get("wireless"))
    air = {dev: js(x.get("info")) for dev, x in b["if"].items() if "info" in x}
    ifname = {i.get("section"): i.get("ifname") for r in live.values() if isinstance(r, dict)
              for i in r.get("interfaces", [])}
    radios = []
    for name, r in cfg.items():
        if r.get(".type") != "wifi-device":
            continue
        nets = []
        for sec, w in cfg.items():
            if w.get(".type") != "wifi-iface" or name not in w.get("device", "").split():
                continue
            dev = ifname.get(sec)
            nets.append({"id": sec, "ssid": w.get("ssid", ""), "mode": w.get("mode", "ap"), "security": security(w.get("encryption")),
                         "key": w.get("key", "") if re.match("psk|sae", w.get("encryption", "")) else "",
                         "hidden": w.get("hidden") == "1", "isolate": w.get("isolate") == "1", "network": w.get("network", ""),
                         "enabled": r.get("disabled") != "1" and w.get("disabled") != "1", "up": dev in air, "ifname": dev,
                         "clients": len(js(b["if"].get(dev, {}).get("assoc")).get("results") or [])})
        on = next((air[n["ifname"]] for n in nets if n["up"]), {})
        mhz = integer(on.get("frequency"))
        width = re.search(r"\d+$", on.get("htmode") or r.get("htmode") or "")
        width_cfg = re.search(r"\d+$", r.get("htmode", ""))
        cap = {k: js(v) for k, v in b["if"].get(name, {}).items()}
        radios.append({"name": name, "band": band_of(mhz) or r.get("band", ""), "enabled": r.get("disabled") != "1",
                       "up": bool(on), "channel": integer(on.get("channel")), "channel_cfg": r.get("channel", "auto"), "mhz": mhz,
                       "width": width[0] if width else "", "width_cfg": width_cfg[0] if width_cfg else "", "htmode": r.get("htmode", ""),
                       "htmodes": cap.get("cap_info", {}).get("htmodes") or [], "channels": channels(cap.get("cap_freqlist", {})),
                       "txpowers": sorted({x["dbm"] for x in cap.get("cap_txpowerlist", {}).get("results") or [] if integer(x.get("dbm"))}),
                       "pending": bool((live.get(name) or {}).get("pending")), "txpower": integer(on.get("txpower")),
                       "txpower_cfg": r.get("txpower", "auto"), "country": r.get("country", ""),
                       "noise": integer(on.get("noise")), "nets": nets})
    radios.sort(key=lambda r: list(BANDS).index(r["band"]) if r["band"] in BANDS else 9)
    for r in radios:
        r["band_name"] = BANDS.get(r["band"], r["name"])
    rel = board.get("release") or {}
    return b, {"mac": mac if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac) else "",
               "model": re.sub(r"^Ubiquiti (Networks )?", "", board.get("model") or "") or "?",
               "board": board.get("board_name", ""), "hostname": board.get("hostname", ""),
               "firmware": " ".join(x for x in (rel.get("distribution", "OpenWrt"), rel.get("version", "")) if x),
               "uptime": integer(info.get("uptime")) or 0, "led_name": (b.get("led") or "").strip(),
               "led": not (b.get("led_off") or "").strip(), "radios": radios}, info


def channels(freqlist):
    """Canales que deja usar el país. Se quitan 120–128: por los radares meteorológicos tardan 10 minutos en arrancar."""
    out = []
    for f in freqlist.get("results") or []:
        ch, mhz = integer(f.get("channel")), integer(f.get("mhz")) or 0
        if ch and not f.get("restricted") and not (mhz > 5000 and 120 <= ch <= 128) and ch != 14:
            out.append({"channel": ch, "dfs": 5250 <= mhz <= 5730})
    return out


# ---------- los mismos ajustes que con el firmware de Ubiquiti ----------
# fields() da los nombres que usan la página, el inventario y la comparación (ssid, channel, nets…). La primera banda usa
# los nombres de siempre; la segunda, con sufijo (channel_5g). Una red que emite igual en las dos bandas es una sola.

def ordered_radios(cfg):
    """[(radio, sufijo)]: primero 2,4 GHz."""
    names = [k for k, v in cfg.items() if v.get(".type") == "wifi-device"]
    names.sort(key=lambda k: list(BANDS).index(cfg[k].get("band")) if cfg[k].get("band") in BANDS else 9)
    out = []
    for n in names:
        sfx = "" if not out else "_" + (cfg[n].get("band") or n)
        out.append((n, sfx if sfx not in [x for _, x in out] else "_" + n))
    return out


def networks(cfg):
    """Redes WiFi del AP: [{"id": "sección+sección", "ssid", "psk", "open", "on", "bands", …}]. La primera es la principal."""
    out = []
    for name, _ in ordered_radios(cfg):
        for sec, w in cfg.items():
            if w.get(".type") != "wifi-iface" or name not in w.get("device", "").split() or w.get("mode", "ap") != "ap":
                continue
            enc = w.get("encryption") or "none"
            is_open = enc in ("none", "owe")
            guest, vlan = w.get("network") == GUEST, re.fullmatch(r"uapman_v(\d+)", w.get("network", ""))
            x = {"ssid": w.get("ssid", ""), "psk": w.get("key", "") if re.match("psk|sae", enc) else "", "open": is_open,
                 "guest": guest, "isolate": guest or w.get("isolate") == "1", "hidden": w.get("hidden") == "1", "vlan": vlan[1] if vlan else "",
                 "on": w.get("disabled") != "1" and cfg[name].get("disabled") != "1", "security": security(enc),
                 "network": w.get("network", "")}
            band = cfg[name].get("band", "")
            same = next((o for o in out if band not in o["bands"] and all(o[k] == v for k, v in x.items())), None)
            if same:
                same["id"] += "+" + sec
                same["bands"].append(band)
            else:
                out.append({"id": sec, "bands": [band], **x})
    return out


def fields(uci):
    w, (_, sy), (_, ntp), lan = uci["wireless"], section(uci["system"], "system"), section(uci["system"], "timeserver"), uci["network"].get("lan", {})
    nets, radios = networks(w), ordered_radios(w)
    main = nets[0] if nets else {}
    first = w.get(main.get("id", "").split("+")[0], {})
    cc = next((w[r]["country"] for r, _ in radios if w[r].get("country")), "")
    static = lan.get("proto") == "static"
    addr, _, bits = (lan.get("ipaddr", "").split() or [""])[0].partition("/")
    mask = lan.get("netmask", "")
    if bits.isdigit() and int(bits) <= 32:
        n = (0xffffffff << (32 - int(bits))) & 0xffffffff
        mask = ".".join(str(n >> x & 255) for x in (24, 16, 8, 0))
    dns = lan.get("dns", "").split() + ["", ""]
    f = {"name": sy.get("hostname", "OpenWrt"), "led": "sysfs" not in uci["system"].get("uapman_led", {}),
         "tz": sy.get("zonename") or "UTC", "ntp": ntp.get("server", "") if ntp.get("enabled", "1") == "1" else "",
         "country": next((k for k, v in ISO.items() if v == cc), cc),
         "ssid": main.get("ssid", ""), "psk": main.get("psk", ""), "hidden": main.get("hidden", False),
         "isolate": main.get("isolate", False), "on": main.get("on", False), "main_bands": main.get("bands", []),
         "dtim": first.get("dtim_period", "2"), "uapsd": first.get("uapsd") == "1", "mcast": first.get("multicast_to_unicast") == "1",
         "macfilter": first["macfilter"] if first.get("macfilter") in ("allow", "deny") else "off",
         "macs": sorted(first.get("maclist", "").lower().split()),
         "syslog_ip": sy.get("log_ip", "") if sy.get("log_remote") != "0" else "", "syslog_port": sy.get("log_port", "514"),
         "ipmode": "static" if static else "dhcp", "ip": addr if static else "", "netmask": mask if static else "",
         "gateway": lan.get("gateway", "") if static else "", "dns1": dns[0] if static else "", "dns2": dns[1] if static else "",
         "nets": [{k: v for k, v in n.items() if k not in ("security", "network")} for n in nets[1:]]}
    for name, sfx in radios:
        c = w[name]
        width = re.search(r"\d+$", c.get("htmode", ""))
        f.update({"channel" + sfx: "0" if c.get("channel", "auto") == "auto" else c["channel"],
                  "width" + sfx: width[0] if width else "20", "txpower" + sfx: c.get("txpower", "auto")})
    return f


def summarize(ip, user, out):
    """Datos de la pestaña «Puntos de acceso», con la misma forma que los de un AP de Ubiquiti. Lleva las claves WiFi, como
    con ellos: la página las muestra."""
    b, ap, _ = read(out)
    uci = uci_dict(b.get("uci", ""))
    f, nets = fields(uci), networks(uci["wireless"])
    live = {r["name"]: r for r in ap["radios"]}
    radios = []
    for name, sfx in ordered_radios(uci["wireless"]):
        r = live[name]
        widths = sorted({m[1] for m in (re.fullmatch(r"[A-Z]+(\d+)", x) for x in r["htmodes"]) if m}, key=int)
        radios.append({"sfx": sfx, "widths": widths, **{k: r[k] for k in ("band", "band_name", "up", "channel", "width", "txpower", "channels", "txpowers")}})
    chans = [str(r["channel"]) for r in radios if r["channel"]]
    clients = {n["id"]: n["clients"] for r in ap["radios"] for n in r["nets"]}
    cc = ISO.get(f["country"], f["country"])
    return {"ip": ip, "platform": "openwrt", "user": user, **{k: ap[k] for k in ("mac", "model", "board", "hostname", "firmware", "uptime", "led_name")},
            "ssid": f["ssid"], "psk": f["psk"], "hidden": f["hidden"], "channel": f["channel"] if radios else "0",
            "channel_now": " · ".join(chans), "country": f["country"], "country_name": COUNTRIES.get(cc, cc or "sin país"),
            "adv": {k: v for k, v in f.items() if k not in ("name", "ssid", "psk", "hidden", "country")}, "radios": radios,
            "nets_info": [{"security": n["security"], "bands": [BANDS.get(x, x) for x in n["bands"]], "network": n["network"],
                           "clients": sum(clients.get(i, 0) for i in n["id"].split("+"))} for n in nets]}


_prev = {}   # (mac, qué) -> contadores de la lectura anterior: CPU y uso del canal salen de la diferencia


def ratio(key, part, total):
    """% de part sobre total desde la lectura anterior; None la primera vez o si los contadores han vuelto a cero."""
    old = _prev.get(key)
    _prev[key] = (part, total)
    if not old or total <= old[1] or part < old[0]:
        return None
    return round(min(100.0, 100 * (part - old[0]) / (total - old[1])), 1)


def dhcp_names(text):
    """{mac: nombre} de las peticiones DHCP que ha apuntado el AP (en hexadecimal). Vienen de la red: nada se da por bueno."""
    try:
        d = bytes.fromhex(text.strip()[:len(text.strip()) // 2 * 2])
    except ValueError:
        return {}
    names, at = {}, d.find(b"\x63\x82\x53\x63")   # la marca que precede a las opciones, a 236 bytes del principio
    while at >= 0:
        head, i = d[at - 236:at] if at >= 236 else b"", at + 4
        at = d.find(b"\x63\x82\x53\x63", i)
        if head[:3] != b"\1\1\6":   # petición de un equipo con dirección Ethernet
            continue
        while i + 1 < len(d) and d[i] != 255:
            if d[i] == 0:
                i += 1
                continue
            if d[i] == 12:
                name = re.sub(r"[^\w. -]", "", d[i + 2:i + 2 + d[i + 1]].decode("utf-8", "ignore")).strip()[:63]
                if name:
                    names[":".join(f"{x:02x}" for x in head[28:34])] = name
            i += 2 + d[i + 1]
    return names


def quality(key, signal, tx):
    """Satisfacción estimada de un cliente, de 0 a 100. OpenWrt no la calcula y la fórmula de Ubiquiti no es pública: aquí sale
    de la señal, y baja si el AP tiene que repetir muchos envíos o los pierde. Repeticiones y pérdidas, desde la lectura anterior."""
    if signal is None:
        return None
    clamp = lambda x: max(0.0, min(1.0, x))
    now = tuple(integer(tx.get(k)) for k in ("packets", "retries", "failed"))
    old, bad = _prev.get(key), 1.0
    if None not in now:
        sent, again, lost = (a - b for a, b in zip(now, old[0])) if old else (0, 0, 0)
        if min(sent, again, lost) < 0:   # se ha vuelto a conectar: los contadores han empezado de cero
            old, sent = None, 0
        if sent >= 30:   # con menos, un par de repeticiones pesarían demasiado
            bad = (1 - 0.4 * clamp((again / (sent + again) - 0.15) / 0.45)) * (1 - 0.6 * clamp(lost / sent / 0.05))
            _prev[key] = (now, bad)
        elif old:   # casi sin tráfico: vale lo último que se midió, y se siguen acumulando envíos
            bad = old[1]
        else:
            _prev[key] = (now, 1.0)
    return round((100 - 80 * clamp((-65 - signal) / 25)) * bad)   # buena hasta −65 dBm; casi inservible a −90


def stats(out):
    """Como parse_dump() con los AP de Ubiquiti: (ap, clientes). Con más de una radio, «cu» queda vacío y el uso del
    canal va en ap["radios"], porque cada banda tiene el suyo. La satisfacción es una estimación: ver quality()."""
    b, ap, info = read(out)
    mac, clients, tx, rx = ap["mac"], [], 0, 0
    hints = {m.lower(): h for m, h in js(b.get("hosts")).items() if isinstance(h, dict)}
    for r in ap["radios"]:
        r["cu"], r["num_sta"] = None, 0
        for n in r["nets"]:
            d = b["if"].get(n["ifname"])
            if d is None:
                continue
            if r["cu"] is None:
                s = next((s for s in js(d.get("survey")).get("results") or [] if s.get("mhz") == r["mhz"]), {})
                busy, active = integer(s.get("busy_time")), integer(s.get("active_time"))
                if busy is not None and active:
                    r["cu"] = ratio((mac, r["name"], r["mhz"]), busy, active)
            counters = [int(x) for x in d.get("bytes", "").split() if x.isdigit()]
            if len(counters) == 2:
                tx, rx = tx + counters[0], rx + counters[1]
            more = {m.lower(): c for m, c in (js(d.get("clients")).get("clients") or {}).items()}
            for c in js(d.get("assoc")).get("results") or []:
                cm = str(c.get("mac", "")).lower()
                h, x, ctx, crx = hints.get(cm, {}), more.get(cm, {}), c.get("tx") or {}, c.get("rx") or {}
                xb = x.get("bytes") or {}
                first = lambda *v: next((i for i in map(integer, v) if i is not None), None)
                r["num_sta"] += 1
                clients.append({
                    "mac": cm, "hostname": h.get("name", ""), "ip": next(iter(h.get("ipaddrs") or []), ""),
                    "essid": n["ssid"], "band": r["band_name"], "signal": integer(c.get("signal")), "noise": integer(c.get("noise")),
                    "tx_rate": first(ctx.get("rate")), "rx_rate": first(crx.get("rate")),  # kbit/s
                    "tx_bytes": first(xb.get("tx"), ctx.get("bytes")), "rx_bytes": first(xb.get("rx"), crx.get("bytes")),
                    "uptime": integer(c.get("connected_time")),
                    "satisfaction": quality((mac, r["name"], cm), integer(c.get("signal")), ctx)})
    names = dhcp_names(b.get("dhcp", ""))
    cpu = [int(x) for x in b.get("cpu", "").split()[1:9] if x.isdigit()]   # user nice system idle iowait irq softirq steal
    mem = info.get("memory") or {}
    total, free = mem.get("total"), mem.get("available", mem.get("free"))
    sigs = [c["signal"] for c in clients if c["signal"] is not None]
    sats = [c["satisfaction"] for c in clients if c["satisfaction"] is not None]
    on = [r for r in ap["radios"] if r["up"]]
    one = len(ap["radios"]) == 1
    return {"num_sta": len(clients), "tx_bytes": tx, "rx_bytes": rx,
            "cpu": ratio((mac, "cpu"), sum(cpu) - cpu[3] - cpu[4], sum(cpu)) if len(cpu) >= 5 else None,
            "mem": round(100 * (total - free) / total, 1) if total and free is not None else None,
            "uptime": ap["uptime"], "sat": round(sum(sats) / len(sats)) if sats else None, "cu": round(on[0]["cu"]) if one and on and on[0]["cu"] is not None else None,
            "noise": on[0]["noise"] if on else None, "sig": round(sum(sigs) / len(sigs)) if sigs else None,
            "channel": on[0]["channel"] if on else None, "tx_power": on[0]["txpower"] if on else None,
            "essids": sorted({n["ssid"] for r in on for n in r["nets"] if n["up"]}), "hostname": ap["hostname"],
            "model": ap["model"], "mac": mac, "names": names,
            "radios": [] if one else [{"band": r["band_name"], "channel": r["channel"], "num_sta": r["num_sta"],
                                       "cu": None if r["cu"] is None else round(r["cu"])} for r in on]}, clients


# ---------- cambios ----------
# Un cambio se aplica así: copia de lo que hay en /tmp del AP, temporizador que la restaura, cambio y recarga de la
# WiFi (sin reiniciar). Si uapman vuelve a entrar y ve lo esperado, confirma; si no, el propio AP vuelve a lo anterior.
# «pending» se renombra al confirmar o al restaurar: solo uno de los dos puede hacerlo.

REVERT_AFTER = 120   # segundos; un canal con radar (DFS) necesita 60 solo para arrancar
NAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class Invalid(Exception):
    pass


def quote(v):
    if not v.isprintable():
        raise Invalid("hay caracteres no válidos")
    return "'" + v.replace("'", "'\\''") + "'"


def ipv4(text, kind=ipaddress.ip_address):
    try:
        x = kind(text)
        return x if x.version == 4 else None
    except ValueError:
        return None


def without_ids(f):
    """Los ajustes sin los nombres internos de las redes, que pueden cambiar al borrar otra."""
    return {**f, "nets": [{k: v for k, v in n.items() if k != "id"} for n in f["nets"]]}


def simulate(uci, cmds):
    """Cómo queda la configuración con esas órdenes: lo que debe leerse después."""
    new = {p: {k: dict(v) for k, v in secs.items()} for p, secs in uci.items()}
    for op, pkg, sec, opt, val in cmds:
        if op == "delete":
            new[pkg].pop(sec) if opt is None else new[pkg][sec].pop(opt)
        elif opt is None:
            new[pkg][sec] = {".type": val}
        elif op == "add_list" and new[pkg][sec].get(opt):
            new[pkg][sec][opt] += " " + val
        else:
            new[pkg][sec][opt] = val
    return new


def render(cmds):
    out = []
    for op, pkg, sec, opt, val in cmds:
        path = f"{pkg}.{sec}" + (f".{opt}" if opt else "")
        out.append(f"{op} {path}" + ("" if op == "delete" else "=" + quote(val)))
    return "\n".join(out) + "\n"


def own(uci):
    """Secciones de la red de invitados y de las VLAN: {(paquete, sección): opciones}. Las crea y las borra uapman."""
    return {(p, k): v for p in ("network", "firewall", "dhcp") for k, v in uci[p].items() if k.startswith("uapman_")}


def lan_ports(uci):
    """Puertos de cable del puente de la LAN: (puente, [puertos])."""
    name = uci["network"].get("lan", {}).get("device", "")
    dev = next((v for v in uci["network"].values() if v.get(".type") == "device" and v.get("name") == name and v.get("type") == "bridge"), {})
    return dev, dev.get("ports", "").split()


def infrastructure(uci, b, ip):
    """Lo que necesitan las redes WiFi de uci además de sí mismas: {(paquete, sección): opciones}. Las listas son listas.

    Invitados: red propia del AP con sus IP; salen a Internet por la LAN con la dirección del AP, y el cortafuegos corta las
    redes privadas. VLAN: un puente con el cable etiquetado, donde el AP no tiene dirección."""
    nets, had, out = networks(uci["wireless"]), own(uci), {}
    if any(n["guest"] for n in nets):
        zone = next((v["name"] for v in uci["firewall"].values() if v.get(".type") == "zone" and "lan" in v.get("network", "").split()), None)
        if not zone or not {"firewall", "dnsmasq"} <= set(b.get("services", "").split()):
            raise Invalid("la red de invitados necesita el cortafuegos y el servidor DHCP del AP (firewall y dnsmasq), y alguno está "
                          "desactivado: actívalos en LuCI")
        addr = had.get(("network", GUEST), {}).get("ipaddr")
        if not addr:
            addr = "172.29.77.1" if ip.startswith("10.77.0.") else "10.77.0.1"
        rule = {".type": "rule", "src": GUEST_ZONE}
        out.update({
            ("network", GUEST + "_dev"): {".type": "device", "name": GUEST_BR, "type": "bridge", "bridge_empty": "1", "ipv6": "0"},
            ("network", GUEST): {".type": "interface", "device": GUEST_BR, "proto": "static", "ipaddr": addr, "netmask": "255.255.255.0"},
            ("dhcp", GUEST): {".type": "dhcp", "interface": GUEST, "start": "10", "limit": "240", "leasetime": "2h", "force": "1",
                              "dhcpv4": "server", "dhcpv6": "disabled", "ra": "disabled"},
            ("firewall", GUEST): {".type": "zone", "name": GUEST_ZONE, "network": [GUEST], "input": "REJECT", "output": "ACCEPT", "forward": "REJECT"},
            ("firewall", GUEST + "_dhcp"): {**rule, "name": "uapman: DHCP de invitados", "family": "ipv4", "proto": "udp", "dest_port": "67", "target": "ACCEPT"},
            ("firewall", GUEST + "_dns"): {**rule, "name": "uapman: DNS de invitados", "family": "ipv4", "proto": "tcp udp", "dest_port": "53", "target": "ACCEPT"},
            ("firewall", GUEST + "_lan"): {**rule, "name": "uapman: invitados sin red local", "dest": "*", "family": "ipv4", "proto": "all",
                                           "dest_ip": PRIVATE, "target": "REJECT"},
            ("firewall", GUEST + "_v6"): {**rule, "name": "uapman: invitados sin IPv6", "dest": "*", "family": "ipv6", "proto": "all", "target": "REJECT"},
            ("firewall", GUEST + "_fwd"): {".type": "forwarding", "src": GUEST_ZONE, "dest": zone, "family": "ipv4"},
            ("firewall", GUEST + "_nat"): {".type": "nat", "name": "uapman: salida de invitados", "src": zone, "src_ip": addr[:-1] + "0/24",
                                           "family": "ipv4", "proto": "all", "target": "MASQUERADE"}})
    for vid in sorted({n["vlan"] for n in nets if n["vlan"]}, key=int):
        dev, ports = lan_ports(uci)
        m = re.fullmatch(r"(eth\d+)(?:\.(\d+))?", ports[0]) if len(ports) == 1 else None
        if not m or dev.get("vlan_filtering") == "1":
            raise Invalid("la red por cable de este AP no es la habitual: no puedo añadirle VLAN con seguridad")
        name = f"uapman_v{vid}"
        if m[2]:   # el cable pasa por el switch del AP: también hay que dejar pasar la VLAN por él
            sw = next((v for v in uci["network"].values() if v.get(".type") == "switch_vlan" and v.get("vlan") == m[2]), None)
            if vid == m[2]:
                raise Invalid(f"la VLAN {vid} es la que usa el AP por dentro: elige otra")
            if not sw or "AR8327" not in b.get("switch", ""):   # otros modelos no mezclan tráfico con y sin etiqueta en un puerto
                raise Invalid("el switch de este AP no permite añadir VLAN sin cortar su propia conexión")
            out[("network", name + "_sw")] = {".type": "switch_vlan", "device": sw["device"], "vlan": vid,
                                              "ports": " ".join(x.rstrip("t") + "t" for x in sw.get("ports", "").split())}
        out[("network", name + "_dev")] = {".type": "device", "name": f"br-uv{vid}", "type": "bridge", "ports": [f"{m[1]}.{vid}"], "ipv6": "0"}
        out[("network", name)] = {".type": "interface", "device": f"br-uv{vid}", "proto": "none"}
    return out


def plan(out, changes, check_ssid, check_psk, host_re, timezones, ip=""):
    """Valida los cambios de la página contra lo que tiene el AP. Devuelve (órdenes, lo que debe tener después, nombres de lo
    que cambia)."""
    b, ap, _ = read(out)
    uci = config(out)
    w, now, nets = uci["wireless"], fields(uci), networks(uci["wireless"])
    live = {r["name"]: r for r in ap["radios"]}
    sfx = {x: n for n, x in ordered_radios(w)}
    cmds = []

    def put(pkg, sec, opt, v):
        old = uci[pkg].get(sec, {}).get(opt)
        if v is None:
            if old is not None:
                cmds.append(("delete", pkg, sec, opt, None))
        elif isinstance(v, list):
            put(pkg, sec, opt, None)
            cmds.extend(("add_list", pkg, sec, opt, x) for x in v)
        elif old != v:
            cmds.append(("set", pkg, sec, opt, v))

    def secure(n, psk, secs=None):
        """Cambia la contraseña de una red; None = dejarla abierta."""
        for sec in secs or n["id"].split("+"):
            enc = w[sec].get("encryption") or "none"
            if not re.match(r"none$|owe$|psk|sae", enc):
                raise Invalid(f"la red «{n['ssid']}» usa otro tipo de seguridad: se cambia en LuCI")
            put("wireless", sec, "key", psk)
            if psk is None:
                put("wireless", sec, "encryption", "none")
            elif enc in ("none", "owe"):
                put("wireless", sec, "encryption", "psk2")

    def network(n, x, secs=None):
        """Lleva la red n a lo que dice x (solo las claves que trae)."""
        secs = secs or n["id"].split("+")
        for k in ("hidden", "isolate", "on"):
            if k in x and not isinstance(x[k], bool):
                raise Invalid("petición no válida")
        if "ssid" in x and x["ssid"] != n["ssid"]:
            for sec in secs:
                put("wireless", sec, "ssid", check_ssid(str(x["ssid"])))
        for k in ("hidden", "isolate"):
            if k in x and x[k] != n[k]:
                for sec in secs:
                    put("wireless", sec, k, "1" if x[k] else "0")
                    if k == "isolate":   # y tampoco entre bandas ni con otras redes aisladas
                        put("wireless", sec, "bridge_isolate", "1" if x[k] else None)
        if "on" in x:
            on.update({sec: x["on"] for sec in secs})

    on = {sec: n["on"] for n in nets for sec in n["id"].split("+")}   # sección → encendida; al final, las que quedan
    before = dict(on)
    radio_of = {sec: next(r for r in sfx.values() if r in w[sec].get("device", "").split()) for sec in on}
    gone = []
    main = nets[0] if nets else None
    text = lambda k: str(changes[k]).strip()
    for k in changes:
        if k not in now:
            raise Invalid("ese ajuste no existe en este AP: recarga la página")
        if isinstance(now[k], bool) and not isinstance(changes[k], bool):
            raise Invalid("petición no válida")
        if k in ("ssid", "psk", "hidden", "isolate", "on", "dtim", "uapsd", "mcast", "macfilter", "macs") and not main:
            raise Invalid("este AP no tiene ninguna red WiFi creada")

    sys_id = section(uci["system"], "system")[0]
    if "name" in changes:
        if not NAME_RE.fullmatch(text("name")):
            raise Invalid("nombre del AP no válido: letras, números y guiones (máx. 63, sin espacios)")
        put("system", sys_id, "hostname", text("name"))
    if changes.get("led", now["led"]) != now["led"]:
        if not ap["led_name"]:
            raise Invalid("no se sabe cuál es el LED de estado de este AP")
        if changes["led"]:
            cmds.append(("delete", "system", "uapman_led", None, None))
        else:
            cmds.append(("set", "system", "uapman_led", None, "led"))
            for o, v in (("name", "uapman: LED apagado"), ("sysfs", ap["led_name"]), ("trigger", "none"), ("default", "0")):
                cmds.append(("set", "system", "uapman_led", o, v))
    if "tz" in changes and text("tz") != now["tz"]:
        if text("tz") not in timezones:
            raise Invalid("zona horaria no soportada")
        put("system", sys_id, "zonename", text("tz"))
        put("system", sys_id, "timezone", timezones[text("tz")] or "UTC")
    if "ntp" in changes and text("ntp") != now["ntp"]:
        hosts, sec = re.split(r"[\s,]+", text("ntp")) if text("ntp") else [], section(uci["system"], "timeserver")[0]
        if any(not host_re.fullmatch(h) for h in hosts) or len(hosts) > 8:
            raise Invalid("servidor NTP no válido")
        if not sec:
            raise Invalid("este AP no tiene la hora por red configurada: actívala en LuCI")
        if hosts:
            put("system", sec, "server", hosts)
        put("system", sec, "enabled", "1" if hosts else "0")
    if any(k in changes and text(k) != now[k] for k in ("syslog_ip", "syslog_port")):
        to, port = (text(k) if k in changes else now[k] for k in ("syslog_ip", "syslog_port"))
        if to and (not ipv4(to) or not port.isdigit() or not 1 <= int(port) <= 65535):
            raise Invalid("la IP o el puerto del servidor de registros no son válidos")
        put("system", sys_id, "log_ip", to or None)
        put("system", sys_id, "log_port", str(int(port)) if to else None)
        put("system", sys_id, "log_proto", "udp" if to else None)
        put("system", sys_id, "log_remote", None)
    ipkeys = ("ipmode", "ip", "netmask", "gateway", "dns1", "dns2")
    if any(k in changes and text(k) != now[k] for k in ipkeys):
        v = {k: text(k) if k in changes else now[k] for k in ipkeys}
        if not lan_ports(uci)[1] or uci["network"]["lan"].get("proto") not in ("dhcp", "static"):
            raise Invalid("la red de este AP no es la habitual: cambia su dirección en LuCI")
        if v["ipmode"] == "static":
            net = ipv4(f"{v['ip']}/{v['netmask']}", ipaddress.ip_interface)
            gw, dns = ipv4(v["gateway"]), [x for x in (v["dns1"], v["dns2"]) if x]
            if not net or not gw or not all(ipv4(x) for x in dns):
                raise Invalid("IP, máscara, puerta de enlace o DNS no válidos")
            if gw not in net.network or gw == net.ip or net.ip in (net.network.network_address, net.network.broadcast_address):
                raise Invalid("la puerta de enlace debe estar en la misma red que la IP")
            if not dns:
                raise Invalid("pon al menos un servidor DNS")
            guest = uci["network"].get(GUEST, {}).get("ipaddr")
            if guest and ipaddress.ip_network(guest + "/24", False).overlaps(net.network):
                raise Invalid("esa red es la que usa el AP para los invitados: quita antes la red de invitados")
            put("network", "lan", "proto", "static")
            for k, x in (("ipaddr", str(net.ip)), ("netmask", str(net.netmask)), ("gateway", str(gw)), ("dns", dns)):
                put("network", "lan", k, x)
            if "lan" in uci["dhcp"]:   # con IP fija, OpenWrt repartiría direcciones en la red de casa
                put("dhcp", "lan", "ignore", "1")
        elif v["ipmode"] == "dhcp":
            put("network", "lan", "proto", "dhcp")
            for k in ("ipaddr", "netmask", "gateway", "dns", "broadcast"):
                put("network", "lan", k, None)
        else:
            raise Invalid("modo de IP no válido")
    if "country" in changes and text("country") != now["country"]:
        if text("country") not in ISO:
            raise Invalid("país no soportado")
        for name in sfx.values():
            put("wireless", name, "country", ISO[text("country")])

    for x, name in sfx.items():
        c, r = w[name], live[name]
        if "channel" + x in changes and text("channel" + x) != now["channel" + x]:
            v = text("channel" + x)
            if v != "0" and v not in [str(o["channel"]) for o in r["channels"]]:
                raise Invalid(f"el canal {v} no se puede usar en {r['band_name']}")
            put("wireless", name, "channel", "auto" if v == "0" else v)
        if "width" + x in changes and text("width" + x) != now["width" + x]:
            v, fam = text("width" + x), re.sub(r"\d+$", "", c.get("htmode", ""))
            mode = next((m for m in [fam + v] + r["htmodes"][::-1] if m in r["htmodes"] and re.fullmatch(rf"[A-Z]+{re.escape(v)}", m)), None)
            if not mode:
                raise Invalid(f"este AP no admite {v} MHz en {r['band_name']}")
            put("wireless", name, "htmode", mode)
        if "txpower" + x in changes and text("txpower" + x) != now["txpower" + x]:
            v = text("txpower" + x)
            if v != "auto" and v not in [str(o) for o in r["txpowers"]]:
                raise Invalid(f"potencia no válida en {r['band_name']}")
            put("wireless", name, "txpower", None if v == "auto" else v)

    if main:
        network(main, {k: changes[k] for k in ("ssid", "hidden", "isolate", "on") if k in changes})
        if "psk" in changes and str(changes["psk"]) != now["psk"]:
            secure(main, check_psk(str(changes["psk"])))
        secs = main["id"].split("+")
        if "dtim" in changes and text("dtim") != now["dtim"]:
            if not text("dtim").isdigit() or not 1 <= int(text("dtim")) <= 255:
                raise Invalid("DTIM no válido (1–255)")
            for sec in secs:
                put("wireless", sec, "dtim_period", str(int(text("dtim"))))
        for k, opt in (("uapsd", "uapsd"), ("mcast", "multicast_to_unicast")):
            if k in changes and changes[k] != now[k]:
                for sec in secs:
                    put("wireless", sec, opt, "1" if changes[k] else "0")
        if "macfilter" in changes or "macs" in changes:
            pol = str(changes.get("macfilter", now["macfilter"]))
            raw = changes.get("macs", now["macs"])
            if pol not in ("off", "deny", "allow") or not isinstance(raw, list):
                raise Invalid("filtro MAC no válido")
            macs = sorted({str(m).strip().lower().replace("-", ":") for m in raw if str(m).strip()})
            if any(not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", m) for m in macs) or len(macs) > 128:
                raise Invalid("hay una MAC no válida en el filtro")
            if pol == "allow" and not macs:
                raise Invalid("con «permitir solo las de la lista» hace falta al menos una MAC")
            if (pol, macs) != (now["macfilter"], now["macs"]):
                for sec in secs:
                    put("wireless", sec, "macfilter", None if pol == "off" else pol)
                    put("wireless", sec, "maclist", macs)
    bands = {}   # banda → su radio
    for name in sfx.values():
        bands.setdefault(w[name].get("band", ""), name)
    fresh = lambda: next(f"uapman_w{i}" for i in range(1, 99) if f"uapman_w{i}" not in w and f"uapman_w{i}" not in radio_of)
    main_secs = main["id"].split("+") if main else []
    if "main_bands" in changes and changes["main_bands"] != now["main_bands"]:
        want = changes["main_bands"]
        if not main or not isinstance(want, list) or not want or any(z not in bands for z in want) or len(set(want)) != len(want):
            raise Invalid("banda no válida en la red principal")
        have = {w[radio_of[sec]].get("band", ""): sec for sec in main_secs}
        first = simulate(uci, cmds)["wireless"][main_secs[0]]   # con los demás cambios ya puestos
        gone += [sec for z, sec in have.items() if z not in want]
        main_secs = [sec for z, sec in have.items() if z in want]
        for z in want:
            if z in have:
                continue
            sec = fresh()
            cmds.append(("set", "wireless", sec, None, "wifi-iface"))
            for k, v in {**first, "device": bands[z]}.items():
                if k == "maclist":
                    cmds.extend(("add_list", "wireless", sec, k, m) for m in v.split())
                elif k not in (".type", "disabled"):
                    cmds.append(("set", "wireless", sec, k, v))
            radio_of[sec], on[sec] = bands[z], on[main["id"].split("+")[0]]
            main_secs.append(sec)
    if "nets" in changes:
        want, left = changes["nets"], {n["id"]: n for n in nets[1:]}
        if not main:
            raise Invalid("este AP no tiene ninguna red WiFi creada")
        if not isinstance(want, list) or not all(isinstance(x, dict) for x in want):
            raise Invalid("lista de redes no válida")
        if len(want) > max(MAX_NETS, len(left)):
            raise Invalid(f"como mucho {MAX_NETS} redes adicionales por AP")
        for x in want:
            n, guest, vlan = left.pop(x.get("id"), None), x.get("guest") is True, str(x.get("vlan") or "").strip()
            ssid, psk = check_ssid(str(x.get("ssid") or "")), None if x.get("open") else str(x.get("psk") or "")
            if vlan and not (re.fullmatch(r"[0-9]{1,4}", vlan) and 2 <= int(vlan) <= 4094):
                raise Invalid(f"VLAN no válida en «{ssid}»: entre 2 y 4094, o vacía")
            if vlan and guest:
                raise Invalid(f"«{ssid}»: en los AP con OpenWrt los invitados ya van en su propia red; elige invitados o VLAN, no las dos cosas")
            on_bands = x.get("bands", n["bands"] if n else list(bands))
            if not isinstance(on_bands, list) or not on_bands or any(z not in bands for z in on_bands) or len(set(on_bands)) != len(on_bands):
                raise Invalid(f"banda no válida en «{ssid}»")
            y = {"ssid": ssid, "hidden": x.get("hidden", False), "isolate": True if guest else x.get("isolate", False), "on": x.get("on", True)}
            if any(not isinstance(v, bool) for k, v in y.items() if k != "ssid"):
                raise Invalid("petición no válida")
            where = GUEST if guest else f"uapman_v{int(vlan)}" if vlan else "lan"
            have = {w[radio_of[sec]].get("band", ""): sec for sec in n["id"].split("+")} if n else {}
            keep = [sec for z, sec in have.items() if z in on_bands]
            gone += [sec for z, sec in have.items() if z not in on_bands]
            if keep:
                network(n, y, keep)
                if (psk is None) != n["open"] or (psk or "") != n["psk"]:
                    secure(n, None if psk is None else check_psk(psk), keep)
                if (guest, str(int(vlan)) if vlan else "") != (n["guest"], n["vlan"]):
                    for sec in keep:
                        put("wireless", sec, "network", where)
            for z in on_bands:
                if z in have:
                    continue
                sec = fresh()
                enc = w[next(iter(have.values()))].get("encryption", "") if n and not n["open"] else ""
                if n and not n["open"] and not re.match("psk|sae", enc):
                    raise Invalid(f"la red «{n['ssid']}» usa otro tipo de seguridad: se cambia en LuCI")
                new = {"device": bands[z], "mode": "ap", "network": where if not n or guest or vlan or n["guest"] or n["vlan"] else n["network"] or "lan",
                       "ssid": ssid, "encryption": "none" if psk is None else enc or "psk2"}
                if psk is not None:
                    new["key"] = check_psk(psk)
                new.update({k: "1" for k in ("hidden", "isolate") if y[k]})
                if y["isolate"]:
                    new["bridge_isolate"] = "1"
                cmds.append(("set", "wireless", sec, None, "wifi-iface"))
                cmds.extend(("set", "wireless", sec, k, v) for k, v in new.items())
                radio_of[sec], on[sec] = bands[z], y["on"]
        gone += [sec for n in left.values() for sec in n["id"].split("+")]
    for sec in gone:
        on.pop(sec)
    # Para la página, una red está encendida o no. En OpenWrt cuentan la red y su radio: la radio sigue a sus redes.
    if on != before:
        for name in sfx.values():
            here = {sec: v for sec, v in on.items() if radio_of[sec] == name}
            for sec, v in here.items():
                if (w.get(sec, {}).get("disabled") != "1") != v:
                    put("wireless", sec, "disabled", "0" if v else "1")
            if here and (w[name].get("disabled") != "1") != any(here.values()):
                put("wireless", name, "disabled", "0" if any(here.values()) else "1")
    # Las secciones sin nombre se numeran por orden: borrar una cambia el de las siguientes. Por eso, al final y de atrás adelante.
    cmds = [c for c in cmds if c[2] not in gone]
    cmds += [("delete", "wireless", sec, None, None) for sec in reversed(list(w)) if sec in gone]

    new, had = simulate(uci, cmds), own(uci)
    need = infrastructure(new, b, ip) if "nets" in changes else had
    for key in had:
        if key not in need:
            cmds.append(("delete", *key, None, None))
    for key, o in need.items():
        flat = {k: " ".join(v) if isinstance(v, list) else v for k, v in o.items()}
        if had.get(key) == flat:
            continue
        if key in had:
            cmds.append(("delete", *key, None, None))
        cmds.append(("set", *key, None, o[".type"]))
        for k, v in o.items():
            if k != ".type":
                cmds.extend([("add_list", *key, k, i) for i in v] if isinstance(v, list) else [("set", *key, k, v)])

    new = simulate(uci, cmds)
    after = fields(new)
    # La principal es la primera red de la primera banda: si deja de serlo, sus ajustes pasarían a ser los de otra.
    if main and not set(networks(new["wireless"])[0]["id"].split("+")) & set(main_secs):
        raise Invalid(f"la red principal tiene que seguir en {BANDS[next(iter(bands))]} mientras haya otras redes en esa banda")
    for name, x in ordered_radios(new["wireless"]):
        if after["width" + x] == "40" and after["channel" + x] == "165":
            raise Invalid("el canal 165 solo admite 20 MHz")
        names = [v["ssid"] for v in new["wireless"].values() if v.get(".type") == "wifi-iface" and name in v.get("device", "").split() and v.get("disabled") != "1"]
        if len(names) > 8:
            raise Invalid(f"demasiadas redes en {live[name]['band_name']}")
        if len(names) != len(set(names)):
            raise Invalid(f"hay dos redes encendidas con el mismo nombre en {live[name]['band_name']}")
    return cmds, {"fields": without_ids(after), "own": own(new)}, sorted({f"{c[1]}.{c[2]}" + (f".{c[3]}" if c[3] else "") for c in cmds})


def apply_cmd(token, led, pw_hash=None, packages=("wireless", "system")):
    """Orden que aplica por stdin las órdenes uci. token (hexadecimal) distingue este cambio de otros. packages: lo que se cambia."""
    d, files = f"/tmp/uapman.{token}", [p for p in PACKAGES if p in packages]
    each = lambda fmt, sep: sep.join(fmt.format(p) for p in files)
    led_do = (f"L=/sys/class/leds/{shlex.quote(led)}; echo none > $L/trigger; "
              "if [ -n \"$(uci -q get system.uapman_led.sysfs)\" ]; then echo 0; else echo 255; fi > $L/brightness; ") if led else ""
    net = {"network", "firewall", "dhcp"} & set(files)
    reload_ = f"/etc/init.d/system reload; /etc/init.d/sysntpd reload; {led_do}"
    if "system" in files:   # el envío de registros solo se reinicia si cambia: al hacerlo se pierden los que guarda el AP
        reload_ += (f"L=$(uci show system | grep '\\.log_'); [ \"$L\" = \"$(cat {d}/log)\" ] || {{ /etc/init.d/log restart; "
                    f"echo \"$L\" > {d}/log; }}; ")
    if net:
        reload_ += "/etc/init.d/network reload; sleep 3; /etc/init.d/firewall restart; /etc/init.d/dnsmasq restart; "
    reload_ += "wifi reload; "
    restore = (f"mv {d}/pending {d}/reverted || exit 0; cp -p {each(d + '/{}', ' ')} /etc/config/; "
               + (f"cat {d}/shadow > /etc/shadow; " if pw_hash else "")
               + f"rm -f {each(d + '/{}', ' ')} {d}/shadow {d}/batch; sync; {reload_}")
    # Si cambia la red, esta conexión puede cortarse: se contesta antes de recargar
    go = f"( trap '' HUP; sleep 1; {reload_}) >/dev/null 2>&1 </dev/null & echo APLICADO; " if net else f"( {reload_}) >/dev/null 2>&1; echo APLICADO; "
    return (f"ls /tmp/uapman.*/pending >/dev/null 2>&1 && {{ echo OCUPADO; exit 0; }}; "
            f"[ -z \"$({each('uci changes {}', '; ')})\" ] || {{ echo SUCIO; exit 0; }}; "
            f"rm -rf /tmp/uapman.*; umask 077; mkdir {d} && cp -p {each('/etc/config/{}', ' ')} "
            + ("/etc/shadow " if pw_hash else "") + f"{d}/ && cat > {d}/batch && touch {d}/pending || {{ echo FALLO; exit 0; }}; "
            f"uci show system | grep '\\.log_' > {d}/log; "
            f"cat > {d}/restore <<'FIN_UAPMAN'\n{restore}\nFIN_UAPMAN\n"
            f"( trap '' HUP; sleep {REVERT_AFTER}; sh {d}/restore ) >/dev/null 2>&1 </dev/null &\n"
            f"if E=$(uci batch < {d}/batch 2>&1) && [ -z \"$E\" ] && {each('uci commit {}', ' && ')}"
            + (f" && awk -F: -v OFS=: -v h={shlex.quote(pw_hash)} '$1==\"root\"{{$2=h}}1' {d}/shadow > {d}/shadow.new"
               f" && grep -q '^root:.' {d}/shadow.new && cat {d}/shadow.new > /etc/shadow && rm {d}/shadow.new" if pw_hash else "")
            + f"; then {go}"
            f"else {each('uci revert {}', '; ')}; sh {d}/restore >/dev/null 2>&1; rm -rf {d}; echo FALLO; echo \"$E\"; fi")


def confirm_cmd(token):
    d = f"/tmp/uapman.{token}"
    return f"if mv {d}/pending {d}/ok 2>/dev/null; then sync; rm -rf {d}; echo CONFIRMADO; else echo TARDE; fi"


def outcome(out, token, want):
    """Tras un cambio: "reverted", "wait" (aún no está todo como se pidió) u "ok"."""
    b, ap, _ = read(out)
    if f"/tmp/uapman.{token}/reverted" in b.get("change", ""):
        return "reverted"
    uci = config(out)
    if without_ids(fields(uci)) != want["fields"] or own(uci) != want["own"]:
        return "wait"
    ifaces = {i.get("interface"): i for i in js(b.get("ifaces")).get("interface") or []}
    if any(not ifaces.get(k, {}).get("up") for (p, k), v in want["own"].items() if v[".type"] == "interface"):
        return "wait"
    if ("network", GUEST) in want["own"] and not {"dns", "filter"} <= set(b.get("services", "").split()):
        return "wait"   # sin el filtro, los invitados verían la red de casa
    if want["fields"]["ipmode"] == "static" and want["fields"]["ip"] not in [a.get("address") for a in ifaces.get("lan", {}).get("ipv4-address") or []]:
        return "wait"
    for r in ap["radios"]:
        if r["pending"]:
            return "wait"
        for n in r["nets"]:
            if n["mode"] != "ap":
                continue
            if n["enabled"] != n["up"]:
                return "wait"
            if n["up"] and js(b["if"][n["ifname"]].get("info")).get("ssid") != n["ssid"]:
                return "wait"
        if r["up"] and (not r["channel"] or r["channel_cfg"] not in ("auto", str(r["channel"]))):
            return "wait"
    return "ok"


def locate_cmd(led, on):
    if not led:
        return None
    base = f"L=/sys/class/leds/{shlex.quote(led)}; "
    if on:
        return base + "echo timer > $L/trigger && echo 150 > $L/delay_on && echo 150 > $L/delay_off && echo HECHO"
    return (base + "echo none > $L/trigger; if [ -n \"$(uci -q get system.uapman_led.sysfs)\" ]; then echo 0; else echo 255; fi "
            "> $L/brightness && echo HECHO")


# ---------- redes vecinas ----------
SCAN_CMD = ("{ echo @@openwrt; for h in $(ubus list 'hostapd.*'); do i=${h#hostapd.}; p=${i%%-*}; case \" $D \" in *\" $p \"*) continue;; esac; "
            "D=\"$D $p\"; echo \"@@if $i scan\"; ubus -t 40 call iwinfo scan \"{\\\"device\\\":\\\"$i\\\"}\"; done; } 2>/dev/null; true")


def scan(out):
    """Redes a la vista, con los mismos datos que da un AP de Ubiquiti y la banda."""
    nets = []
    for x in blocks(out)["if"].values():
        for n in js(x.get("scan")).get("results") or []:
            ch, mhz, ht, vht = integer(n.get("channel")), integer(n.get("mhz")), n.get("ht_operation") or {}, n.get("vht_operation") or {}
            if not ch or not mhz:
                continue
            side = {"above": 2, "below": -2}.get(ht.get("secondary_channel_offset"), 0)
            bw, centre = (40, ch + side) if side else (20, ch)
            if integer(vht.get("channel_width")) in (80, 160, 8080) and integer(vht.get("center_freq_1")):
                bw, centre = 80 if vht["channel_width"] != 160 else 160, vht["center_freq_1"]
            enc = n.get("encryption") or {}
            wpa = "/".join("WPA" if v == 1 else f"WPA{v}" for v in enc.get("wpa") or [])
            ciphers = "/".join({"ccmp": "AES/CCMP"}.get(c, str(c).upper()) for c in enc.get("ciphers") or [])
            sec = "" if not enc.get("enabled") else f"{wpa} ({ciphers})" if wpa else "WEP"
            nets.append({"essid": n.get("ssid") or "", "bssid": str(n.get("bssid") or "").lower(), "channel": ch, "centre": centre, "bw": bw,
                         "signal": integer(n.get("signal")), "security": sec, "serial": "", "model": "", "band": band_of(mhz)})
    return nets
