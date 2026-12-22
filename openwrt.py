"""AP con OpenWrt: qué se les pide por SSH y cómo se interpreta.

De momento solo lectura: ninguna orden de este fichero cambia nada en el AP. No se conecta a nada por sí mismo:
server.py ejecuta las órdenes y le pasa el texto. La salida va en bloques que empiezan por «@@nombre»; un bloque
que falte (un paquete que ese AP no tiene) deja sus datos vacíos, no da error.
"""
import json
import re
import shlex

MARK = "@@openwrt\n"
# /proc/ubnthal solo existe con el firmware de Ubiquiti, que también deriva de OpenWrt.
IS_OPENWRT = "[ -f /etc/openwrt_release ] && [ ! -d /proc/ubnthal ]"
# MAC con la que el AP sale en la tabla ARP: la del puente de la LAN
_BASE = ("echo @@openwrt; echo @@mac; cat /sys/class/net/br-lan/address 2>/dev/null || cat /sys/class/net/eth0/address; "
         "echo @@board; ubus call system board; echo @@info; ubus call system info; "
         "echo @@wireless; ubus call network.wireless status; echo @@uci; uci -X show wireless; ")
_IFACES = ("for h in $(ubus list 'hostapd.*' 2>/dev/null); do i=${h#hostapd.}; "
           "echo \"@@if $i info\"; ubus call iwinfo info \"{\\\"device\\\":\\\"$i\\\"}\"; "
           "echo \"@@if $i assoc\"; ubus call iwinfo assoclist \"{\\\"device\\\":\\\"$i\\\"}\"; "
           "%s done; ")
_STATS = ("echo \"@@if $i clients\"; ubus call $h get_clients; "
          "echo \"@@if $i survey\"; ubus call iwinfo survey \"{\\\"device\\\":\\\"$i\\\"}\"; "
          "echo \"@@if $i bytes\"; cat /sys/class/net/$i/statistics/tx_bytes /sys/class/net/$i/statistics/rx_bytes; ")
INFO_CMD = "{ " + _BASE + _IFACES % "" + "} 2>/dev/null; true"
STATS_CMD = ("{ " + _BASE + "echo @@cpu; head -n 1 /proc/stat; echo @@hosts; ubus call luci-rpc getHostHints; "
             + _IFACES % _STATS + "} 2>/dev/null; true")
BACKUP_CMD = "uci export"

COUNTRIES = {"ES": "España", "FR": "Francia", "PT": "Portugal", "DE": "Alemania", "GB": "Reino Unido", "US": "Estados Unidos"}
BANDS = {"2g": "2,4 GHz", "5g": "5 GHz", "6g": "6 GHz"}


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
    """«uci -X show wireless» → {sección: {".type": tipo, opción: valor}} (en el orden del fichero)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"wireless\.([^.=]+)(?:\.([^.=]+))?=(.*)", line)
        if not m:
            continue
        try:
            val = " ".join(shlex.split(m[3]))
        except ValueError:
            val = m[3].strip("'")
        out.setdefault(m[1], {})[m[2] or ".type"] = val
    return out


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
    cfg, live = uci_dict(b.get("uci", "")), js(b.get("wireless"))
    air = {dev: js(x.get("info")) for dev, x in b["if"].items()}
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
            nets.append({"ssid": w.get("ssid", ""), "mode": w.get("mode", "ap"), "security": security(w.get("encryption")),
                         "hidden": w.get("hidden") == "1", "isolate": w.get("isolate") == "1", "network": w.get("network", ""),
                         "enabled": r.get("disabled") != "1" and w.get("disabled") != "1", "up": dev in air, "ifname": dev,
                         "clients": len(js(b["if"].get(dev, {}).get("assoc")).get("results") or [])})
        on = next((air[n["ifname"]] for n in nets if n["up"]), {})
        mhz = integer(on.get("frequency"))
        width = re.search(r"\d+$", on.get("htmode") or r.get("htmode") or "")
        radios.append({"name": name, "band": band_of(mhz) or r.get("band", ""), "enabled": r.get("disabled") != "1",
                       "up": bool(on), "channel": integer(on.get("channel")), "channel_cfg": r.get("channel", "auto"), "mhz": mhz,
                       "width": width[0] if width else "", "txpower": integer(on.get("txpower")),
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
               "uptime": integer(info.get("uptime")) or 0, "radios": radios}, info


def summarize(ip, user, out):
    """Datos de la pestaña «Puntos de acceso». Las claves de las WiFi se quedan aquí: la página no las necesita."""
    _, ap, _ = read(out)
    nets = [n for r in ap["radios"] for n in r["nets"] if n["enabled"] and n["mode"] == "ap"]
    cc = next((r["country"] for r in ap["radios"] if r["country"]), "")
    chans = [str(r["channel"]) for r in ap["radios"] if r["channel"]]
    return {"ip": ip, "platform": "openwrt", "user": user, **ap,
            "ssid": " · ".join(dict.fromkeys(n["ssid"] for n in nets)) or "WiFi apagada",
            "channel": " · ".join(chans) or "—", "country": cc, "country_name": COUNTRIES.get(cc, cc or "sin país")}


_prev = {}   # (mac, qué) -> contadores de la lectura anterior: CPU y uso del canal salen de la diferencia


def ratio(key, part, total):
    """% de part sobre total desde la lectura anterior; None la primera vez o si los contadores han vuelto a cero."""
    old = _prev.get(key)
    _prev[key] = (part, total)
    if not old or total <= old[1] or part < old[0]:
        return None
    return round(min(100.0, 100 * (part - old[0]) / (total - old[1])), 1)


def stats(out):
    """Como parse_dump() con los AP de Ubiquiti: (ap, clientes). Con más de una radio, «cu» queda vacío y el uso del
    canal va en ap["radios"], porque cada banda tiene el suyo. OpenWrt no calcula la satisfacción."""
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
                    "uptime": integer(c.get("connected_time")), "satisfaction": None})
    cpu = [int(x) for x in b.get("cpu", "").split()[1:9] if x.isdigit()]   # user nice system idle iowait irq softirq steal
    mem = info.get("memory") or {}
    total, free = mem.get("total"), mem.get("available", mem.get("free"))
    sigs = [c["signal"] for c in clients if c["signal"] is not None]
    on = [r for r in ap["radios"] if r["up"]]
    one = len(ap["radios"]) == 1
    return {"num_sta": len(clients), "tx_bytes": tx, "rx_bytes": rx,
            "cpu": ratio((mac, "cpu"), sum(cpu) - cpu[3] - cpu[4], sum(cpu)) if len(cpu) >= 5 else None,
            "mem": round(100 * (total - free) / total, 1) if total and free is not None else None,
            "uptime": ap["uptime"], "sat": None, "cu": round(on[0]["cu"]) if one and on and on[0]["cu"] is not None else None,
            "noise": on[0]["noise"] if on else None, "sig": round(sum(sigs) / len(sigs)) if sigs else None,
            "channel": on[0]["channel"] if on else None, "tx_power": on[0]["txpower"] if on else None,
            "essids": sorted({n["ssid"] for r in on for n in r["nets"] if n["up"]}), "hostname": ap["hostname"],
            "model": ap["model"], "mac": mac,
            "radios": [] if one else [{"band": r["band_name"], "channel": r["channel"], "num_sta": r["num_sta"],
                                       "cu": None if r["cu"] is None else round(r["cu"])} for r in on]}, clients
