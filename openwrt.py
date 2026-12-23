"""AP con OpenWrt: qué se les pide por SSH y cómo se interpreta.

No se conecta a nada por sí mismo: server.py ejecuta las órdenes y le pasa el texto. La salida va en bloques que empiezan por «@@nombre»; un bloque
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
# Lo que admite cada radio (también apagada), el LED de estado y si hay un cambio a medio confirmar
_CAPS = ("for r in $(uci -q show wireless | sed -n 's/^wireless\\.\\([^.=]*\\)=wifi-device$/\\1/p'); do "
         "for w in info freqlist txpowerlist; do echo \"@@if $r cap_$w\"; ubus call iwinfo $w \"{\\\"device\\\":\\\"$r\\\"}\"; done; done; "
         "echo @@led; [ -f /lib/functions/leds.sh ] && ( . /lib/functions/leds.sh; get_dt_led running ); "
         "echo @@led_off; uci -q get system.uapman_led.sysfs; "
         "echo @@change; ls -d /tmp/uapman.*/pending /tmp/uapman.*/reverted; ")
INFO_CMD = "{ " + _BASE + _CAPS + _IFACES % "" + "} 2>/dev/null; true"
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


def fields(ap):
    """Los ajustes que se pueden cambiar, tal como están configurados: {nombre: valor}. Las claves WiFi no están."""
    f = {"name": ap["hostname"], "led": ap["led"]}
    for r in ap["radios"]:
        k = f"radio.{r['name']}."
        f[k + "channel"], f[k + "width"], f[k + "txpower"] = r["channel_cfg"], r["width_cfg"], r["txpower_cfg"]
        for n in r["nets"]:
            k = f"net.{n['id']}."
            f.update({k + "enabled": n["enabled"], k + "ssid": n["ssid"], k + "hidden": n["hidden"], k + "isolate": n["isolate"]})
    return f


def plan(out, changes, check_ssid, check_psk):
    """Valida los cambios de la página contra lo que tiene el AP. Devuelve (órdenes uci, campos que debe tener después,
    nombres de lo que cambia)."""
    _, ap, _ = read(out)
    cfg = uci_dict(blocks(out).get("uci", ""))
    now = fields(ap)
    radios = {r["name"]: r for r in ap["radios"]}
    nets = {n["id"]: (r, n) for r in ap["radios"] for n in r["nets"]}
    want, cmds, changed = dict(now), [], []

    def put(path, v):
        cmds.append(f"set {path}={quote(v)}")

    for key, v in changes.items():
        kind, _, rest = key.partition(".")
        sec, _, opt = rest.rpartition(".")
        if key not in now and not (kind == "net" and opt == "key" and sec in nets):
            raise Invalid("ese ajuste no existe en el AP: recarga la página")
        if isinstance(now.get(key), bool):
            if not isinstance(v, bool):
                raise Invalid("petición no válida")
        else:
            v = str(v) if opt in ("ssid", "key") else str(v).strip()
        if now.get(key) == v:
            continue
        path = f"wireless.{sec}"
        if key == "name":
            if not NAME_RE.fullmatch(v):
                raise Invalid("nombre del AP no válido: letras, números y guiones (máx. 63, sin espacios)")
            put("system.@system[0].hostname", v)
        elif key == "led":
            if not ap["led_name"]:
                raise Invalid("no se sabe cuál es el LED de estado de este AP")
            if v:
                cmds.append("delete system.uapman_led")
            else:
                for o in ("led", f"name={quote('uapman: LED apagado')}", f"sysfs={quote(ap['led_name'])}", "trigger='none'", "default='0'"):
                    cmds.append(f"set system.uapman_led{'=' if o == 'led' else '.'}{o}")
        elif kind == "radio":
            r = radios[sec]
            if opt == "channel":
                if v != "auto" and v not in [str(c["channel"]) for c in r["channels"]]:
                    raise Invalid(f"el canal {v} no se puede usar en {r['band_name']}")
                put(path + ".channel", v)
            elif opt == "width":
                fam = re.sub(r"\d+$", "", r["htmode"])
                mode = next((m for m in [fam + v] + r["htmodes"][::-1] if m in r["htmodes"] and re.fullmatch(rf"[A-Z]+{re.escape(v)}", m)), None)
                if not mode:
                    raise Invalid(f"este AP no admite {v} MHz en {r['band_name']}")
                put(path + ".htmode", mode)
            elif v == "auto":
                cmds.append(f"delete {path}.txpower")
            else:
                if v not in [str(x) for x in r["txpowers"]]:
                    raise Invalid(f"potencia no válida en {r['band_name']}")
                put(path + ".txpower", v)
        else:
            _, n = nets[sec]
            if opt == "ssid":
                put(path + ".ssid", check_ssid(v))
            elif opt == "key":
                enc = cfg[sec].get("encryption", "none")
                if not re.match(r"none$|psk|sae", enc):
                    raise Invalid(f"la red «{n['ssid']}» usa otro tipo de seguridad: su clave se cambia en LuCI")
                put(path + ".key", check_psk(v))
                if enc == "none":   # abierta (p. ej. la que trae OpenWrt): con clave pasa a WPA2
                    put(path + ".encryption", "psk2")
                changed.append(key)
                continue
            elif opt == "enabled":
                pass   # abajo, con la radio
            else:
                put(f"{path}.{opt}", "1" if v else "0")
        want[key] = v
        changed.append(key)
    # Para la página una red está encendida o no. En OpenWrt cuentan la red y su radio: la radio sigue a sus redes.
    for r in ap["radios"]:
        keys = [f"net.{n['id']}.enabled" for n in r["nets"]]
        if any(k in changed for k in keys):
            for n, k in zip(r["nets"], keys):
                put(f"wireless.{n['id']}.disabled", "0" if want[k] else "1")
            put(f"wireless.{r['name']}.disabled", "0" if any(want[k] for k in keys) else "1")
        for chan in [want[f"radio.{r['name']}.channel"]]:
            if want[f"radio.{r['name']}.width"] == "40" and chan == "165":
                raise Invalid("el canal 165 solo admite 20 MHz")
        live = [want[f"net.{n['id']}.ssid"] for n in r["nets"] if want[f"net.{n['id']}.enabled"]]
        if len(live) != len(set(live)):
            raise Invalid(f"hay dos redes encendidas con el mismo nombre en {r['band_name']}")
    return cmds, want, changed


def apply_cmd(token, led, pw_hash=None):
    """Orden que aplica por stdin las órdenes uci. token (hexadecimal) distingue este cambio de otros."""
    d = f"/tmp/uapman.{token}"
    led_do = (f"L=/sys/class/leds/{shlex.quote(led)}; echo none > $L/trigger; "
              "if [ -n \"$(uci -q get system.uapman_led.sysfs)\" ]; then echo 0; else echo 255; fi > $L/brightness; ") if led else ""
    reload_ = f"/etc/init.d/system reload; {led_do}wifi reload; "
    restore = (f"mv {d}/pending {d}/reverted || exit 0; cp -p {d}/wireless {d}/system /etc/config/; "
               + (f"cat {d}/shadow > /etc/shadow; " if pw_hash else "")
               + f"rm -f {d}/wireless {d}/system {d}/shadow {d}/batch; sync; {reload_}")
    return (f"ls /tmp/uapman.*/pending >/dev/null 2>&1 && {{ echo OCUPADO; exit 0; }}; "
            "[ -z \"$(uci changes wireless; uci changes system)\" ] || { echo SUCIO; exit 0; }; "
            f"rm -rf /tmp/uapman.*; umask 077; mkdir {d} && cp -p /etc/config/wireless /etc/config/system "
            + ("/etc/shadow " if pw_hash else "") + f"{d}/ && cat > {d}/batch && touch {d}/pending || {{ echo FALLO; exit 0; }}; "
            f"cat > {d}/restore <<'FIN_UAPMAN'\n{restore}\nFIN_UAPMAN\n"
            f"( trap '' HUP; sleep {REVERT_AFTER}; sh {d}/restore ) >/dev/null 2>&1 </dev/null &\n"
            f"if E=$(uci batch < {d}/batch 2>&1) && [ -z \"$E\" ] && uci commit wireless && uci commit system"
            + (f" && awk -F: -v OFS=: -v h={shlex.quote(pw_hash)} '$1==\"root\"{{$2=h}}1' {d}/shadow > {d}/shadow.new"
               f" && grep -q '^root:.' {d}/shadow.new && cat {d}/shadow.new > /etc/shadow && rm {d}/shadow.new" if pw_hash else "")
            + f"; then ( {reload_}) >/dev/null 2>&1; echo APLICADO; "
            f"else uci revert wireless; uci revert system; sh {d}/restore >/dev/null 2>&1; rm -rf {d}; echo FALLO; echo \"$E\"; fi")


def confirm_cmd(token):
    d = f"/tmp/uapman.{token}"
    return f"if mv {d}/pending {d}/ok 2>/dev/null; then sync; rm -rf {d}; echo CONFIRMADO; else echo TARDE; fi"


def outcome(out, token, want):
    """Tras un cambio: "reverted", "wait" (aún no está todo como se pidió) u "ok"."""
    b, ap, _ = read(out)
    if f"/tmp/uapman.{token}/reverted" in b.get("change", ""):
        return "reverted"
    if fields(ap) != want:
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
