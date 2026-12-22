"""Modo demostración de UAP Manager (UAPMAN_DEMO=1).

Sustituye al recolector: en lugar de leer APs reales por SSH, simula una casa con 4 AP y 14 dispositivos
y escribe las muestras igual que lo haría el recolector, pasando por la misma lógica de alertas del servidor.
Al arrancar por primera vez genera 30 días de historia; después sigue minuto a minuto.

No se conecta a nada: las IP de los AP (192.168.50.x) son inventadas y el servidor bloquea en este modo todas
las acciones que irían a un AP. Para empezar de cero basta con borrar demo-state/stats.db.
"""
import hashlib
import json
import math
import os
import sqlite3
import time

H, D = 3600, 86400
TZ = 3600   # hora de Madrid en invierno (la imagen no trae zonas horarias)
SSID = "Casa"

AP = {
    "S": {"mac": "24:a4:3c:d0:00:11", "name": "Salón", "ip": "192.168.50.11", "ch": 1, "desired": "0",
          "model": "UAP", "board": "BZ2", "cu": 16, "mem": 48},
    "D": {"mac": "24:a4:3c:d0:00:12", "name": "Despacho", "ip": "192.168.50.12", "ch": 6, "desired": "6",
          "model": "UAPv2", "board": "U2Sv2", "cu": 21, "mem": None},
    "P": {"mac": "24:a4:3c:d0:00:13", "name": "Planta alta", "ip": "192.168.50.13", "ch": 11, "desired": "11",
          "model": "UAPv2", "board": "U2Sv2", "cu": 27, "mem": 55},
    "G": {"mac": "24:a4:3c:d0:00:14", "name": "Garaje", "ip": "192.168.50.14", "ch": 6, "desired": "0",
          "model": "UAP", "board": "BZ2", "cu": 11, "mem": 41},
}

# id, MAC, nombre del equipo, IP, señal base en cada AP, alias, nota, tráfico (kbps): ráfaga, reposo, % de ráfagas
CLIENTS = [
    ("laptop", "58:96:1d:4b:72:a0", "LAPTOP-7K2Q", 21, {"D": -52}, "Portátil del trabajo",
     "Portátil de la empresa: no tocar su configuración de red.", (6000, 150, .30)),
    ("ana", "3a:51:c7:0e:94:2d", "Redmi-Note-12", 34, {"S": -50, "D": -63, "P": -57}, "Móvil Ana", "", (4000, 20, .12)),
    ("luis", "6e:20:9b:d3:11:f4", "iPhone-de-Luis", 35, {"S": -55, "P": -52, "G": -76}, "Móvil Luis", "", (3500, 15, .12)),
    ("tv", "a8:23:fe:71:5c:09", "LG-webOS-TV", 40, {"S": -58}, "Tele del salón", "Tele & Chromecast integrado <LG C2>", (7000, 0, 1)),
    ("cast", "f4:f5:d8:2a:90:3b", "Chromecast", 41, {"S": -61}, "", "", (800, 30, .05)),
    ("tablet", "d0:c2:4e:88:01:7a", "Galaxy-Tab-A", 44, {"P": -60}, "", "", (2500, 0, 1)),
    ("printer", "3c:2a:f4:b2:c1:d3", "HPB2C1D3", 50, {"D": -66}, "Impresora", "", (400, 2, .005)),
    ("espw", "48:3f:da:3a:1f:20", "ESP_3A1F20", 60, {"G": -71}, "Enchufe garaje",
     "Sonoff del cargador del coche. Está lejos del AP: de noche pierde señal.", (40, 1, .02)),
    ("esp2", "48:3f:da:9b:2c:11", "ESP_9B2C11", 61, {"G": -64}, "", "", (40, 1, .02)),
    ("thermo", "64:16:66:30:8e:52", "nest-thermostat", 62, {"P": -63}, "Termostato", "", (200, 3, .02)),
    ("switch", "98:41:5c:6d:e0:17", "Nintendo-Switch", 45, {"S": -55}, "", "", (8000, 300, .20)),
    ("mac", "8c:85:90:1f:6b:c4", "MacBook-Luis", 36, {"P": -57, "D": -50}, "Portátil Luis", "", (5000, 100, .25)),
    ("guest", "b2:7e:04:c9:3d:58", "iPhone", 90, {"S": -54}, "", "", (3000, 15, .15)),
    ("echo", "f0:81:73:44:a9:e6", "Echo-Dot-5", 63, {"S": -67}, "Altavoz cocina", "", (300, 15, .06)),
]
CL = {c[0]: c for c in CLIENTS}

# Señal con la que se oyen los AP entre sí (para las redes vecinas)
OWN_SIG = {frozenset("SD"): -62, frozenset("SP"): -66, frozenset("SG"): -78,
           frozenset("DP"): -64, frozenset("DG"): -80, frozenset("PG"): -84}
# Redes de los vecinos: nombre, BSSID, canal, ancho, seguridad, señal en cada AP
EXT = [
    ("MOVISTAR_8A31", "c8:b4:22:8a:31:10", 11, 20, "WPA2 (AES/CCMP)", {"S": -71, "D": -74, "P": -52, "G": -80}),
    ("MiFibra-77C2", "e4:ab:89:77:c2:01", 11, 20, "WPA/WPA2 (TKIP/AES/CCMP)", {"S": -78, "D": -70, "P": -55, "G": -85}),
    ("Vodafone-D41A", "40:0e:85:d4:1a:6e", 9, 40, "WPA2 (AES/CCMP)", {"S": -80, "D": -76, "P": -58, "G": -88}),
    ("Casa-Vecino", "10:7b:44:c0:ff:ee", 11, 20, "WPA2 (AES/CCMP)", {"S": -82, "D": -79, "P": -61, "G": -90}),
    ("DIRECT-5C-HP Laser", "fa:c2:5c:11:00:5c", 13, 20, "WPA2 (AES/CCMP)", {"S": -84, "D": -60, "P": -66, "G": -91}),
    ("Livebox-90F0", "a4:3e:51:90:f0:22", 1, 20, "WPA2 (AES/CCMP)", {"S": -75, "D": -82, "P": -79, "G": -70}),
    ("", "8a:62:79:59:61:d9", 6, 20, "WPA2 (AES/CCMP)", {"S": -86, "D": -81, "P": -88, "G": -77}),
    ("Invitados_Bar_Pepe", "00:1d:7e:aa:20:03", 3, 20, "", {"S": -83, "D": -87, "P": -85, "G": -72}),
    ("ORANGE-B2E4", "5c:e2:8c:b2:e4:90", 6, 20, "WPA2 (AES/CCMP)", {"S": -88, "D": -79, "P": -84, "G": -75}),
    ("TP-Link_E2C8", "b0:be:76:e2:c8:41", 4, 20, "WPA/WPA2 (TKIP/AES/CCMP)", {"S": -81, "D": -85, "P": -83, "G": -86}),
]


# ---- utilidades deterministas: la misma hora da siempre los mismos datos ----
def u(*k):
    return int.from_bytes(hashlib.blake2b(repr(k).encode(), digest_size=8).digest(), "big") / 2 ** 64


def jit(amp, *k):
    return (u(*k) - .5) * 2 * amp


def local(ts):
    t = ts + TZ
    return (t % D) / H, int((t // D + 3) % 7), int(t // D)   # hora decimal, día de la semana (0 = lunes), nº de día


# ---- guion (todo relativo al momento en que se generó la demo, A) ----
def boots(k, A):
    return {"S": [A - 41 * D], "D": [A - n * D for n in (36, 30, 24, 18, 12, 6)], "P": [A - 17 * D - 3 * H],
            "G": [A - 60 * D, A - 5 * D + 3 * H + 25 * 60 - 40, A - 3 * D - 7 * H, A + 45 * 60 - 40]}[k]


def ap_down(k, ts, A):
    return k == "G" and (A - 5 * D + 3 * H <= ts < A - 5 * D + 3 * H + 25 * 60 or A - 35 * 60 <= ts < A + 45 * 60)


def pc_off(ts, A):   # el PC del gestor «apagado»: no hay muestras de nadie
    return A - 2 * D - 5 * H <= ts < A - 2 * D + 2 * H


def boot_of(k, ts, A):
    return max((b for b in boots(k, A) if b <= ts), default=A - 90 * D)


def where(cid, ts, A, up):
    """AP al que está conectado el cliente (o None)."""
    h, wd, dn = local(ts)
    j = jit(.5, cid, dn)
    work = wd < 5
    b = u(cid, ts // 1200)   # se decide a dónde va por bloques de 20 min
    ap = None
    if cid == "laptop":
        ap = "D" if work and 8.5 + j <= h < 18.5 + j else None
    elif cid == "ana":
        if work and 9 + j <= h < 14 + j:
            ap = None
        elif h < 7.3 or h >= 23.2:
            ap = "P"
        elif h < 9:
            ap = "P" if b < .6 else "S"
        else:
            ap = "S" if b < .65 else "D" if b < .82 else "P"
    elif cid == "luis":
        if work and 8 + j <= h < 17.5 + j:
            ap = None
        elif h < 7 or h >= 23.5:
            ap = "P"
        else:
            ap = "S" if b < .5 else "P" if b < .88 else "G"
    elif cid == "tv":
        ap = "S" if 19 + j <= h < 23.9 or (wd >= 5 and 11 <= h < 14) else None
    elif cid == "tablet":
        ap = "P" if 20 + j <= h < 23 else None
    elif cid == "switch":
        ap = "S" if (wd >= 5 and 16 <= h < 20) or (wd == 4 and 18 <= h < 21) else None
    elif cid == "mac":
        on = (work and 18.5 + j <= h < 23.5) or (not work and 10 <= h < 23 and u(cid, ts // 1800, "on") < .85)
        ap = ("P" if b < .7 else "D") if on else None
    elif cid == "guest":
        start = (A + TZ) // D * D - TZ - D + 18 * H   # ayer de 18:00 a 22:30
        ap = "S" if start <= ts < start + 4.5 * H else None
    elif cid == "esp2":
        blk = ts // (2 * H)   # algún corte de pocos minutos de vez en cuando
        off = u(cid, blk, "c") < .25 and (blk * 2 * H + u(cid, blk, "o") * 6000) <= ts < (blk * 2 * H + u(cid, blk, "o") * 6000 + 180 + u(cid, blk, "l") * 240)
        ap = None if off else "G"
    else:
        ap = next(iter(CL[cid][4]))   # siempre conectados a su AP
    if ap and not up[ap]:
        ap = "S" if cid in ("ana", "luis", "mac") else None   # si su AP se cae, los móviles se pasan al salón
    return ap


def signal(cid, ap, ts):
    h = local(ts)[0]
    s = CL[cid][4].get(ap, -70)
    if cid == "espw":   # de día bien, de noche por debajo del umbral de señal débil
        s = -71.5 + 5.5 * math.cos(2 * math.pi * (h - 14) / 24)
    s += 2 * math.sin(ts / 2900 + len(cid)) + jit(2.5, cid, ts // 60, "s")
    return round(s)


def link(s):
    return (144400, 130000) if s > -55 else (72200, 65000) if s > -65 else (39000, 26000) if s > -72 else (13000, 6500)


def new_state(A):
    return {"A": A, "ts": None, "ap": {k: {"boot": None, "tx": 0, "rx": 0} for k in AP}, "cl": {}}


def step(st, ts):
    """Avanza la simulación hasta ts. Devuelve las filas como las escribe el recolector y el «LAST» de cada AP."""
    A = st["A"]
    dt = 60 if st["ts"] is None else max(1, min(3600, ts - st["ts"]))
    st["ts"] = ts
    h, wd, dn = local(ts)
    up = {k: not ap_down(k, ts, A) for k in AP}
    for k in AP:
        b = boot_of(k, ts, A)
        if st["ap"][k]["boot"] != b:   # reinicio: contadores a cero
            st["ap"][k].update(boot=b, tx=0, rx=0)
    per = {k: [] for k in AP}
    for cid, cmac, host, ipn, sigs, *_ , (burst, idle, pb) in CLIENTS:
        ap = where(cid, ts, A, up)
        cur = st["cl"].get(cid)
        if not ap:
            st["cl"].pop(cid, None)
            continue
        if not cur or cur["ap"] != ap or cur["since"] < st["ap"][ap]["boot"]:
            cur = st["cl"][cid] = {"ap": ap, "since": ts - int(u(cid, ts) * 50), "tx": 0, "rx": 0}
        if pb >= 1:
            down = burst * (.6 + .8 * u(cid, ts // 60, "r"))
        else:
            down = burst * (.4 + 1.2 * u(cid, ts // 60, "r")) if u(cid, ts // 60, "b") < pb else idle * (.5 + u(cid, ts // 60, "i"))
        upk = down * .12 + 2
        dtx, drx = int(down * 125 * dt), int(upk * 125 * dt)   # kbit/s → bytes
        cur["tx"] += dtx
        cur["rx"] += drx
        st["ap"][ap]["tx"] += dtx
        st["ap"][ap]["rx"] += drx
        s = signal(cid, ap, ts)
        sat = max(5, min(100, round(100 - max(0, -58 - s) * 2.8 - u(cid, ts // 60, "q") * 4)))
        tr, rr = link(s)
        per[ap].append({"mac": cmac, "hostname": host, "ip": f"192.168.50.{ipn}", "essid": SSID, "signal": s, "noise": -95,
                        "tx_rate": tr, "rx_rate": rr, "tx_bytes": cur["tx"], "rx_bytes": cur["rx"],
                        "uptime": ts - cur["since"], "idletime": int(u(cid, ts) * 20), "satisfaction": sat,
                        "is_11n": True, "_down": down, "_up": upk})
    rows, crows, known, last = [], [], [], {}
    for k, a in AP.items():
        mac = a["mac"]
        if not up[k]:
            rows.append((ts, mac, 0, None, None, None, None, None, None, None, None, None))
            continue
        cl = per[k]
        mbps = sum(c["_down"] + c["_up"] for c in cl) / 1000
        cu = a["cu"] + mbps * 2.2 + jit(4, k, ts // 60, "cu")
        if k == "P" and 20 <= h < 23.2:   # los vecinos del canal 11 por la noche
            cu += 38
        cu = max(0, min(100, round(cu)))
        mem = a["mem"] if a["mem"] is not None else min(93, 62 + 5 * (ts - st["ap"][k]["boot"]) / D)   # fuga de memoria
        mem = round(mem + jit(.4, k, ts // 60, "m"), 1)
        cpu = round(max(1, 2.5 + mbps * 1.3 + jit(1.5, k, ts // 60, "c")), 1)
        sigs = [c["signal"] for c in cl]
        sats = [c["satisfaction"] for c in cl]
        sig = round(sum(sigs) / len(sigs)) if sigs else None
        sat = round(sum(sats) / len(sats)) if sats else None
        uptime = ts - st["ap"][k]["boot"]
        rows.append((ts, mac, 1, len(cl), st["ap"][k]["tx"], st["ap"][k]["rx"], cpu, mem, sat, cu, sig, uptime))
        clean = [{x: v for x, v in c.items() if not x.startswith("_")} for c in cl]
        for c in clean:
            crows.append((ts, c["mac"], mac, c["signal"], c["tx_bytes"], c["rx_bytes"], c["uptime"], c["satisfaction"]))
            known.append((c["mac"], c["hostname"], c["ip"], ts, ts, mac))
        last[mac] = {"ts": ts, "clients": clean, "ap": {
            "ip": a["ip"], "num_sta": len(cl), "tx_bytes": st["ap"][k]["tx"], "rx_bytes": st["ap"][k]["rx"],
            "cpu": cpu, "mem": mem, "uptime": uptime, "sat": sat, "cu": cu, "noise": -96, "sig": sig,
            "channel": a["ch"], "tx_power": 20, "essids": [SSID], "hostname": a["name"], "model": a["model"], "radio": "wifi0"}}
    return rows, crows, known, last


UPSERT = """INSERT INTO clients VALUES (?,?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET
            hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE hostname END,
            ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE ip END,
            last_seen = excluded.last_seen, ap_mac = excluded.ap_mac"""


def write(db, rows, crows, known):
    db.executemany("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    db.executemany("INSERT INTO csamples VALUES (?,?,?,?,?,?,?,?)", crows)
    db.executemany(UPSERT, known)


# ---- redes vecinas ----
def scan_for(k, ts):
    nets = []
    for essid, bssid, ch, bw, sec, sig in EXT:
        nets.append({"essid": essid, "bssid": bssid, "channel": ch, "centre": ch + 2 if bw == 40 else ch, "bw": bw,
                     "signal": sig[k] + round(jit(3, bssid, k, ts // H)), "security": sec, "serial": "", "model": ""})
    for j, a in AP.items():
        if j == k:
            continue
        nets.append({"essid": SSID, "bssid": "26" + a["mac"][2:], "channel": a["ch"], "centre": a["ch"], "bw": 20,
                     "signal": OWN_SIG[frozenset(k + j)] + round(jit(2, j, k, ts // H)), "security": "WPA2 (AES/CCMP)",
                     "serial": a["mac"].replace(":", "").upper(), "model": a["model"]})
    nets.sort(key=lambda n: -n["signal"])
    return {"ts": ts, "channel": AP[k]["ch"], "networks": nets}


def save_scan(S, k, ts):
    os.makedirs(S.SCAN_DIR, mode=0o700, exist_ok=True)
    path = os.path.join(S.SCAN_DIR, AP[k]["mac"].replace(":", "-") + ".json")
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(scan_for(k, ts), f)
    os.replace(path + ".tmp", path)


def fake_scan(S, mac):
    """«Volver a escanear» en la demo: unos segundos de espera y un escaneo nuevo inventado."""
    k = next((k for k, a in AP.items() if a["mac"] == mac), None)
    if not k:
        raise S.APError("ese AP no está en el inventario")
    if mac not in S.LAST:
        raise S.APError("el AP no está en línea")
    time.sleep(3)
    save_scan(S, k, int(time.time()))
    return S.neighbors_for(S.inv_load(mac))


# ---- puesta en marcha ----
def setup(S, A):
    """Inventario, redes vecinas, alias y 30 días de historia. Tarda alrededor de un minuto."""
    t_start = time.time()
    print("demo: generando datos de ejemplo (30 días)…", flush=True)
    for k, a in AP.items():
        S.inv_save({"mac": a["mac"], "added": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(A - 60 * D)),
                    "last_ip": a["ip"], "model": a["model"], "board": a["board"],
                    "firmware": "BZ.qca9342.v4.3.28.11361.210128.2309", "hostname": a["name"],
                    "last_seen": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(A)), "user": "ubnt",
                    "desired": {"name": a["name"], "ssid": SSID, "hidden": False, "channel": a["desired"], "width": "20",
                                "txpower": "auto", "led": True, "country": "724"}})
    save_scan(S, "S", A - 20 * 60)        # reciente
    save_scan(S, "P", A - 2 * H)          # el canal 11 está saturado: recomienda cambiar
    save_scan(S, "D", A - 9 * H)          # antiguo: avisa de que conviene volver a escanear
    for f in (S.STATS_DB, S.STATS_DB + "-journal"):
        if os.path.exists(f):
            os.remove(f)
    db = S.stats_db()
    # Las alertas se evalúan minuto a minuto sobre una copia en memoria con solo el último día (como verían
    # los datos en tiempo real); la historia completa se escribe al final de golpe.
    mem = sqlite3.connect(":memory:")
    for (sql,) in db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL"):
        mem.execute(sql)
    mem.execute("CREATE INDEX csamples_ts ON csamples (ts)")
    al = [(c[1], c[5], c[6], A) for c in CLIENTS if c[5] or c[6]]
    for x in (db, mem):
        x.executemany("INSERT INTO aliases VALUES (?,?,?,?)", al)
    entries = S.inv_all()
    st = new_state(A)
    all_s, all_c, clients = [], [], {}
    t0 = (A - 30 * D) // 60 * 60
    last = {}
    for ts in range(t0, A + 1, 60):
        rows, crows, known, last = step(st, ts)
        if pc_off(ts, A):
            continue
        all_s += rows
        all_c += crows
        for m, hst, ip, a, b, apm in known:
            clients[m] = (m, hst, ip, clients.get(m, (0, 0, 0, a))[3], b, apm)
        write(mem, rows, crows, known)
        if ts >= A - 8 * D:
            S.evaluate_alerts(mem, entries, ts)
        if ts % H == 0:
            mem.execute("DELETE FROM samples WHERE ts < ?", (ts - 26 * H,))
            mem.execute("DELETE FROM csamples WHERE ts < ?", (ts - 26 * H,))
    with db:
        db.executemany("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", all_s)
        db.executemany("INSERT INTO csamples VALUES (?,?,?,?,?,?,?,?)", all_c)
        db.executemany("INSERT INTO clients VALUES (?,?,?,?,?,?)", clients.values())
        db.executemany("INSERT INTO events (key, kind, severity, mac, message, start, end, ap_mac) VALUES (?,?,?,?,?,?,?,?)",
                       mem.execute("SELECT key, kind, severity, mac, message, start, end, ap_mac FROM events ORDER BY id"))
    db.close()
    mem.close()
    n_ev = len(all_s)
    print(f"demo: listo en {time.time() - t_start:.0f} s ({n_ev} muestras de AP, {len(all_c)} de clientes)", flush=True)
    return st, last


def run(S):
    """Hilo que sustituye al recolector en el modo demostración."""
    path = os.path.join(S.STATE, "demo.json")
    st = None
    if os.path.exists(S.STATS_DB) and os.path.exists(path):
        try:
            with open(path) as f:
                st = json.load(f)
        except (OSError, ValueError):
            st = None
    if st is None:
        A = int(time.time()) // 60 * 60
        st, last = setup(S, A)
        S.LAST.clear()
        S.LAST.update(last)
    while True:
        try:
            ts = int(time.time())
            rows, crows, known, last = step(st, ts)
            S.LAST.clear()
            S.LAST.update(last)
            with S.STATS_LOCK:
                db = S.stats_db()
                with db:
                    write(db, rows, crows, known)
                    old = ts - S.setting("keep_days") * D
                    db.execute("DELETE FROM samples WHERE ts < ?", (old,))
                    db.execute("DELETE FROM csamples WHERE ts < ?", (old,))
                    db.execute("DELETE FROM clients WHERE last_seen < ?", (old,))
                    db.execute("DELETE FROM events WHERE end IS NOT NULL AND end < ?", (old,))
                    S.evaluate_alerts(db, S.inv_all(), ts)
                db.close()
            fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(st, f)
            os.replace(path + ".tmp", path)
        except Exception as e:   # como el recolector: no debe morir nunca
            print("demo: error al simular:", repr(e), flush=True)
        S.SETTINGS_CHANGED.wait(S.stats_every())
        S.SETTINGS_CHANGED.clear()
