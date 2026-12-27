#!/usr/bin/env python3
"""UAP Manager: descubre y gestiona APs UniFi con su firmware de fábrica,
por SSH y sin el controlador de Ubiquiti.

Uso:  python3 server.py                 y abrir http://127.0.0.1:8088
      python3 server.py set-password    para crear o cambiar el usuario del gestor
Por defecto solo escucha en 127.0.0.1 (UAPMAN_HOST=0.0.0.0 para abrirlo a la red).
Todo, salvo la pantalla de entrada, requiere iniciar sesión.
"""
import datetime
import getpass
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import traceback
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse

# Configurables por variables de entorno (las usa el contenedor Docker).
HOST = os.environ.get("UAPMAN_HOST", "127.0.0.1")
PORT = int(os.environ.get("UAPMAN_PORT", "8088"))
SYSLOG_PORT = int(os.environ.get("UAPMAN_SYSLOG_PORT", "5514"))  # UDP; el 514 exigiría ser root
BASE = os.path.dirname(os.path.abspath(__file__))
BACKUPS = os.environ.get("UAPMAN_BACKUPS", os.path.join(BASE, "backups"))
STATE = os.environ.get("UAPMAN_STATE", os.path.join(BASE, "state"))
AUTH_FILE = os.path.join(STATE, "auth.json")
# Marca Secure en la cookie: activar solo si se sirve por HTTPS (p. ej. detrás de un proxy).
SECURE_COOKIE = os.environ.get("UAPMAN_SECURE_COOKIE") == "1"
# Modo demostración (demo.py): APs y clientes simulados. No se conecta a ningún AP ni explora la red.
DEMO = os.environ.get("UAPMAN_DEMO") == "1"
DEMO_MSG = "En la demostración los AP son simulados: esta acción no está disponible."


def load_mod(name):
    """Un módulo de esta carpeta, cargado por su ruta (con python -I la carpeta del script no está en sys.path)."""
    if name not in sys.modules:
        import importlib.util
        spec = importlib.util.spec_from_file_location(name, os.path.join(BASE, name + ".py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules[name] = mod
    return sys.modules[name]


def demo_mod():
    return load_mod("demo")


owrt = load_mod("openwrt")   # los AP con OpenWrt: qué se les pide y cómo se interpreta
DEFAULT_CREDS = ("ubnt", "ubnt")
CREDS = {}  # ip -> (usuario, contraseña) introducidas a mano en esta sesión (tienen prioridad)
INV_DIR = os.path.join(STATE, "aps")  # inventario: un JSON por AP, nombre = MAC
INV_LOCK = threading.Lock()
IP_MAC = {}  # ip -> MAC comprobada (por la tabla ARP o porque el propio AP la ha dicho)

UBNT_OUI = {
    "00:15:6d", "00:27:22", "04:18:d6", "0c:ea:14", "18:e8:29", "1c:6a:1b",
    "24:5a:4c", "24:a4:3c", "28:70:4e", "44:d9:e7", "58:d6:1f", "60:22:32",
    "68:72:51", "68:d7:9a", "6c:63:f8", "70:a7:41", "74:83:c2", "78:45:58",
    "78:8a:20", "80:2a:a8", "84:78:48", "94:2a:6f", "9c:05:d6", "ac:8b:a9",
    "b4:fb:e4", "d0:21:f9", "d8:b3:70", "dc:9f:db", "e0:63:da", "e4:38:83",
    "f0:9f:c2", "f4:92:bf", "f4:e2:c6", "fc:ec:da",
}
SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
    "-o", "HostKeyAlgorithms=+ssh-rsa",  # ssh-dss ya no existe en OpenSSH ≥ 10
    "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
    "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
]
SYSWRAPPER = "/usr/bin/syswrapper.sh"
MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
COUNTRIES = {"724": "España", "250": "Francia", "620": "Portugal",
             "276": "Alemania", "826": "Reino Unido", "840": "Estados Unidos"}


class APError(Exception):
    pass


def valid_ip(ip):
    try:
        return ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False


def creds_for(ip):
    """Credenciales a usar con una IP: las metidas a mano; si no, las guardadas del AP
    cuya MAC está comprobada en esa IP (nunca solo por la IP, que puede ser de otro equipo)."""
    if ip in CREDS:
        return CREDS[ip]
    mac = IP_MAC.get(ip)
    e = inv_load(mac) if mac else None
    if e and e.get("user"):
        return e["user"], e.get("password", "")
    return DEFAULT_CREDS


def ssh(ip, cmd, stdin=None, timeout=25):
    if DEMO:   # salvaguarda: en la demo nunca se habla con un AP
        raise APError(DEMO_MSG)
    user, pw = creds_for(ip)
    env = dict(os.environ, SSHPASS=pw)  # la contraseña no aparece en la lista de procesos
    try:
        r = subprocess.run(["sshpass", "-e", "ssh", *SSH_OPTS, f"{user}@{ip}", cmd],
                           input=stdin, capture_output=True, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise APError("el AP no ha respondido a tiempo")
    if r.returncode == 5:
        raise APError("auth")
    if r.returncode == 255:
        raise APError("sin conexión SSH")
    return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")


# ---------- configuración (/tmp/system.cfg: líneas clave=valor) ----------

def cfg_dict(text):
    d = {}
    for line in text.splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            d.setdefault(k, v)
    return d


def cfg_set(text, changes):
    """Aplica cambios a un system.cfg. Un valor None borra la clave."""
    out, done = [], set()
    for line in text.splitlines():
        if line and not line.startswith("#") and "=" in line:
            k = line.split("=", 1)[0]
            if k in changes:
                if changes[k] is not None and k not in done:
                    out.append(f"{k}={changes[k]}")
                done.add(k)
                continue
        out.append(line)
    out += [f"{k}={v}" for k, v in changes.items() if k not in done and v is not None]
    return "\n".join(out) + "\n"


def user_wlan(d):
    """Índices de la red de usuario: wireless.N (modo master) y su aaa.M."""
    n = next((i for i in range(1, 9) if d.get(f"wireless.{i}.mode") == "master"), None)
    if n is None:
        raise APError("no encuentro la red WiFi de usuario en la configuración")
    dev = d.get(f"wireless.{n}.devname")
    m = next((i for i in range(1, 9) if d.get(f"aaa.{i}.devname") == dev), None)
    return n, m


def summarize(ip, out):
    parts = out.split("@@\n")
    if len(parts) < 5:
        raise APError("respuesta inesperada del AP")
    version, board, uptime, hostname, cfg = parts[:5]
    serial = parts[5].strip().split("=")[-1].lower() if len(parts) > 5 else ""
    mgmt = cfg_dict(parts[6]) if len(parts) > 6 else {}
    mac = ":".join(serial[i:i + 2] for i in range(0, 12, 2)) if re.fullmatch(r"[0-9a-f]{12}", serial) else ""
    b = cfg_dict(board.replace("board.", ""))
    d = cfg_dict(cfg)
    n, m = user_wlan(d)
    secs = int(float(uptime.split()[0])) if uptime.strip() else 0
    country = d.get("radio.1.countrycode", "")
    return {
        "ip": ip,
        "mac": mac,
        "model": b.get("name", "?"),
        "board": b.get("shortname", ""),
        "firmware": version.strip(),
        "hostname": hostname.strip(),
        "uptime": secs,
        "factory": d.get("mgmt.is_default") == "true",
        "user": d.get("users.1.name", "ubnt"),
        "ssid": d.get(f"wireless.{n}.ssid", ""),
        "psk": d.get(f"aaa.{m}.wpa.psk", "") if m else "",
        "secured": bool(m) and d.get(f"aaa.{m}.status") == "enabled",
        "hidden": d.get(f"wireless.{n}.hide_ssid") == "true",
        "channel": d.get("radio.1.channel", "0"),
        "txpower": d.get("radio.1.txpower", "auto"),
        "country": country,
        "country_name": COUNTRIES.get(country, country),
        "ieee_mode": d.get("radio.1.ieee_mode", ""),
        "txpower_max": int(b.get("radio.1.txpower.max", "23") or 23),
        "adv": fields_adv(d, mgmt),
        "syslog_self": {"ip": own_ip_for(ip), "port": str(SYSLOG_PORT)},   # para enviar los registros a uapman
    }


INFO_CMD = ("cat /usr/lib/version; echo @@; cat /etc/board.info; echo @@; "
            "cat /proc/uptime; echo @@; cat /proc/sys/kernel/hostname; echo @@; "
            "cat /tmp/system.cfg; echo @@; grep '^serialno=' /proc/ubnthal/system.info; echo @@; "
            "cat /etc/persistent/cfg/mgmt 2>/dev/null; true")


def ap_info(ip):
    rc, out, err = ssh(ip, owrt.either(owrt.INFO_CMD, INFO_CMD))
    if rc != 0:
        raise APError(err.strip() or "no se pudo leer la configuración (¿es un AP UniFi?)")
    if owrt.is_openwrt(out):
        return owrt_info(ip, out)
    info = summarize(ip, out)
    if info["mac"]:
        parts = out.split("@@\n")
        info["inv"] = inv_seen(ip, info, parts[4], parts[6] if len(parts) > 6 else "")
    return info


# ---------- configuración avanzada ----------
# Formatos comprobados viendo qué escribe el controlador UniFi 5.6 en este firmware (2026-12-15).

TIMEZONES = {  # nombre -> TZ POSIX que escribe el controlador
    "UTC": "",
    "Europe/Madrid": "CET-1CEST,M3.5.0,M10.5.0/3",
    "Atlantic/Canary": "WET0WEST,M3.5.0/1,M10.5.0",
    "Europe/Lisbon": "WET0WEST,M3.5.0/1,M10.5.0",
    "Europe/London": "GMT0BST,M3.5.0/1,M10.5.0",
    "Europe/Paris": "CET-1CEST,M3.5.0,M10.5.0/3",
}
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


def idx(d, prefix, field, value):
    """Índice N de la primera clave prefix.N.field == value."""
    return next((i for i in range(1, 16) if d.get(f"{prefix}.{i}.{field}") == value), None)


def fields_adv(d, mgmt):
    n, m = user_wlan(d)
    b = idx(d, "netconf", "devname", "br0") or 1
    static = d.get("dhcpc.1.status") != "enabled" and d.get(f"netconf.{b}.ip", "0.0.0.0") != "0.0.0.0"
    macs = sorted(v for k, v in d.items() if re.fullmatch(r"macacl\.1\.acl\.\d+\.mac", k))
    policy = d.get("macacl.1.acl.policy", "deny") if d.get("macacl.status") == "enabled" else "off"
    tz = d.get("system.timezone", "")
    return {
        "width": "40" if "ht40" in d.get("radio.1.ieee_mode", "").lower() else "20",
        "txpower": d.get("radio.1.txpower", "auto"),
        "dtim": d.get(f"wireless.{n}.dtim_period", "1"),
        "uapsd": d.get(f"wireless.{n}.uapsd") == "enabled",
        "mcast": d.get(f"wireless.{n}.mcast.enhance") == "1",
        "macfilter": policy,
        "macs": macs,
        "ipmode": "static" if static else "dhcp",
        "ip": d.get(f"netconf.{b}.ip", "") if static else "",
        "netmask": d.get(f"netconf.{b}.netmask", "") if static else "",
        "gateway": d.get("route.1.gateway", "") if static else "",
        "dns1": d.get("resolv.nameserver.1.ip", "") if static else "",
        "dns2": d.get("resolv.nameserver.2.ip", "") if static else "",
        "tz": next((k for k, v in TIMEZONES.items() if v == tz and k != "Europe/Paris"), tz or "UTC"),
        "ntp": d.get("ntpclient.1.server", "") if d.get("ntpclient.1.status") == "enabled" else "",
        "led": mgmt.get("mgmt.led_enabled", "true") != "false",
        "isolate": d.get(f"wireless.{n}.l2_isolation") == "enabled",
        "syslog_ip": d.get("syslog.remote.ip", "") if d.get("syslog.remote.status") == "enabled" else "",
        "syslog_port": d.get("syslog.remote.port", "514") if d.get("syslog.remote.status") == "enabled" else "514",
        "nets": read_nets(d),
    }


def adv_changes(d, changes, txmax):
    """Traduce los ajustes avanzados pedidos a claves de system.cfg (None = borrar).
    Devuelve (cambios_cfg, cambios_mgmt, ip_nueva_o_None)."""
    n, m = user_wlan(d)
    new, mg, new_ip = {}, {}, None
    if "width" in changes:
        w = str(changes["width"])
        if w not in ("20", "40"):
            raise APError("ancho de canal no válido (20 o 40 MHz)")
        new["radio.1.ieee_mode"] = f"11nght{w}"
        new["radio.1.cwm.mode"] = "1" if w == "40" else "0"
    if "txpower" in changes:
        t = str(changes["txpower"]).strip().lower()
        if t == "auto":
            new.update({"radio.1.txpower": "auto", "radio.1.txpower_mode": "auto", "radio.1.reg_obey": "enabled"})
        else:
            if not t.isdigit() or not (4 <= int(t) <= txmax):
                raise APError(f"potencia no válida: «auto» o entre 4 y {txmax} dBm")
            new.update({"radio.1.txpower": t, "radio.1.txpower_mode": "custom", "radio.1.reg_obey": "disabled"})
    if "dtim" in changes:
        t = str(changes["dtim"])
        if not t.isdigit() or not (1 <= int(t) <= 255):
            raise APError("DTIM no válido (1–255)")
        new[f"wireless.{n}.dtim_period"] = t
    if "uapsd" in changes:
        new[f"wireless.{n}.uapsd"] = "enabled" if changes["uapsd"] else "disabled"
    if "mcast" in changes:
        new[f"wireless.{n}.mcast.enhance"] = "1" if changes["mcast"] else "0"
    if "macfilter" in changes:
        pol = str(changes["macfilter"])
        if pol not in ("off", "deny", "allow"):
            raise APError("política de filtro MAC no válida")
        macs = []
        for x in changes.get("macs") or []:
            x = str(x).strip().lower().replace("-", ":")
            if x and not MAC_RE.fullmatch(x):
                raise APError(f"MAC no válida: {x}")
            if x and x not in macs:
                macs.append(x)
        if pol == "allow" and not macs:
            raise APError("con «solo permitir» hace falta al menos una MAC, o nadie podría conectarse")
        for k in d:
            if k.startswith("macacl.") and k != "macacl.status":
                new[k] = None
        if pol == "off":
            new["macacl.status"] = "disabled"
        else:
            new.update({"macacl.status": "enabled", "macacl.1.status": "enabled",
                        "macacl.1.devname": d.get(f"wireless.{n}.devname", "ath1"),
                        "macacl.1.acl.status": "enabled", "macacl.1.acl.policy": pol})
            for i, x in enumerate(macs, 1):
                new[f"macacl.1.acl.{i}.mac"] = x
                new[f"macacl.1.acl.{i}.status"] = "enabled"
    if "ipmode" in changes:
        b = idx(d, "netconf", "devname", "br0") or 1
        dh = idx(d, "dhcpc", "devname", "br0") or 1
        if changes["ipmode"] == "static":
            try:
                net = ipaddress.ip_interface(f"{changes.get('ip')}/{changes.get('netmask')}")
                gw = ipaddress.ip_address(str(changes.get("gateway")))
                dns = [ipaddress.ip_address(str(x)) for x in (changes.get("dns1"), changes.get("dns2")) if x]
            except ValueError:
                raise APError("IP, máscara, puerta de enlace o DNS no válidos")
            if net.version != 4 or gw not in net.network or net.ip in (net.network.network_address, net.network.broadcast_address):
                raise APError("la puerta de enlace debe estar en la misma red que la IP")
            if not dns:
                raise APError("pon al menos un servidor DNS")
            new.update({f"dhcpc.{dh}.devname": None, f"dhcpc.{dh}.status": None,
                        f"netconf.{b}.ip": str(net.ip), f"netconf.{b}.netmask": str(net.netmask),
                        "route.1.devname": "br0", "route.1.gateway": str(gw), "route.1.ip": "0.0.0.0",
                        "route.1.status": "enabled"})
            for i in (1, 2):
                ip_dns = str(dns[i - 1]) if len(dns) >= i else None
                new[f"resolv.nameserver.{i}.ip"] = ip_dns
                new[f"resolv.nameserver.{i}.status"] = None if ip_dns else "disabled"
            new_ip = str(net.ip)
        elif changes["ipmode"] == "dhcp":
            new.update({f"dhcpc.{dh}.devname": "br0", f"dhcpc.{dh}.status": "enabled",
                        f"netconf.{b}.ip": "0.0.0.0", f"netconf.{b}.netmask": None,
                        "route.1.devname": None, "route.1.gateway": None, "route.1.ip": None,
                        "route.1.status": None, "resolv.nameserver.1.ip": None,
                        "resolv.nameserver.1.status": "disabled", "resolv.nameserver.2.ip": None,
                        "resolv.nameserver.2.status": "disabled"})
        else:
            raise APError("modo de IP no válido")
    if "tz" in changes:
        tz = str(changes["tz"])
        if tz not in TIMEZONES:
            raise APError("zona horaria no soportada")
        v = TIMEZONES[tz] or None
        new["system.timezone"] = v
        new["locale.timezone"] = v
    if "ntp" in changes:
        h = str(changes["ntp"] or "").strip()
        if h and not HOST_RE.fullmatch(h):
            raise APError("servidor NTP no válido")
        new["ntpclient.1.server"] = h or None
        new["ntpclient.1.status"] = "enabled" if h else None
        if h:
            new["ntpclient.status"] = "enabled"
    if "led" in changes:
        mg["mgmt.led_enabled"] = "true" if changes["led"] else "false"
    if "isolate" in changes:
        new[f"wireless.{n}.l2_isolation"] = "enabled" if changes["isolate"] else "disabled"
    if "syslog_ip" in changes:
        h, port = str(changes["syslog_ip"] or "").strip(), str(changes.get("syslog_port") or "514").strip()
        if h and not valid_ip(h):
            raise APError("el servidor de syslog debe ser una dirección IP")
        if not re.fullmatch(r"[0-9]{1,5}", port) or not (1 <= int(port) <= 65535):
            raise APError("puerto de syslog no válido (1–65535)")
        new["syslog.remote.status"] = "enabled" if h else None
        new["syslog.remote.ip"] = h or None
        new["syslog.remote.port"] = str(int(port)) if h else None
        if h:
            new["syslog.status"] = "enabled"
    return new, mg, new_ip


# ---------- redes WiFi adicionales (varias por AP, invitados, abiertas, VLAN) ----------
# Formatos capturados del controlador UniFi 5.6.42: notas/controlador-redes-2026-12-19.txt

MAX_NETS = 3   # además de la principal: todas comparten la radio y cada una resta tiempo de aire
GUEST_BLOCKED = ("192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8")  # lo que no pueden ver los invitados
GUEST_MARK = re.compile(r"\b(GUESTIN|GUESTOUT|GUEST_DNS|CAPTIVE_PORTAL)\b")
VLAN_DEV = re.compile(r"([a-z]+\d+)\.(\d+)")


def numbered(d, prefix):
    """Las entradas prefix.N.* de la configuración, en orden: [{campo: valor}]."""
    got = {}
    for k, v in d.items():
        m = re.fullmatch(re.escape(prefix) + r"\.(\d+)\.(.+)", k)
        if m:
            got.setdefault(int(m[1]), {})[m[2]] = v
    return [got[i] for i in sorted(got)]


def extra_devs(d):
    """Interfaces (athX) de las redes de usuario que no son la principal."""
    main = d.get(f"wireless.{user_wlan(d)[0]}.devname")
    return [w["devname"] for w in numbered(d, "wireless")
            if w.get("mode") == "master" and w.get("devname") and w["devname"] != main]


def read_nets(d):
    """Redes adicionales tal como las maneja la página."""
    extra = extra_devs(d)
    aaa = {a.get("devname"): a for a in numbered(d, "aaa")}
    out = []
    for w in numbered(d, "wireless"):
        if w.get("devname") not in extra:
            continue
        a = aaa.get(w["devname"], {})
        vlan = VLAN_DEV.fullmatch(a.get("br.devname", ""))
        is_open = not a.get("wpa.psk")
        guest = w.get("is_guest") == "true"
        out.append({"ssid": w.get("ssid", ""), "open": is_open, "psk": "" if is_open else a["wpa.psk"],
                    "hidden": w.get("hide_ssid") == "true", "guest": guest,
                    "isolate": guest or w.get("l2_isolation") == "enabled",
                    "vlan": vlan[2] if vlan else ""})
    return out


def check_ssid(ssid):
    if not ssid.isprintable() or not (1 <= len(ssid.encode()) <= 32):
        raise APError("el nombre de red debe tener entre 1 y 32 caracteres")
    return ssid


def check_psk(psk):
    if not (8 <= len(psk) <= 63) or any(not (32 <= ord(c) < 127) for c in psk):
        raise APError("la contraseña debe tener entre 8 y 63 caracteres ASCII")
    return psk


def check_nets(nets, main_ssid):
    """Valida la lista que envía la página y la deja en el mismo formato que read_nets."""
    if not isinstance(nets, list) or not all(isinstance(x, dict) for x in nets):
        raise APError("lista de redes no válida")
    if len(nets) > MAX_NETS:
        raise APError(f"como mucho {MAX_NETS} redes adicionales por AP")
    out, seen = [], {main_ssid}
    for x in nets:
        ssid = check_ssid(str(x.get("ssid") or ""))
        if ssid in seen:
            raise APError(f"hay dos redes con el mismo nombre: «{ssid}»")
        seen.add(ssid)
        is_open, guest, vlan = bool(x.get("open")), bool(x.get("guest")), str(x.get("vlan") or "").strip()
        if vlan and not (re.fullmatch(r"[0-9]{1,4}", vlan) and 2 <= int(vlan) <= 4094):
            raise APError(f"VLAN no válida en «{ssid}»: entre 2 y 4094, o vacía")
        try:
            psk = "" if is_open else check_psk(str(x.get("psk") or ""))
        except APError as e:
            raise APError(f"red «{ssid}»: {e}")
        out.append({"ssid": ssid, "open": is_open, "psk": psk, "hidden": bool(x.get("hidden")), "guest": guest,
                    "isolate": guest or bool(x.get("isolate")), "vlan": str(int(vlan)) if vlan else ""})
    return out


def guest_rules(devs):
    """Política de invitados: devs = [(interfaz, abierta)]. Solo DHCP, ARP, DNS e Internet."""
    i, o, nat = "-t nat -A GUESTIN ", "-t nat -A GUESTOUT ", "-t nat "
    r = [nat + "-N GUESTIN -P ACCEPT", nat + "-N GUESTOUT -P ACCEPT"]
    for dev, _ in devs:
        r += [nat + f"-A PREROUTING --in-interface {dev} -j GUESTIN",
              nat + f"-A POSTROUTING --out-interface {dev} -j GUESTOUT"]
    r += [i + f"--in-interface {dev} --proto 0x888e -j ACCEPT" for dev, is_open in devs if not is_open]
    r += [i + "-p 0x800 --pkttype-type broadcast --ip-proto 17 --ip-sport 68 --ip-dport 67 -j ACCEPT",
          i + "-p arp --arp-opcode Request -j ACCEPT",
          nat + "-N GUEST_DNS -P ACCEPT", i + "-p 0x800 --ip-proto 17 --ip-dport 53 -j GUEST_DNS",
          i + "-p 0x86dd -j DROP", i + "--pkttype-type broadcast -j DROP",
          o + "-p 0x800 --pkttype-type broadcast --ip-proto 17 --ip-sport 67 --ip-dport 68 -j ACCEPT",
          o + "-p arp --arp-opcode Request -j ACCEPT",
          o + "-p 0x86dd -j DROP", o + "--pkttype-type broadcast -j DROP",
          nat + "-N CAPTIVE_PORTAL -P RETURN", i + "-p 0x800 --ip-proto 6 --ip-dport 443 -j CAPTIVE_PORTAL",
          i + "-p 0x800 --ip-dst 224.0.0.0/4 -j DROP", o + "-p 0x800 --ip-dst 224.0.0.0/4 -j DROP"]
    return r + [i + f"-p 0x800 --ip-dst {net} -j DROP" for net in GUEST_BLOCKED]


def nets_changes(d, nets):
    """Claves que hay que cambiar en d (ya con los demás cambios) para tener estas redes adicionales.
    La principal, eth0 y br0 (por donde se gestiona el AP) conservan sus entradas."""
    old = set(extra_devs(d))
    wl = numbered(d, "wireless")
    if any(a.get("devname") in old and a.get("wpa") and not a.get("wpa.psk") for a in numbered(d, "aaa")):
        raise APError("una de las redes adicionales usa WPA-Enterprise, que aquí no se puede editar")
    ids = {w.get("ssid"): w.get("id") for w in wl if w.get("devname") in old}
    uplinks = [w["devname"] for w in wl if w.get("mode") == "managed" and w.get("devname")]
    keep = lambda prefix: [e for e in numbered(d, prefix) if e.get("devname") not in old]
    bridges = numbered(d, "bridge")
    br0 = next((b for b in bridges if b.get("devname") == "br0"), None)
    ports = [p.get("devname") for p in numbered({f"p.{k[5:]}": v for k, v in (br0 or {}).items()
                                                 if k.startswith("port.")}, "p")]
    if not br0 or "eth0" not in ports:
        raise APError("la configuración de red de este AP no es la habitual: no puedo añadirle redes con seguridad")
    for b in bridges:   # una VLAN en la red principal (puesta por un controlador) no se sabe rehacer
        if b is not br0 and any(v not in old and not VLAN_DEV.fullmatch(v)
                                for k, v in b.items() if k.startswith("port.")):
            raise APError("la red principal de este AP está en una VLAN: aquí no se pueden cambiar las redes adicionales")

    wireless, aaa, virtual = keep("wireless"), keep("aaa"), keep("radio.1.virtual")
    used = {w.get("devname") for w in wireless}
    free = [f"ath{i}" for i in range(16) if f"ath{i}" not in used]
    devs = free[:len(nets)]
    for dev, x in zip(devs, nets):
        br = f"br0.{x['vlan']}" if x["vlan"] else "br0"
        wireless.append({
            "addmtikie": "disabled", "authmode": "0" if x["open"] else "1", "autowds": "disabled",
            "bga_filter": "enabled", "devname": dev, "dtim_period": "1",
            "hide_ssid": "true" if x["hidden"] else "false", "id": ids.get(x["ssid"]) or secrets.token_hex(12),
            "is_guest": "true" if x["guest"] else "false",
            "l2_isolation": "enabled" if x["isolate"] else "disabled",
            "mac_acl.policy": "deny", "mac_acl.status": "enabled", "mcast.enhance": "0", "mode": "master",
            "parent": "wifi0", "pureg": "1", "puren": "0", "schedule_enabled": "disabled", "security": "none",
            "ssid": x["ssid"], "status": "enabled", "uapsd": "disabled", "usage": "guest" if x["guest"] else "user",
            "vport": "disabled", "vwire": "disabled", "wds": "disabled", "wmm": "enabled"})
        a = {"br.devname": br, "devname": dev, "driver": "madwifi", "ft.status": "disabled",
             "hide_ssid": "true" if x["hidden"] else "false", "id": wireless[-1]["id"],
             "pmf.mode": "0", "pmf.status": "disabled", "ssid": x["ssid"], "status": "enabled"}
        if not x["open"]:
            a.update({"eapol_version": "2", "verbose": "2", "wpa": "2", "wpa.1.pairwise": "CCMP",
                      "wpa.group_rekey": "0", "wpa.key.1.mgmt": "WPA-PSK", "wpa.psk": x["psk"]})
        aaa.append(a)
        virtual.append({"devname": dev, "status": "enabled"})

    vlans = list(dict.fromkeys(x["vlan"] for x in nets if x["vlan"]))
    def bridge(name, members):
        return {"devname": name, "fd": "1", "stp.status": "disabled",
                **{f"port.{i}.devname": p for i, p in enumerate(members, 1)}}
    new_bridges = [{**{k: v for k, v in br0.items() if not k.startswith("port.")},
                    **{f"port.{i}.devname": p for i, p in enumerate(
                        [p for p in ports if p not in old] + [v for v, x in zip(devs, nets) if not x["vlan"]], 1)}}]
    trunk = ["eth0"] + uplinks   # por donde salen las tramas etiquetadas
    for vid in vlans:
        new_bridges.append(bridge(f"br0.{vid}", [v for v, x in zip(devs, nets) if x["vlan"] == vid]
                                  + [f"{t}.{vid}" for t in trunk]))

    def iface(name, up, promisc=False):
        return {"autoip.status": "disabled", "devname": name, "ip": "0.0.0.0", "status": "enabled",
                "up": "enabled" if up else "disabled", **({"promisc": "enabled"} if promisc else {})}
    base = [e for e in keep("netconf") if not VLAN_DEV.fullmatch(e.get("devname", ""))]
    first = [e for e in base if e.get("devname") == "br0"]
    netconf = (first + [iface(f"br0.{vid}", True) for vid in vlans] + [e for e in base if e.get("devname") != "br0"]
               + [iface(v, False, True) for v in devs] + [iface(f"{t}.{vid}", True) for vid in vlans for t in trunk])

    def ours(cmd):   # reglas de redes adicionales o de invitados: se rehacen enteras
        return GUEST_MARK.search(cmd) or any(re.search(rf"\b{v}\b", cmd) for v in old)
    had = [e.get("cmd", "") for e in numbered(d, "ebtables")]
    rules = [c for c in had if not ours(c)]
    guests = [(v, x["open"]) for v, x in zip(devs, nets) if x["guest"]]
    if guests:
        rules += guest_rules(guests)
    rules += [f"-t broute -A BROUTING -i {v} -p 802_1Q -j DROP"
              for v, x in zip(devs, nets) if x["guest"] or x["vlan"]]

    want = {}
    for prefix, entries in (("wireless", wireless), ("aaa", aaa), ("radio.1.virtual", virtual),
                            ("bridge", new_bridges), ("netconf", netconf), ("ebtables", [{"cmd": c} for c in rules]),
                            ("vlan", [{"devname": t, "id": vid} for vid in vlans for t in trunk])):
        for i, e in enumerate(entries, 1):
            want.update({f"{prefix}.{i}.{k}": v for k, v in e.items()})
    want["vlan.status"] = "enabled" if vlans else "disabled"
    if rules != had:
        want["ebtables.status"] = "enabled" if rules else "disabled"
    managed = re.compile(r"(wireless|aaa|radio\.1\.virtual|bridge|netconf|ebtables|vlan)\.\d+\..+")
    out = {k: None for k in d if managed.fullmatch(k) and k not in want}
    out.update({k: v for k, v in want.items() if d.get(k) != v})
    return out


# ---------- inventario (state/aps/<mac>.json) ----------
# Guarda por AP: credenciales SSH, la configuración que queremos que tenga y su system.cfg
# completo. Las credenciales van en claro, protegidas por permisos (carpeta 700, ficheros 600).

MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
FIELDS = [("name", "Nombre del AP"), ("ssid", "Red WiFi (SSID)"), ("psk", "Contraseña WiFi"),
          ("hidden", "Red oculta"), ("channel", "Canal"), ("country", "País"),
          ("width", "Ancho de canal"), ("txpower", "Potencia"), ("dtim", "DTIM"), ("uapsd", "U-APSD"),
          ("mcast", "Multicast mejorado"), ("macfilter", "Filtro MAC"), ("macs", "MACs del filtro"),
          ("ipmode", "Modo de IP"), ("ip", "IP fija"), ("netmask", "Máscara"), ("gateway", "Puerta de enlace"),
          ("dns1", "DNS 1"), ("dns2", "DNS 2"), ("tz", "Zona horaria"), ("ntp", "Servidor NTP"), ("led", "LED"),
          ("isolate", "Aislar clientes"), ("syslog_ip", "Syslog remoto"), ("syslog_port", "Puerto de syslog"),
          ("nets", "Redes adicionales")]
# Solo en los AP con OpenWrt: la segunda banda y encender o apagar la red principal
FIELDS_OWRT = [("on", "Red principal encendida"), ("main_bands", "Banda de la red principal")] + [(f"{k}_{b}", f"{t} ({n})") for b, n in (("5g", "5 GHz"), ("6g", "6 GHz"))
                                                     for k, t in (("channel", "Canal"), ("width", "Ancho de canal"), ("txpower", "Potencia"))]


def now_iso():
    """Con la zona horaria: el contenedor va en UTC y el navegador no."""
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def inv_path(mac):
    if not MAC_RE.fullmatch(mac or ""):
        raise APError("MAC no válida")
    return os.path.join(INV_DIR, mac.replace(":", "-") + ".json")


def inv_load(mac):
    try:
        with open(inv_path(mac)) as f:
            return json.load(f)
    except (OSError, ValueError, APError):
        return None


def inv_all():
    try:
        names = sorted(os.listdir(INV_DIR))
    except OSError:
        return []
    out = []
    for n in names:
        if n.endswith(".json"):
            e = inv_load(n[:-5].replace("-", ":"))
            if e:
                out.append(e)
    return out


def inv_save(e):
    os.makedirs(INV_DIR, mode=0o700, exist_ok=True)
    os.chmod(INV_DIR, 0o700)
    path = inv_path(e["mac"])
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(e, f, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


def fields_from_cfg(d, mgmt=None):
    """Los ajustes que gestiona la página, sacados de un system.cfg (y del fichero mgmt)."""
    n, m = user_wlan(d)
    return {**fields_adv(d, mgmt or {}),
        "name": d.get("resolv.host.1.name", "UBNT") if d.get("resolv.host.1.status") == "enabled" else "UBNT",
        "ssid": d.get(f"wireless.{n}.ssid", ""),
        "psk": d.get(f"aaa.{m}.wpa.psk", "") if m else "",
        "hidden": d.get(f"wireless.{n}.hide_ssid") == "true",
        "channel": d.get("radio.1.channel", "0"),
        "country": d.get("radio.1.countrycode", ""),
    }


def show_field(k, v):
    k = re.sub(r"_[56]g$", "", k)
    if v is None:
        return "—"
    if k == "psk":
        return "●" * min(len(v), 12) if v else "(vacía)"
    if k == "nets":
        return "\n".join(x["ssid"] + " (" + ", ".join(
            ["abierta" if x["open"] else "WPA2"] + [t for c, t in (
                (x["guest"], "invitados"), (x["isolate"] and not x["guest"], "aislada"), (x["hidden"], "oculta"),
                (x["vlan"], f"VLAN {x['vlan']}"), (not x.get("on", True), "apagada"),
                (x.get("bands"), " y ".join(owrt.BANDS.get(b, b) for b in x.get("bands", [])))) if c]) + ")" for x in v or []) or "(ninguna)"
    if k == "syslog_ip":
        return v or "(desactivado)"
    if isinstance(v, bool):
        return "sí" if v else "no"
    if k == "main_bands":
        return " y ".join(owrt.BANDS.get(b, b) for b in v) or "—"
    if isinstance(v, list):
        return ", ".join(v) or "(ninguna)"
    if k == "width":
        return f"{v} MHz"
    if k == "txpower":
        return "automática" if v == "auto" else f"{v} dBm"
    if k == "macfilter":
        return {"off": "desactivado", "deny": "bloquear las de la lista", "allow": "solo permitir las de la lista"}.get(v, v)
    if k == "ipmode":
        return "fija" if v == "static" else "DHCP"
    if k == "channel":
        return "automático" if v == "0" else f"canal {v}"
    if k == "country":
        return COUNTRIES.get(v, v)
    return v


def same_field(k, v):
    """Para comparar: en OpenWrt el nombre interno de una red puede cambiar al borrar otra."""
    return [{a: b for a, b in x.items() if a != "id"} for x in v] if k == "nets" and v else v


def drift(e, cfg_text, mgmt_text="", active=None):
    """Diferencias entre la configuración guardada en el inventario y la activa del AP."""
    d = cfg_dict(cfg_text)
    saved, active = e.get("desired") or {}, active or fields_from_cfg(d, cfg_dict(mgmt_text))
    diffs = [{"field": k, "label": label, "saved": show_field(k, saved.get(k)),
              "active": show_field(k, active.get(k))}
             for k, label in FIELDS + FIELDS_OWRT if k in saved and same_field(k, saved[k]) != same_field(k, active.get(k))]
    for x in diffs:
        if x["field"] == "psk":
            x["active"] += " (distinta)"
        elif x["field"] == "nets" and x["saved"] == x["active"]:
            x["active"] += " (otra contraseña)"
    old = cfg_dict(e.get("system_cfg") or "")
    other = sorted(k for k in set(old) | set(d) if old.get(k) != d.get(k)) if old else []
    return {"drift": diffs, "other": other, "updated": e.get("updated"), "fresh": inv_fresh(e)}


def inv_fresh(e):
    """¿Acaba de entrar en el inventario y aún no se ha guardado nada en él? La página ofrece copiarle la de otro AP."""
    try:
        added, updated = (datetime.datetime.fromisoformat(e[k]).timestamp() for k in ("added", "updated"))
    except (KeyError, TypeError, ValueError):
        return False
    return abs(updated - added) < 5 and time.time() - added < 7 * 86400


def inv_platform(e, now):
    """El mismo AP puede cambiar de firmware. La configuración guardada solo vale para el suyo: se aparta la del
    anterior (no se borra) y se recupera la que hubiera de este."""
    was = e.get("platform", "ubnt")
    if was == now:
        return
    keep = {k: e.pop(k) for k in ("desired", "system_cfg", "updated") if k in e}
    other = e.setdefault("other_firmware", {})
    if keep:
        other[was] = keep
    e.update(other.pop(now, {}))
    if not other:
        del e["other_firmware"]
    e["platform"] = now


def owrt_info(ip, out, save=False):
    """ap_info de un AP con OpenWrt. save: lo que tiene ahora pasa a ser su configuración guardada."""
    info = owrt.summarize(ip, creds_for(ip)[0], out)
    if not info["mac"]:
        raise APError("no se pudo identificar el AP")
    info["syslog_self"] = {"ip": own_ip_for(ip), "port": str(SYSLOG_PORT)}
    info["inv"] = inv_seen_owrt(ip, info, owrt.fields(owrt.config(out)), owrt.technical(out), save)
    return info


def inv_seen_owrt(ip, info, active, cfg_text, save):
    """Como inv_seen, para un AP con OpenWrt."""
    mac = info["mac"]
    IP_MAC[ip] = mac
    user, pw = creds_for(ip)
    p = OWRT_PENDING.get(ip)
    if p and p["old"]:   # contraseña nueva sin confirmar: hasta entonces la buena es la anterior
        user, pw = p["old"]
    with INV_LOCK:
        e = inv_load(mac) or {"mac": mac, "added": now_iso()}
        inv_platform(e, "openwrt")
        e.update(last_ip=ip, model=info["model"], board=info["board"], firmware=info["firmware"],
                 hostname=info["hostname"], last_seen=now_iso(), user=user, password=pw)
        if save or "desired" not in e:
            e.update(desired=active, system_cfg=cfg_text, updated=now_iso())
        else:   # guardado con una versión anterior: completar los campos nuevos
            e["desired"] = {**{k: v for k, v in active.items() if k not in e["desired"]}, **e["desired"]}
        inv_save(e)
    return drift(e, cfg_text, active=active)


def is_owrt(ip="", mac=""):
    e = inv_load(mac or IP_MAC.get(ip, ""))
    return bool(e) and e.get("platform") == "openwrt"


# ---------- cambios en los AP con OpenWrt ----------
# Los hace openwrt.py: se aplican sin reiniciar y el AP los deshace solo si uapman no los confirma a tiempo.

OWRT_PENDING = {}   # ip -> {"token", "want", "t", "old": credenciales anteriores o None}
OWRT_LOCK = threading.Lock()


def owrt_apply(ip, changes):
    if not isinstance(changes, dict):
        raise APError("petición no válida")
    changes = dict(changes)
    pw, pw_hash = changes.pop("password", None), None
    changes.pop("user", None)   # siempre root
    if pw is not None:
        pw = str(pw)
        if not pw:
            raise APError("la contraseña de root no puede estar vacía")
        if len(pw) > 128 or any(not (32 <= ord(c) < 127) for c in pw):
            raise APError("la contraseña de root no puede llevar acentos ni ñ, ni pasar de 128 caracteres")
        if creds_for(ip)[0] != "root":
            raise APError("para cambiar la contraseña hay que entrar en el AP como root")
        pw_hash = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=pw, capture_output=True, text=True).stdout.strip()
        if not re.fullmatch(r"\$6\$[A-Za-z0-9./]+\$[A-Za-z0-9./]+", pw_hash):
            raise APError("no se pudo cifrar la contraseña (¿está openssl instalado?)")
    if not OWRT_LOCK.acquire(blocking=False):
        raise APError("ya se está enviando otro cambio")
    try:
        p = OWRT_PENDING.get(ip)
        if p and time.time() - p["t"] < owrt.REVERT_AFTER + 30:
            raise APError("el cambio anterior aún se está comprobando: espera un par de minutos")
        rc, out, err = ssh(ip, owrt.INFO_CMD)
        if not owrt.is_openwrt(out) or owrt.read(out)[1]["mac"] != IP_MAC.get(ip):
            raise APError("en esa IP ya no responde el mismo AP: pulsa «Buscar APs»")
        try:
            cmds, want, changed = owrt.plan(out, changes, check_ssid, check_psk, HOST_RE, TIMEZONES, ip)
        except owrt.Invalid as e:
            raise APError(str(e))
        if pw_hash:
            changed.append("password")
        if not changed:
            return {"changed": [], "info": ap_info(ip)}
        packages = {c[1] for c in cmds} | {"wireless", "system"}
        new_ip = want["fields"]["ip"] if "network.lan.ipaddr" in changed and want["fields"]["ip"] != ip else None
        if new_ip:
            subprocess.run(["ping", "-c1", "-W1", new_ip], capture_output=True)
            if neigh_map().get(new_ip, IP_MAC[ip]) != IP_MAC[ip]:
                raise APError(f"la IP {new_ip} ya la usa otro equipo de la red")
        rc, cfg, err = ssh(ip, owrt.BACKUP_CMD)
        if rc != 0 or "config wifi-device" not in cfg:
            raise APError("no se pudo hacer la copia de la configuración: no se ha cambiado nada")
        os.makedirs(BACKUPS, mode=0o700, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        fd = os.open(os.path.join(BACKUPS, f"{ip}-{stamp}.uci"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # lleva contraseñas
        with os.fdopen(fd, "w") as f:
            f.write(cfg)
        token, old = secrets.token_hex(8), creds_for(ip)
        # Se anota antes de enviarlo: si la conexión se corta a medias, el cambio puede haberse hecho igual.
        OWRT_PENDING[ip] = {"token": token, "want": want, "t": time.time(), "old": old if pw_hash else None, "save": bool(cmds),
                            "mac": IP_MAC[ip], "new_ip": new_ip, "moves": "network.lan.proto" in changed or bool(new_ip), "searched": 0}
        try:
            rc, out, err = ssh(ip, owrt.apply_cmd(token, owrt.read(out)[1]["led_name"], pw_hash, packages),
                               stdin=owrt.render(cmds).encode(), timeout=40)
        except APError as e:
            if str(e) in ("auth", "sin conexión SSH"):
                OWRT_PENDING.pop(ip, None)
                raise
            out = "APLICADO"   # sin respuesta a tiempo: lo dirá la comprobación
        if "APLICADO" not in out:
            OWRT_PENDING.pop(ip, None)
            if "OCUPADO" in out:
                raise APError("el AP aún tiene un cambio sin confirmar: espera un par de minutos")
            if "SUCIO" in out:
                raise APError("hay cambios a medias hechos por SSH en el AP (uci changes): guárdalos o descártalos antes")
            print(f"OpenWrt {ip}: cambio rechazado: {out.strip()[:300]} {err.strip()[:300]}", flush=True)
            raise APError("el AP no ha aceptado el cambio; sigue como estaba")
        if pw_hash:
            CREDS[ip] = ("root", pw)
        return {"changed": changed, "expect": {}, "revert_after": owrt.REVERT_AFTER}
    finally:
        OWRT_LOCK.release()


def owrt_where(ip, p):
    """IP en la que está ahora un AP al que se le ha cambiado la dirección (None = aún no aparece). Solo valen las que
    responden con su MAC: así las credenciales no llegan a otro equipo."""
    if not p["moves"]:
        return ip
    def here():
        seen = [i for i, m in neigh_map().items() if m == p["mac"]]
        tries = list(dict.fromkeys([x for x in (p["new_ip"], *seen, ip) if x]))
        for x in tries:
            subprocess.run(["ping", "-c1", "-W1", x], capture_output=True)
        neigh = neigh_map()
        return next((x for x in tries if neigh.get(x) == p["mac"]
                     and subprocess.run(["ping", "-c1", "-W1", x], capture_output=True).returncode == 0), None)
    at = here()
    if not at and not p["new_ip"] and time.time() - p["t"] > 15 and time.time() - p["searched"] > 30:
        p["searched"] = time.time()   # por DHCP puede tener cualquier dirección
        for net in scan_targets()[0]:
            subprocess.run(["nmap", "-sn", "-n", net], capture_output=True, timeout=60)
        at = here()
    if at and at != ip:
        CREDS[at], IP_MAC[at] = creds_for(ip), p["mac"]
    return at


def owrt_verify(ip):
    """Un intento de comprobar el cambio en curso. Estados: down, mismatch, ok y reverted (el AP lo ha deshecho)."""
    p = OWRT_PENDING.get(ip)
    if not p:
        raise APError("no hay ningún cambio pendiente de comprobar en este AP")
    age = time.time() - p["t"]
    if age < 6:   # que a la WiFi le dé tiempo a recargarse: justo después aún puede verse la de antes
        return {"state": "down"}
    at = owrt_where(ip, p)
    if not at:
        return {"state": "down"}
    try:
        rc, out, err = ssh(at, owrt.INFO_CMD, timeout=15)
    except APError:
        if p["old"] and age > owrt.REVERT_AFTER + 10:
            CREDS[ip], p["old"] = p["old"], None   # la contraseña nueva no sirve: el AP habrá vuelto a la anterior
        return {"state": "down"}
    if not owrt.is_openwrt(out) or owrt.read(out)[1]["mac"] != p["mac"]:
        return {"state": "down"}
    st = owrt.outcome(out, p["token"], p["want"])
    if st == "wait":
        if age > owrt.REVERT_AFTER + 40:
            OWRT_PENDING.pop(ip, None)
            return {"state": "reverted", "info": ap_info(at)}
        return {"state": "mismatch"}
    if st == "ok" and "CONFIRMADO" in ssh(at, owrt.confirm_cmd(p["token"]), timeout=15)[1]:
        OWRT_PENDING.pop(ip, None)
        return {"state": "ok", "info": owrt_info(at, out, p["save"])}   # y guarda las credenciales nuevas en el inventario
    if st == "ok":
        if age < owrt.REVERT_AFTER + 40:
            return {"state": "mismatch"}   # justo se estaba deshaciendo, o el AP se ha reiniciado entretanto
        OWRT_PENDING.pop(ip, None)
        return {"state": "ok", "info": owrt_info(at, out, p["save"])}   # se reinició: ya no hay temporizador y conserva lo nuevo
    OWRT_PENDING.pop(ip, None)
    if p["old"]:
        CREDS[ip] = p["old"]
    return {"state": "reverted", "info": ap_info(at)}


def owrt_adopt(ip):
    rc, out, err = ssh(ip, owrt.INFO_CMD)
    if not owrt.is_openwrt(out):
        raise APError("no se pudo leer la configuración del AP")
    return owrt_info(ip, out, save=True)


def owrt_apply_saved(ip):
    e = inv_load(IP_MAC.get(ip, ""))
    out = ssh(ip, owrt.INFO_CMD)[1]
    if not e or not e.get("desired") or not owrt.is_openwrt(out):
        raise APError("este AP no tiene configuración guardada")
    want, now = e["desired"], owrt.fields(owrt.config(out))
    return owrt_apply(ip, {k: v for k, v in want.items() if k in now and now[k] != v})


def owrt_action(ip, action):
    if action == "reboot":
        try:
            ssh(ip, "reboot", timeout=8)
        except APError:
            pass  # la conexión se corta al reiniciar
        return {"ok": True}
    if action not in ("locate", "unlocate"):
        raise APError("acción desconocida")
    cmd = owrt.locate_cmd(owrt.read(ssh(ip, owrt.INFO_CMD)[1])[1]["led_name"], action == "locate")
    if not cmd or "HECHO" not in ssh(ip, cmd)[1]:
        raise APError("este AP no deja controlar su LED")
    return {"ok": True}


def inv_seen(ip, info, cfg_text, mgmt_text=""):
    """Un AP leído con éxito: se guarda o actualiza en el inventario. Si es nuevo, su
    configuración activa pasa a ser la guardada."""
    mac = info["mac"]
    IP_MAC[ip] = mac
    user, pw = creds_for(ip)
    with INV_LOCK:
        e = inv_load(mac) or {"mac": mac, "added": now_iso()}
        inv_platform(e, "ubnt")
        e.update(last_ip=ip, model=info["model"], board=info["board"], firmware=info["firmware"],
                 hostname=info["hostname"], last_seen=now_iso(), user=user, password=pw)
        if "desired" not in e:
            e.update(desired=fields_from_cfg(cfg_dict(cfg_text), cfg_dict(mgmt_text)), system_cfg=cfg_text,
                     updated=now_iso())
        elif any(k not in e["desired"] for k, _ in FIELDS):
            # guardado con una versión anterior: completar con los valores activos los campos nuevos
            act = fields_from_cfg(cfg_dict(cfg_text), cfg_dict(mgmt_text))
            e["desired"] = {**{k: act[k] for k, _ in FIELDS if k not in e["desired"]}, **e["desired"]}
        inv_save(e)
    return drift(e, cfg_text, mgmt_text)


def inv_public(e, **extra):
    """Lo que se envía a la página: nunca la contraseña SSH ni el system.cfg."""
    return {"ip": e.get("last_ip", ""), "mac": e["mac"], "hostname": e.get("hostname", ""),
            "model": e.get("model", ""), "board": e.get("board", ""), "firmware": e.get("firmware", ""),
            "last_seen": e.get("last_seen"), "platform": e.get("platform", "ubnt"), "saved": True, **extra}


def neigh_map():
    out = subprocess.run(["ip", "-4", "neigh", "show"], capture_output=True, text=True).stdout
    m = {}
    for line in out.splitlines():
        f = line.split()
        if "lladdr" in f and valid_ip(f[0]) and not {"FAILED", "INCOMPLETE"} & set(f):
            m[f[0]] = f[f.index("lladdr") + 1].lower()
    return m


def probe_known(ip, e):
    """Lee un AP del inventario en una IP ya comprobada."""
    try:
        info = ap_info(ip)
        info["status"] = "ok"
        return info
    except APError as err:
        msg = str(err)
        if msg in ("sin conexión SSH", "el AP no ha respondido a tiempo"):
            return inv_public(e, status="offline", ip=ip, error="No responde por SSH")
        return inv_public(e, status="auth" if msg == "auth" else "error", ip=ip, error=msg)


def inventory_refresh():
    """Estado de los APs guardados, sin escanear toda la red: se busca cada MAC en su
    última IP conocida (o donde la tabla ARP diga que está ahora)."""
    entries = inv_all()
    if DEMO:
        return {"aps": [inv_public(e, status="offline", error="AP simulado (demostración): solo tiene datos en la pestaña Estadísticas.")
                        for e in entries]}
    neigh = locate_aps(entries)

    def one(e):
        ip = next((i for i, m in neigh.items() if m == e["mac"]), None)
        if not ip:
            return inv_public(e, status="offline",
                              error="Sin conexión. Si ha cambiado de IP, pulsa «Buscar APs».")
        IP_MAC[ip] = e["mac"]
        return probe_known(ip, e)

    with ThreadPoolExecutor(8) as pool:
        return {"aps": list(pool.map(one, entries))}


def ap_mac(ip):
    if ip in IP_MAC:
        return IP_MAC[ip]
    rc, out, err = ssh(ip, "grep '^serialno=' /proc/ubnthal/system.info")
    serial = out.strip().split("=")[-1].lower()
    if not re.fullmatch(r"[0-9a-f]{12}", serial):
        raise APError("no se pudo identificar el AP")
    IP_MAC[ip] = ":".join(serial[i:i + 2] for i in range(0, 12, 2))
    return IP_MAC[ip]


def inv_adopt(ip):
    rc, out, err = ssh(ip, "cat /tmp/system.cfg; echo @@; cat /etc/persistent/cfg/mgmt 2>/dev/null; true")
    cfg, _, mgmt = out.partition("@@\n")
    if rc != 0 or not cfg.strip():
        raise APError("no se pudo leer /tmp/system.cfg")
    mac = ap_mac(ip)
    with INV_LOCK:
        e = inv_load(mac)
        if not e:
            raise APError("este AP no está en el inventario")
        e.update(desired=fields_from_cfg(cfg_dict(cfg), cfg_dict(mgmt)), system_cfg=cfg, updated=now_iso())
        inv_save(e)
    return ap_info(ip)


def inv_apply_saved(ip):
    e = inv_load(ap_mac(ip))
    if not e or not e.get("desired"):
        raise APError("este AP no tiene configuración guardada")
    rc, out, err = ssh(ip, "cat /tmp/system.cfg; echo @@; cat /etc/persistent/cfg/mgmt 2>/dev/null; true")
    cfg, _, mgmt = out.partition("@@\n")
    if rc != 0 or not cfg.strip():
        raise APError("no se pudo leer /tmp/system.cfg")
    want, now = e["desired"], fields_from_cfg(cfg_dict(cfg), cfg_dict(mgmt))
    # Solo lo que difiere: un valor que aquí no se sabe poner (otra zona horaria, otro país) no debe impedir el resto.
    diff = {k for k in want if want[k] != now.get(k)}
    for group in (("macfilter", "macs"), ("syslog_ip", "syslog_port"),
                  ("ipmode", "ip", "netmask", "gateway", "dns1", "dns2")):   # se validan juntos
        if diff & set(group):
            diff |= set(group) & set(want)
    return ap_apply(ip, {k: want[k] for k in diff})


def inv_copy(ip, src, with_name, with_ip):
    """La configuración guardada de otro AP, traducida a lo que admite el de esa IP. No escribe nada: la página la pone como
    cambios sin guardar. Devuelve {"values": ajustes, "notes": lo que no se ha podido copiar igual}."""
    s = inv_load(src)
    if not s or not s.get("desired"):
        raise APError("ese AP no tiene configuración guardada")
    info = ap_info(ip)
    if info["mac"] == s["mac"]:
        raise APError("es el mismo AP")
    w, ow, was_ow, notes = s["desired"], info.get("platform") == "openwrt", s.get("platform") == "openwrt", []
    if ow and not info["nets_info"]:
        raise APError("este AP no tiene ninguna red WiFi: crea la primera en su página, LuCI")
    v = {k: w[k] for k in ("ssid", "hidden", "isolate", "dtim", "uapsd", "mcast", "macfilter", "macs") if k in w}
    here = [r["band"] for r in info["radios"]] if ow else ["2g"]
    both = lambda bands: " y ".join(owrt.BANDS.get(b, b) for b in bands)

    # Red principal
    if w.get("psk"):
        v["psk"] = w["psk"]
    else:
        notes.append(f"«{w.get('ssid', '')}» estaba abierta: revisa su contraseña.")
    main = w.get("main_bands") or (owrt.networks(owrt.uci_dict(s.get("system_cfg") or "")["wireless"]) or [{}])[0].get("bands") if was_ow else ["2g"]
    main = main or here
    mine = [b for b in here if b in main] or here
    if set(main) - set(mine):
        notes.append(f"«{w.get('ssid', '')}» emitía en {both(main)}; en este AP, en {both(mine)}.")
    if ow:
        v.update(on=w.get("on", True), main_bands=mine)
    elif not w.get("on", True):
        notes.append(f"«{w.get('ssid', '')}» estaba apagada; en este AP la red principal siempre está encendida.")

    # Redes adicionales. Las que ya existen con ese nombre se reaprovechan.
    nets, used, old = [], [(v.get("ssid"), b) for b in mine], {x["ssid"]: x["id"] for x in info["adv"]["nets"] if x.get("id")}
    for x in w.get("nets") or []:
        y = {k: x.get(k) for k in ("ssid", "psk", "open", "hidden", "guest", "isolate", "vlan")}
        was = x.get("bands") or ["2g"]
        bands = [b for b in here if b in was]
        if not bands:
            notes.append(f"«{x['ssid']}» no se copia: era de {both(was)} y este AP no tiene esa banda.")
            continue
        if any((x["ssid"], b) in used for b in bands) and x.get("on", True):
            notes.append(f"«{x['ssid']}» no se repite: ya hay otra con ese nombre en {both(bands)}.")
            continue
        if not ow and not x.get("on", True):
            notes.append(f"«{x['ssid']}» no se copia: estaba apagada, y este AP no permite tener redes apagadas.")
            continue
        if len(nets) == MAX_NETS:
            notes.append(f"«{x['ssid']}» no se copia: caben {MAX_NETS} además de la principal.")
            continue
        if ow:
            y.update(on=x.get("on", True), bands=bands)
            if x["ssid"] in old:
                y["id"] = old.pop(x["ssid"])
            if y["guest"] and y["vlan"]:
                notes.append(f"«{x['ssid']}» era de invitados con la VLAN {y['vlan']}: aquí no se pueden combinar, y queda de invitados sin VLAN.")
                y["vlan"] = ""
        used += [(x["ssid"], b) for b in bands]
        nets.append(y)
    v["nets"] = nets

    # Radio: banda a banda, y solo lo que este AP admite
    radios = info["radios"] if ow else [{"sfx": "", "band": "2g", "band_name": "2,4 GHz", "widths": ["20", "40"],
                                         "channels": [{"channel": i} for i in range(1, 14)], "txpowers": list(range(4, info["txpower_max"] + 1))}]
    if was_ow:
        first = owrt.uci_dict(s.get("system_cfg") or "")["wireless"]
        from_ = {first[n].get("band"): x for n, x in owrt.ordered_radios(first)}
    else:
        from_ = {"2g": ""}
    for r in radios:
        if r["band"] not in from_:
            notes.append(f"El otro AP no tenía {r['band_name']}: esa banda se queda sin las redes copiadas. Para usarla, elige las dos bandas en cada red.")
            continue
        for k, free, ok, text in (("channel", "0", [str(c["channel"]) for c in r["channels"]], "el canal {}"),
                                  ("width", None, r["widths"], "{} MHz de ancho"),
                                  ("txpower", "auto", [str(t) for t in r["txpowers"]], "{} dBm de potencia")):
            x = w.get(k + from_[r["band"]])
            if x is None:
                continue
            if x == free or x in ok:
                v[k + r["sfx"]] = x
            else:
                notes.append(f"Este AP no admite {text.format(x)} en {r['band_name']}: se queda como está.")
    if w.get("country") in COUNTRIES:
        v["country"] = w["country"]

    # Sistema y red
    if w.get("tz") in TIMEZONES:
        v["tz"] = w["tz"]
    if "ntp" in w:   # el firmware de Ubiquiti solo admite un servidor
        v["ntp"] = w["ntp"] if ow else (w["ntp"].split() or [""])[0]
    if not ow or info["led_name"]:
        v["led"] = w.get("led", True)
    ours = str(w.get("syslog_port")) == str(SYSLOG_PORT) and w.get("syslog_ip")
    v.update(syslog_ip=info["syslog_self"]["ip"] if ours else w.get("syslog_ip", ""), syslog_port=str(w.get("syslog_port") or "514"))
    if with_name:
        v["name"] = w.get("name", "")
    if with_ip and w.get("ipmode") == "static":
        v.update({k: w.get(k, "") for k in ("ipmode", "ip", "netmask", "gateway", "dns1", "dns2")})
    elif w.get("ipmode") == "static":
        notes.append(f"El otro AP tenía la IP fija {w.get('ip', '')}: no se ha copiado.")
    return {"values": v, "notes": notes, "from": ap_label(s)}


def inv_forget(mac):
    with INV_LOCK:
        try:
            os.remove(inv_path(mac))
        except FileNotFoundError:
            pass
    for ip in [i for i, m in list(IP_MAC.items()) if m == mac]:
        IP_MAC.pop(ip, None)
        CREDS.pop(ip, None)
    return {"ok": True}


REBOOTED = {}  # ip -> cuándo se le ordenó reiniciar, para no dar por bueno un cambio antes de que lo haga


def ap_apply(ip, changes):
    if not isinstance(changes, dict):
        raise APError("petición no válida")
    rc, out, err = ssh(ip, "cat /tmp/system.cfg; echo @@; cat /etc/persistent/cfg/mgmt 2>/dev/null; echo @@; "
                           "grep '^radio.1.txpower.max=' /etc/board.info")
    cfg, mgmt_text, txline = (out.split("@@\n") + ["", ""])[:3]
    if rc != 0 or not cfg.strip():
        raise APError("no se pudo leer /tmp/system.cfg")
    d, mgmt_d = cfg_dict(cfg), cfg_dict(mgmt_text)
    txmax = int(re.sub(r"\D", "", txline) or 23)
    n, m = user_wlan(d)
    new = {}
    if "ssid" in changes:
        ssid = check_ssid(str(changes["ssid"]))
        new[f"wireless.{n}.ssid"] = ssid
        if m:
            new[f"aaa.{m}.ssid"] = ssid
    if "psk" in changes:
        if not m:
            raise APError("esta red no tiene sección de cifrado (aaa)")
        new[f"aaa.{m}.wpa.psk"] = check_psk(str(changes["psk"]))
    if "name" in changes:
        name = str(changes["name"]).strip()
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", name):
            raise APError("nombre del AP no válido: letras, números y guiones (máx. 63, sin espacios)")
        new["resolv.host.1.name"] = name
        new["resolv.host.1.status"] = "enabled"
    if "hidden" in changes:
        new[f"wireless.{n}.hide_ssid"] = "true" if changes["hidden"] else "false"
        if m and f"aaa.{m}.hide_ssid" in d:
            new[f"aaa.{m}.hide_ssid"] = new[f"wireless.{n}.hide_ssid"]
    if "channel" in changes:
        ch = str(changes["channel"])
        if ch not in [str(c) for c in range(0, 14)]:
            raise APError("canal no válido (0 = automático, 1–13)")
        new["radio.1.channel"] = ch
    if "country" in changes:
        cc = str(changes["country"])
        if cc not in COUNTRIES:
            raise APError("país no soportado")
        new["radio.1.countrycode"] = cc
    new_creds = None
    if "password" in changes:
        user = str(changes.get("user") or d.get("users.1.name", "ubnt"))
        pw = str(changes["password"])
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
            raise APError("usuario no válido: minúsculas, números, - y _ (máx. 32)")
        if not pw:
            raise APError("la contraseña de acceso no puede estar vacía")
        # Sin acentos ni ñ: el firmware del AP no garantiza manejarlos y podrías quedarte fuera.
        if any(not (32 <= ord(c) < 127) for c in pw):
            raise APError("la contraseña de acceso no puede llevar acentos, ñ ni otros caracteres no ASCII")
        h = subprocess.run(["openssl", "passwd", "-1", "-stdin"], input=pw,
                           capture_output=True, text=True).stdout.strip()
        if not h.startswith("$1$"):
            raise APError("no se pudo cifrar la contraseña (¿está openssl instalado?)")
        new["users.1.name"] = user
        new["users.1.password"] = h
        new_creds = (user, pw)
    adv, mg, new_ip = adv_changes(d, changes, txmax)
    new.update(adv)
    main_ssid, now = new.get(f"wireless.{n}.ssid", d.get(f"wireless.{n}.ssid")), read_nets(d)
    if "ssid" in changes and "nets" not in changes and main_ssid in [x["ssid"] for x in now]:
        raise APError(f"ya hay una red adicional con el nombre «{main_ssid}»")
    if "nets" in changes:   # al final: se numera sobre el resto de cambios
        nets = check_nets(changes["nets"], main_ssid)
        if nets != now:
            new.update(nets_changes(cfg_dict(cfg_set(cfg, new)), nets))
    new = {k: v for k, v in new.items() if d.get(k) != v}  # None = borrar: solo si existe
    mg = {k: v for k, v in mg.items() if mgmt_d.get(k, "true") != v}
    if new or mg:
        # Sin esto, el firmware arranca siempre con la configuración de fábrica
        # (considera que el AP está sin adoptar) e ignora la guardada en la flash.
        new["mgmt.is_default"] = "false"
        new = {k: v for k, v in new.items() if d.get(k) != v}
    if not new and not mg:
        return {"changed": [], "info": ap_info(ip)}
    if new_ip == ip:
        new_ip = None

    os.makedirs(BACKUPS, mode=0o700, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    fd = os.open(os.path.join(BACKUPS, f"{ip}-{stamp}.cfg"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # lleva contraseñas
    with os.fdopen(fd, "w") as f:
        f.write(cfg)

    # 1) Escribir la configuración en la flash con cfgmtd y comprobarla leyéndola de vuelta.
    # 2) Reiniciar el AP para que arranque con ella. No se usa "syswrapper.sh apply-config":
    #    en estos AP sin controlador reinicia todos los servicios y deja el AP colgado.
    # /etc/persistent/cfg/mgmt con mgmt.is_default=false hace que el AP arranque como
    # "configurado" (LED verde). Se crea solo si no existe: en un AP adoptado por un
    # controlador ese fichero ya existe y lleva sus datos, que no se tocan.
    script = ("cat > /tmp/uapman.cfg && "
              "{ [ -s /etc/persistent/cfg/mgmt ] || { mkdir -p /etc/persistent/cfg && "
              "printf 'mgmt.is_default=false\\nmgmt.led_enabled=true\\n' > /etc/persistent/cfg/mgmt; }; } && "
              + "".join(f"sed -i '/^{re.escape(k)}=/d' /etc/persistent/cfg/mgmt && echo '{k}={v}' >> /etc/persistent/cfg/mgmt && "
                        for k, v in mg.items())  # solo mgmt.led_enabled=true|false, validado antes
              + "cfgmtd -w -p /etc -f /tmp/uapman.cfg >/dev/null 2>&1 && "
              "cfgmtd -r -t 1 -f /tmp/uapman.chk >/dev/null 2>&1 && "
              "cmp -s /tmp/uapman.cfg /tmp/uapman.chk && echo GUARDADO; "
              "rm -f /tmp/uapman.chk")
    rc, out, err = ssh(ip, script, stdin=cfg_set(cfg, new).encode(), timeout=60)
    if "GUARDADO" not in out:
        raise APError("no se ha podido guardar en la flash del AP (nada ha cambiado): "
                      + (err.strip() or out.strip() or f"código {rc}"))
    ssh(ip, "nohup sh -c 'sleep 1; reboot' >/dev/null 2>&1 </dev/null & echo REINICIANDO", timeout=15)
    REBOOTED[ip] = REBOOTED[new_ip or ip] = time.time()
    if new_creds:
        CREDS[ip] = new_creds  # al volver, el AP ya pide las credenciales nuevas
    try:
        mac = ap_mac(ip)
    except APError:
        mac = None
    if new_ip:  # con IP fija nueva, el AP volverá en otra dirección
        if ip in CREDS:
            CREDS[new_ip] = CREDS[ip]
        if mac:
            IP_MAC[new_ip] = mac
    # Lo que se acaba de guardar en el AP pasa a ser su configuración guardada en el inventario.
    if mac:
        new_cfg = cfg_set(cfg, new)
        with INV_LOCK:
            e = inv_load(mac) or {"mac": mac, "added": now_iso()}
            e.update(last_ip=new_ip or ip, desired=fields_from_cfg(cfg_dict(new_cfg), {**mgmt_d, **mg}),
                     system_cfg=new_cfg, updated=now_iso())
            if new_creds:
                e["user"], e["password"] = new_creds
            elif "user" not in e:
                e["user"], e["password"] = creds_for(ip)
            inv_save(e)
    # 3) La página comprueba después, con /api/ap/verify, que el AP vuelve con estos valores.
    expect = {**new, **{f"mgmt:{k}": v for k, v in mg.items()}}
    changed = sorted(list(new) + [f"mgmt:{k}" for k in mg])
    return {"changed": changed, "expect": expect, "new_ip": new_ip}


def ap_verify(ip, expect):
    """Un solo intento rápido: ¿responde el AP y tiene los valores esperados?"""
    try:
        rc, out, err = ssh(ip, "cat /proc/uptime; echo @@; cat /tmp/system.cfg; echo @@; cat /etc/persistent/cfg/mgmt 2>/dev/null; true", timeout=8)
    except APError as e:
        if str(e) == "auth":
            raise
        return {"state": "down"}
    up, cur, mgmt = (out.split("@@\n") + ["", ""])[:3]
    d = cfg_dict(cur) if rc == 0 else {}
    if not d:
        return {"state": "down"}
    if ip in REBOOTED and float(up.split()[0]) > time.time() - REBOOTED[ip] + 2:
        return {"state": "down"}   # aún no se ha reiniciado: lo del LED ya se lee cambiado, pero no está aplicado
    d.update({f"mgmt:{k}": v for k, v in cfg_dict(mgmt).items()})
    wrong = [k for k, v in expect.items() if d.get(k) != (None if v is None else str(v))]
    if wrong:
        return {"state": "mismatch", "wrong": wrong}
    return {"state": "ok", "info": ap_info(ip)}


# ---------- registros de los AP (syslog por UDP) ----------
# Cada AP solo sabe enviar a una dirección: uapman los recibe, los guarda en state/logs.db y, si se
# pide en Ajustes, manda una copia a otro servidor. El texto llega de la red: nunca es de fiar.

LOGS_DB = os.path.join(STATE, "logs.db")
LOG_MAX_ROWS = 300_000
LOG_MAX_RATE = 300          # mensajes por segundo; lo que pase de ahí se descarta
LOG_STATE = {"error": None, "routine": 0, "lost": 0, "since": int(time.time())}
LOG_STOP = threading.Event()
LOG_RE = re.compile(r"<(\d{1,3})>(?:[A-Z][a-z]{2} +\d+ [\d:]{8} )?(?:([^:]*?): )?(.*)", re.S)
LOG_HEAD_MAC = re.compile(r"\b([0-9a-f]{12})\b")
LOG_PROC = re.compile(r"([\w./-]{1,40})(?:\[(\d+)\])?: ?(.*)", re.S)
LOG_MACS = re.compile(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", re.I)


def is_own_ip(ip):
    """¿Es una dirección de este equipo? (solo se puede escuchar en las propias)"""
    if not ip:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as x:
        try:
            x.bind((ip, 0))
            return True
        except OSError:
            return False


def own_ip_for(ip):
    """La IP de este equipo que ve un AP: la de la interfaz por la que se llega a él (no envía nada)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as x:
        try:
            x.connect((ip, 9))
            return x.getsockname()[0]
        except OSError:
            return ""


def logs_db():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    os.close(os.open(LOGS_DB, os.O_CREAT | os.O_RDWR, 0o600))
    db = sqlite3.connect(LOGS_DB, timeout=15)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, mac TEXT, "
               "sev INTEGER, proc TEXT, msg TEXT)")
    db.execute("CREATE INDEX IF NOT EXISTS logs_ts ON logs (ts)")
    return db


def parse_syslog(raw):
    """(mac_de_la_cabecera, gravedad, proceso, pid, mensaje) de un paquete, o None si no lo es.
    Ejemplo: <86>Dec 19 16:14:37 U2Sv2,f09fc2b47cce,v4.3.28.11361: dropbear[11778]: texto"""
    text = "".join(c if c.isprintable() else " " for c in raw[:2048].decode("utf-8", "replace")).strip()
    m = LOG_RE.fullmatch(text)
    if not m or int(m[1]) > 191:
        return None
    head, body, mac = m[2] or "", m[3], ""
    h = LOG_HEAD_MAC.search(head)
    if h:
        mac = ":".join(h[1][i:i + 2] for i in range(0, 12, 2))
    elif head:          # sin la cabecera de Ubiquiti: lo que parecía cabecera es el proceso (OpenWrt pone antes el nombre del AP)
        head = re.sub(r"^[\w.-]+ (?=[\w./-]+(\[\d+\])?$)", "", head)
        body = f"{head}: {body}"
    body = re.sub(r"^[:\s]+", "", body)    # mcad, wevent… escriben «: mcad[1195]: texto»
    p = LOG_PROC.fullmatch(body)
    return (mac, int(m[1]) & 7) + ((p[1], p[2] or "", p[3]) if p else ("", "", body))


def routine_log(own, mac, proc, pid, msg, me):
    """Ruido conocido que taparía lo demás: las entradas por SSH del propio gestor (una por minuto) y los
    intentos de un AP sin controlador de encontrar uno. own recuerda las sesiones SSH del gestor."""
    if proc == "dropbear":
        if me and re.match(rf"Child connection from {re.escape(me)}:", msg):
            own[(mac, pid)] = time.time()
            if len(own) > 500:
                for k in sorted(own, key=own.get)[:250]:
                    del own[k]
            return True
        if (mac, pid) in own:
            if re.search(r"bad password|nonexistent|max auth", msg, re.I):
                return False
            if msg.startswith("Exit"):
                own.pop((mac, pid), None)
            return True
    return proc == "mcad" and ("http://unifi:8080/inform" in msg or "reporter_next_inform_method" in msg)


def log_receiver():
    own, buf, known, me = {}, [], {}, {}
    db, sock, out = None, None, socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    refresh = purge = sec = rate = 0
    while not LOG_STOP.is_set():
        try:
            if sock is None:
                db = db or logs_db()
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)   # aguantar ráfagas
                sock.bind((HOST, SYSLOG_PORT))
                sock.settimeout(1)
                LOG_STATE["error"] = None
            now = int(time.time())
            if now - refresh >= 20:     # los AP del inventario, los únicos de los que se aceptan mensajes
                refresh, known = now, {e["mac"]: e.get("last_ip", "") for e in inv_all()}
                me = {mac: own_ip_for(ip) for mac, ip in known.items() if ip}
            if now - purge >= 3600:
                purge = now
                db.execute("DELETE FROM logs WHERE ts < ?", (now - setting("log_days") * 86400,))
                db.execute("DELETE FROM logs WHERE id <= (SELECT MAX(id) FROM logs) - ?", (LOG_MAX_ROWS,))
                db.commit()
            try:
                raw, addr = sock.recvfrom(4096)
            except socket.timeout:
                raw = None
            if raw:
                now = int(time.time())
                sec, rate = (sec, rate + 1) if now == sec else (now, 1)
                got = parse_syslog(raw) if rate <= LOG_MAX_RATE else None
                if rate > LOG_MAX_RATE:
                    LOG_STATE["lost"] += 1
                if got:
                    mac, sev, proc, pid, msg = got
                    mac = mac or next((m for m, ip in known.items() if ip == addr[0]), "")
                    if mac in known:
                        cfg = load_settings()
                        dest = cfg["log_forward_ip"]
                        if dest and addr[0] != dest:
                            try:
                                out.sendto(raw, (dest, cfg["log_forward_port"]))
                            except OSError:
                                pass    # que el otro servidor falle no afecta a lo que se guarda aquí
                        if routine_log(own, mac, proc, pid, msg, me.get(mac)):
                            LOG_STATE["routine"] += 1
                        else:
                            buf.append((now, mac, sev, proc, msg[:1000]))
            if buf and (not raw or len(buf) >= 100 or now > buf[0][0]):
                db.executemany("INSERT INTO logs (ts, mac, sev, proc, msg) VALUES (?,?,?,?,?)", buf)
                db.commit()
                buf = []
        except Exception as e:   # el receptor no debe morir nunca
            LOG_STATE["error"] = f"no se pueden recibir registros en el puerto UDP {SYSLOG_PORT}: {e}"
            print("registros:", LOG_STATE["error"], flush=True)
            if sock:
                sock.close()
            sock, db, buf = None, None, buf[-1000:]
            LOG_STOP.wait(15)
    if buf and db:
        db.executemany("INSERT INTO logs (ts, mac, sev, proc, msg) VALUES (?,?,?,?,?)", buf)
        db.commit()


def logs_target(e):
    """Adónde envía un AP sus registros según su configuración guardada: off, on (a uapman), stale (a una
    IP antigua de este equipo: se reconoce por el puerto) u other (otro servidor)."""
    want = e.get("desired") or {}
    to, port = want.get("syslog_ip") or "", str(want.get("syslog_port") or "514")
    own = own_ip_for(e.get("last_ip") or "0.0.0.0")
    ours = port == str(SYSLOG_PORT)
    return {"to": to, "port": port, "own_ip": own,
            "state": "off" if not to else "on" if ours and (to == own or is_own_ip(to)) else "stale" if ours else "other"}


LOG_FIX = {}          # mac -> {"own": IP nueva, "since": cuándo se vio, "next": no antes de}
LOG_FIX_RETRY = 1800


def fix_log_targets():
    """Si este equipo ha cambiado de IP, los AP con OpenWrt que le envían sus registros pasan a la nueva. Los de Ubiquiti no se
    tocan: tendrían que reiniciarse, y eso lo decide el usuario (botón «Corregir»). Se llama tras cada recogida."""
    for e in inv_all():
        mac, t, now = e["mac"], logs_target(e), time.time()
        if t["state"] != "stale" or not t["own_ip"] or e.get("platform") != "openwrt" or mac not in LAST:
            LOG_FIX.pop(mac, None)
            continue
        f = LOG_FIX.get(mac)
        if not f or f["own"] != t["own_ip"]:   # en la siguiente recogida, si la IP sigue siendo esa
            LOG_FIX[mac] = {"own": t["own_ip"], "since": now, "next": 0}
        elif now >= f["next"]:
            f["next"] = now + LOG_FIX_RETRY
            threading.Thread(target=fix_log_target, args=(LAST[mac]["ap"]["ip"], e, t), daemon=True, name="ip-registros").start()


def fix_log_target(ip, e, t):
    name = ap_label(e)
    try:
        active = owrt.fields(owrt.config(ssh(ip, owrt.INFO_CMD)[1]))
        if (active["syslog_ip"], str(active["syslog_port"])) != (t["to"], t["port"]):
            raise APError("el AP tiene ahora otro destino, no el guardado")
        new = {"syslog_ip": t["own_ip"], "syslog_port": t["port"]}
        state = "ok" if not owrt_apply(ip, new)["changed"] else ""
        end = time.time() + owrt.REVERT_AFTER + 60
        while state not in ("ok", "reverted") and time.time() < end:
            time.sleep(3)
            if ip not in OWRT_PENDING:    # lo ha comprobado otro (la página)
                break
            state = owrt_verify(ip)["state"]
        if state != "ok":
            raise APError("el AP no ha confirmado el cambio")
        with INV_LOCK:   # al confirmar se guarda todo lo activo: si había otras diferencias con lo guardado, que sigan viéndose
            cur = inv_load(e["mac"])
            if cur:
                cur["desired"] = {**e["desired"], **new}
                inv_save(cur)
        now = int(time.time())
        with STATS_LOCK:
            db = stats_db()
            with db:
                db.execute("INSERT INTO events (key, kind, severity, mac, message, start, end) VALUES (?,?,?,?,?,?,?)",
                           (f"log_target:{e['mac']}:{now}", "log_target", "info", e["mac"],
                            f"{name} envía sus registros a la nueva IP de este equipo ({t['own_ip']}; antes {t['to']})", now, now))
            db.close()
        print(f"registros: {name} los envía ahora a {t['own_ip']} (antes {t['to']})", flush=True)
    except Exception as x:
        print(f"registros: no se ha podido actualizar el destino en {name}: {x}", flush=True)


def logs_in_use():
    """¿Algún AP está configurado para enviar a uapman? Si no, la pestaña Registros no se muestra."""
    return any(logs_target(e)["state"] in ("on", "stale") for e in inv_all())


def logs_query(mac, level, text, before, limit):
    aps = []
    for e in inv_all():
        aps.append({"mac": e["mac"], "ip": e.get("last_ip", ""), "name": ap_label(e), "auto": e.get("platform") == "openwrt", **logs_target(e)})
    out = {"aps": aps, "port": SYSLOG_PORT, "rows": [], "names": {}, "more": False, "demo": DEMO,
           "error": LOG_STATE["error"], "routine": LOG_STATE["routine"], "lost": LOG_STATE["lost"],
           "since": LOG_STATE["since"], "forward": setting("log_forward_ip"), "forward_port": setting("log_forward_port")}
    if DEMO:
        return out
    with STATS_LOCK:
        db = stats_db()
        try:
            names = current_names(db)
        finally:
            db.close()
    where, args = ["sev <= ?"], [level]
    if mac:
        where.append("mac = ?")
        args.append(mac)
    if before:
        where.append("id < ?")
        args.append(before)
    if text:
        like = lambda t: "%" + re.sub(r"([\\%_])", r"\\\1", t) + "%"
        # también por el nombre o el alias de un cliente, aunque en el registro solo salga su MAC
        macs = [m for m, n in names.items() if text.lower() in n.lower()][:20]
        where.append("(" + " OR ".join(["msg LIKE ? ESCAPE '\\'", "proc LIKE ? ESCAPE '\\'"] + ["msg LIKE ?"] * len(macs)) + ")")
        args += [like(text), like(text)] + [f"%{m}%" for m in macs]
    db = logs_db()
    try:
        rows = db.execute(f"SELECT id, ts, mac, sev, proc, msg FROM logs WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?",
                          args + [limit + 1]).fetchall()
        last = dict(db.execute("SELECT mac, MAX(ts) FROM logs GROUP BY mac").fetchall())
    finally:
        db.close()
    for a in aps:
        a["last"] = last.get(a["mac"])
    out["more"], rows = len(rows) > limit, rows[:limit]
    out["rows"] = [dict(zip(("id", "ts", "mac", "sev", "proc", "msg"), r)) for r in rows]
    seen = {m.lower() for r in rows for m in LOG_MACS.findall(r[5])} | {r[2] for r in rows}
    out["names"] = {m: names[m] for m in seen if names.get(m, m) != m}
    return out


# ---------- descubrimiento ----------

def has_carrier(dev):
    try:
        with open(f"/sys/class/net/{dev}/carrier") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def scan_targets():
    nets, hosts = set(), set()
    out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        f = line.split()
        dev, cidr = f[1], f[3]
        if dev == "lo" or not has_carrier(dev):
            continue
        net = ipaddress.ip_interface(cidr).network
        if 22 <= net.prefixlen <= 30:
            nets.add(str(net))
    out = subprocess.run(["ip", "-4", "route", "show"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        f = line.split()
        if f and valid_ip(f[0]) and "dev" in f and has_carrier(f[f.index("dev") + 1]):
            hosts.add(f[0])  # rutas a un solo equipo, p. ej. un AP por cable
    return nets, hosts


def discover():
    if DEMO:
        raise APError(DEMO_MSG)
    nets, hosts = scan_targets()
    for net in nets:
        subprocess.run(["nmap", "-sn", "-n", net], capture_output=True, timeout=120)
    for h in hosts:
        subprocess.run(["ping", "-c1", "-W1", h], capture_output=True)
    neigh = neigh_map()
    found = {ip: mac for ip, mac in neigh.items() if mac[:8] in UBNT_OUI}
    known = {e["mac"]: e for e in inv_all()}
    # La tabla ARP manda: se olvidan las asociaciones IP→MAC que ya no son ciertas.
    for ip in list(IP_MAC):
        if neigh.get(ip) and neigh[ip] != IP_MAC[ip]:
            IP_MAC.pop(ip, None)
    IP_MAC.update(found)
    for ip in list(CREDS):  # los añadidos a mano también
        found.setdefault(ip, "")

    def probe(item):
        ip, mac = item
        try:
            info = ap_info(ip)
            info["mac"] = info.get("mac") or mac  # la que dice el propio AP manda
            info["status"] = "ok"
            return info
        except APError as e:
            return {"ip": ip, "mac": mac, "status": "auth" if str(e) == "auth" else "error",
                    "error": str(e)}

    with ThreadPoolExecutor(8) as pool:
        aps = list(pool.map(probe, sorted(found.items())))
    seen = {a.get("mac") for a in aps}
    for a in aps:
        if a.get("mac") in known and a["status"] != "ok":
            a.update(saved=True, hostname=known[a["mac"]].get("hostname", ""),
                     model=known[a["mac"]].get("model", ""))
    aps += [inv_public(e, status="offline", error="No se ha encontrado en la red")
            for mac, e in known.items() if mac not in seen]
    return {"aps": aps, "scanned": sorted(nets) + sorted(hosts)}


# ---------- estadísticas (como el panel del controlador) ----------
# Cada minuto se pide a cada AP del inventario su informe «mca-dump» (el mismo JSON que el AP
# envía al controlador). Se guarda una muestra resumida en state/stats.db (30 días) y el último
# informe completo en memoria, para las tablas de clientes.

STATS_DB = os.path.join(STATE, "stats.db")
STATS_LOCK = threading.Lock()
LAST = {}  # mac -> {"ts", "ap": {...}, "clients": [...]}


# ---------- ajustes del gestor (pestaña «Ajustes») ----------
SETTINGS_FILE = os.path.join(STATE, "settings.json")
# Cada ajuste: clave, sección, texto, unidad, mínimo, máximo, valor por defecto, explicación.
# Los valores por defecto son los que tenía el gestor fijos; las variables de entorno antiguas los siguen cambiando.
SETTINGS_META = [
    ("disconnect_min", "Clientes", "Tiempo sin ver a un cliente para considerarlo desconectado", "minutos", 2, 120, 3,
     "Si pasa más de este tiempo sin verlo, cuenta como desconexión; si después aparece en otro AP es una conexión "
     "nueva, no un roaming. Afecta a la banda de AP, a los cambios de AP y a los cortes de las gráficas del cliente, "
     "también con los datos ya guardados. Tiene que ser al menos el doble del intervalo de recogida."),
    ("weak_signal_dbm", "Clientes", "Alerta de señal débil por debajo de", "dBm", -90, -50, -70,
     "Media de los últimos 10 minutos en el AP al que está conectado. La alerta se cierra cuando sube 3 dBm por encima. "
     "En las tablas, la señal es «buena» a partir de 10 dBm más que este valor."),
    ("busy_channel_pct", "Puntos de acceso", "Alerta de canal muy ocupado a partir de", "%", 20, 95, 60,
     "Uso del canal medio de los últimos 15 minutos. Se cierra cuando baja 10 puntos por debajo."),
    ("high_mem_pct", "Puntos de acceso", "Alerta de memoria casi llena a partir de", "%", 50, 99, 90,
     "Memoria usada media de los últimos 15 minutos. Se cierra cuando baja 5 puntos por debajo."),
    ("stats_every_s", "Recogida de datos", "Recoger datos de cada AP cada", "segundos", 30, 600,
     int(os.environ.get("UAPMAN_STATS_EVERY", "60")),
     "Más a menudo da gráficas más finas y avisos antes, a cambio de más conexiones al AP y una base de datos más grande."),
    ("keep_days", "Recogida de datos", "Guardar las estadísticas durante", "días", 1, 365, 30,
     "Si lo reduces, los datos más antiguos se borran en la siguiente recogida. Los alias y las notas no caducan."),
    ("rescan_min", "Recogida de datos", "Buscar en la red un AP perdido como mucho cada", "minutos", 1, 120,
     max(1, int(os.environ.get("UAPMAN_RESCAN_EVERY", "600")) // 60),
     "Si un AP no responde en su última IP, se escanea la red para encontrarlo por su MAC (por si ha cambiado de IP)."),
    ("log_days", "Registros", "Guardar los registros de los AP durante", "días", 1, 365, 14,
     "Los que envían los AP a la pestaña Registros. Como mucho se guardan 300.000 líneas."),
    ("log_forward_ip", "Registros", "Reenviarlos también a otro servidor syslog (IP)", "", None, None, "",
     "Opcional. uapman guarda los mensajes y manda una copia de todos a esta dirección, por UDP y sin cifrar. Vacío = no reenviar."),
    ("log_forward_port", "Registros", "Puerto del otro servidor", "UDP", 1, 65535, 514, "Casi siempre es el 514."),
]
SETTINGS_DEFAULT = {k: d for k, _, _, _, lo, hi, d, _ in SETTINGS_META}
SETTINGS_LIMITS = {k: (lo, hi) for k, _, _, _, lo, hi, d, _ in SETTINGS_META if lo is not None}
SETTINGS_IP = {k for k, _, _, _, lo, *_ in SETTINGS_META if lo is None}
SETTINGS_LOCK = threading.Lock()
_settings_cache = {"mtime": None, "value": None}
SETTINGS_CHANGED = threading.Event()   # despierta al recolector si cambia el intervalo


def load_settings():
    try:
        mtime = os.stat(SETTINGS_FILE).st_mtime_ns
    except OSError:
        mtime = None
    if _settings_cache["value"] is not None and _settings_cache["mtime"] == mtime:
        return dict(_settings_cache["value"])
    try:
        with open(SETTINGS_FILE) as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    out = dict(SETTINGS_DEFAULT)
    for k, (lo, hi) in SETTINGS_LIMITS.items():
        if isinstance(saved.get(k), int) and lo <= saved[k] <= hi:
            out[k] = saved[k]
    for k in SETTINGS_IP:
        if isinstance(saved.get(k), str) and valid_ip(saved[k]):
            out[k] = saved[k]
    _settings_cache.update(mtime=mtime, value=dict(out))
    return out


def save_settings(changes):
    with SETTINGS_LOCK:
        cur = load_settings()
        labels = {k: t for k, _, t, *_ in SETTINGS_META}
        for k, v in changes.items():
            if k in SETTINGS_IP:
                v = str(v or "").strip()
                if v and not valid_ip(v):
                    raise APError(f"«{labels[k]}»: tiene que ser una dirección IP, o quedar vacío")
                cur[k] = v
                continue
            if k not in SETTINGS_LIMITS:
                raise APError(f"ajuste desconocido: {k}")
            lo, hi = SETTINGS_LIMITS[k]
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise APError(f"«{labels[k]}»: tiene que ser un número entero")
            if not lo <= v <= hi:
                raise APError(f"«{labels[k]}»: tiene que estar entre {lo} y {hi}")
            cur[k] = v
        if cur["disconnect_min"] * 60 < 2 * cur["stats_every_s"]:
            raise APError("el tiempo de desconexión tiene que ser al menos el doble del intervalo de recogida "
                          f"(con {cur['stats_every_s']} s, como mínimo {-(-2 * cur['stats_every_s'] // 60)} minutos)")
        if cur["log_forward_port"] == SYSLOG_PORT and is_own_ip(cur["log_forward_ip"]):
            raise APError("esa dirección y ese puerto son los del propio uapman: los registros darían vueltas sin fin")
        os.makedirs(STATE, mode=0o700, exist_ok=True)
        fd = os.open(SETTINGS_FILE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(cur, f, indent=1)
        os.replace(SETTINGS_FILE + ".tmp", SETTINGS_FILE)
        _settings_cache.update(mtime=None, value=None)
    SETTINGS_CHANGED.set()
    return cur


def setting(k):
    return load_settings()[k]


def stats_every():
    return setting("stats_every_s")


def disconnect_gap():
    """Segundos sin ver a un cliente para considerarlo desconectado (ajuste del usuario)."""
    return setting("disconnect_min") * 60


def migrate_events_ap(db):
    """Añade a las alertas de cliente la MAC del AP. Las ya guardadas acaban en «… en <nombre del AP>»:
    si ese nombre es el de uno de tus AP (sin ambigüedad), se asigna y se quita del texto, que a partir
    de ahora se completa al mostrarlo con el nombre actual del AP."""
    db.execute("ALTER TABLE events ADD COLUMN ap_mac TEXT")
    labels = {}
    for e in inv_all():
        labels.setdefault(ap_label(e), []).append(e["mac"])
    for i, msg in db.execute("SELECT id, message FROM events WHERE kind = 'weak_signal'").fetchall():
        for label, macs in labels.items():
            if len(macs) == 1 and msg.endswith(" en " + label):
                db.execute("UPDATE events SET ap_mac = ?, message = ? WHERE id = ?",
                           (macs[0], msg[:-len(" en " + label)], i))
                break
    db.commit()


def stats_db():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    db = sqlite3.connect(STATS_DB, timeout=10)
    os.chmod(STATS_DB, 0o600)  # lleva nombres y MAC de los dispositivos de la casa
    db.execute("""CREATE TABLE IF NOT EXISTS samples (ts INTEGER, mac TEXT, up INTEGER, num_sta INTEGER,
                  tx_bytes INTEGER, rx_bytes INTEGER, cpu REAL, mem REAL, sat INTEGER, cu INTEGER,
                  sig INTEGER, uptime INTEGER)""")
    db.execute("CREATE INDEX IF NOT EXISTS samples_mac_ts ON samples (mac, ts)")
    # muestras por cliente (bytes vistos desde el AP: tx = bajada del cliente, rx = subida)
    db.execute("""CREATE TABLE IF NOT EXISTS csamples (ts INTEGER, mac TEXT, ap_mac TEXT, signal INTEGER,
                  tx_bytes INTEGER, rx_bytes INTEGER, uptime INTEGER, sat INTEGER)""")
    db.execute("CREATE INDEX IF NOT EXISTS csamples_mac_ts ON csamples (mac, ts)")
    # AP con más de una radio (OpenWrt): el uso del canal de cada banda; en samples.cu solo va el de los de una
    db.execute("""CREATE TABLE IF NOT EXISTS rsamples (ts INTEGER, mac TEXT, band TEXT, channel INTEGER, cu INTEGER,
                  num_sta INTEGER)""")
    db.execute("CREATE INDEX IF NOT EXISTS rsamples_mac_ts ON rsamples (mac, ts)")
    db.execute("""CREATE TABLE IF NOT EXISTS clients (mac TEXT PRIMARY KEY, hostname TEXT, ip TEXT,
                  first_seen INTEGER, last_seen INTEGER, ap_mac TEXT)""")
    # alertas y eventos: end NULL = alerta activa; start = end = suceso puntual (p. ej. reinicio)
    db.execute("""CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, key TEXT, kind TEXT, severity TEXT,
                  mac TEXT, message TEXT, start INTEGER, end INTEGER)""")
    db.execute("CREATE INDEX IF NOT EXISTS events_end ON events (end)")
    if "ap_mac" not in [r[1] for r in db.execute("PRAGMA table_info(events)")]:
        migrate_events_ap(db)
    if "acked" not in [r[1] for r in db.execute("PRAGMA table_info(events)")]:   # cuándo la dio por vista el usuario (NULL = no)
        db.execute("ALTER TABLE events ADD COLUMN acked INTEGER")
    # alias y nota que pone el usuario a cada cliente (por MAC); no caducan
    db.execute("CREATE TABLE IF NOT EXISTS aliases (mac TEXT PRIMARY KEY, alias TEXT, note TEXT, updated INTEGER)")
    return db


# ---------- nombre de los clientes ----------
# Cada equipo dice su nombre al pedir la IP. Un AP de Ubiquiti ya lo da; en los de OpenWrt se leen esas peticiones (openwrt._NAMES).
# A los que aun así no lo tienen se les pregunta por mDNS (lo saben ordenadores, impresoras, teles…), y si no contestan se enseña el fabricante.
MDNS_EVERY = 1800
_asked, _makers = {}, {}
DHCP_NAMES = {}   # mac -> nombre, de las peticiones DHCP que oyen los AP con OpenWrt; cada uno oye a los clientes de todos


def maker(mac):
    """Fabricante según los tres primeros bytes de la MAC (la lista de nmap); vacío si no consta o la MAC es aleatoria."""
    if not _makers:
        _makers[""] = ""
        try:
            with open("/usr/share/nmap/nmap-mac-prefixes", encoding="utf-8", errors="replace") as f:
                _makers.update(x.rstrip("\n").split(" ", 1) for x in f if re.match(r"[0-9A-F]{6} ", x))
        except OSError:
            pass
    return "" if int(mac[:2], 16) & 2 else _makers.get(mac.replace(":", "")[:6].upper(), "")


def dns_name(d, i):
    """(nombre, posición siguiente) de un nombre DNS dentro del paquete d."""
    parts, after = [], None
    for _ in range(64):   # el paquete viene de la red: los saltos podrían formar un bucle
        n = d[i]
        if n >= 192:
            after = after or i + 2
            i = (n & 63) << 8 | d[i + 1]
        elif n:
            parts.append(d[i + 1:i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
        else:
            return ".".join(parts), after or i + 1
    raise ValueError("nombre DNS no válido")


def mdns_name(ip):
    """Nombre que da un equipo de la red a la pregunta «¿quién es esta IP?», o vacío."""
    labels = ip.split(".")[::-1] + ["in-addr", "arpa"]
    ask = b"\0\7\0\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\0\0\x0c\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1.5)
        try:
            s.connect((ip, 5353))   # así solo se acepta la respuesta de ese equipo
            s.send(ask)
            d = s.recv(4096)
            i = 12
            for _ in range(int.from_bytes(d[4:6], "big")):
                i = dns_name(d, i)[1] + 4
            for _ in range(int.from_bytes(d[6:8], "big")):
                i = dns_name(d, i)[1]
                if d[i:i + 2] == b"\0\x0c":
                    name = dns_name(d, i + 10)[0].removesuffix(".local")
                    return "".join(c for c in name if c.isprintable())[:63]
                i += 10 + int.from_bytes(d[i + 8:i + 10], "big")
        except (OSError, IndexError, ValueError):
            pass
    return ""


def name_clients(clients):
    """Completa los nombres que faltan. A cada equipo se le pregunta como mucho cada media hora."""
    now = time.time()
    for c in clients:
        c["hostname"] = c.get("hostname") or DHCP_NAMES.get(c["mac"], "")
    with STATS_LOCK:
        db = stats_db()
        known = {m for (m,) in db.execute("SELECT mac FROM clients WHERE hostname != ''")}
        db.close()
    todo = [c for c in clients if not c.get("hostname") and c.get("ip") and c["mac"] not in known and now - _asked.get(c["mac"], 0) > MDNS_EVERY]
    if todo:
        _asked.update({c["mac"]: now for c in todo})
        with ThreadPoolExecutor(8) as pool:
            for c, name in zip(todo, pool.map(lambda c: mdns_name(c["ip"]), todo)):
                c["hostname"] = name


def num(x, kind=float):
    try:
        return kind(x)
    except (TypeError, ValueError):
        return None


def parse_dump(raw):
    d = json.loads(raw)
    vaps = [v for v in d.get("vap_table", []) if v.get("usage", "user") in ("user", "guest") and v.get("up", True)]
    radio = (d.get("radio_table") or [{}])[0]
    ath = radio.get("athstats", {})
    ss = d.get("system-stats", {})
    clients = []
    for v in vaps:
        for c in v.get("sta_table", []):
            clients.append({
                "mac": c.get("mac", ""), "hostname": c.get("hostname", ""), "ip": c.get("ip", ""),
                "essid": v.get("essid", ""), "signal": c.get("signal"), "noise": c.get("noise"),
                "tx_rate": c.get("tx_rate"), "rx_rate": c.get("rx_rate"),  # kbit/s, vistos desde el AP
                "tx_bytes": c.get("tx_bytes"), "rx_bytes": c.get("rx_bytes"),
                "uptime": c.get("uptime"), "idletime": c.get("idletime"),
                "satisfaction": c.get("satisfaction"), "is_11n": c.get("is_11n"),
            })
    sigs = [c["signal"] for c in clients if isinstance(c["signal"], int)]
    ap = {
        "num_sta": sum(v.get("num_sta", 0) for v in vaps),
        "tx_bytes": sum(v.get("tx_bytes", 0) for v in vaps),  # del AP hacia los clientes (bajada)
        "rx_bytes": sum(v.get("rx_bytes", 0) for v in vaps),  # de los clientes hacia el AP (subida)
        "cpu": num(ss.get("cpu")), "mem": num(ss.get("mem")), "uptime": num(d.get("uptime"), int),
        "sat": d.get("satisfaction") if isinstance(d.get("satisfaction"), int) and d.get("satisfaction") >= 0 else None,
        "cu": ath.get("cu_total"), "noise": ath.get("noise_floor"),
        "sig": round(sum(sigs) / len(sigs)) if sigs else None,
        "channel": next((v.get("channel") for v in vaps if v.get("channel")), None),
        "tx_power": next((v.get("tx_power") for v in vaps if v.get("tx_power")), None),
        "essids": sorted({v.get("essid", "") for v in vaps}),
        "hostname": d.get("hostname", ""), "model": d.get("model_display") or d.get("model", ""),
        "radio": radio.get("name", "wifi0"),
    }
    return ap, clients


_rescan = {"last": 0.0}
_rescan_lock = threading.Lock()


def locate_aps(entries):
    """Tabla IP→MAC en la que aparecen los APs del inventario. Si alguno no está, se prueba su
    última IP y, si sigue sin aparecer, se escanea la red (como mucho cada «rescan_min» de los ajustes) para
    encontrarlo aunque haya cambiado de IP. Las IP nuevas se guardan en el inventario."""
    if DEMO:   # ni ping ni nmap
        return {}
    neigh = neigh_map()
    missing = [e for e in entries if e["mac"] not in neigh.values()]
    if missing:
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda e: subprocess.run(["ping", "-c1", "-W1", e.get("last_ip", "")],
                                                   capture_output=True), missing))
        neigh = neigh_map()
        missing = [e for e in missing if e["mac"] not in neigh.values()]
    if missing:
        with _rescan_lock:
            if time.time() - _rescan["last"] >= setting("rescan_min") * 60:
                _rescan["last"] = time.time()
                nets, _ = scan_targets()
                for net in nets:
                    subprocess.run(["nmap", "-sn", "-n", net], capture_output=True, timeout=120)
                neigh = neigh_map()
                found = [e for e in missing if e["mac"] in neigh.values()]
                print(f"búsqueda automática: {len(found)} de {len(missing)} AP perdidos encontrados", flush=True)
    for e in entries:
        ip = next((i for i, m in neigh.items() if m == e["mac"]), None)
        if ip and ip != e.get("last_ip"):
            with INV_LOCK:
                cur = inv_load(e["mac"])
                if cur:
                    print(f"{cur.get('hostname') or e['mac']} ha cambiado de IP: {cur.get('last_ip')} → {ip}", flush=True)
                    cur["last_ip"] = ip
                    inv_save(cur)
            e["last_ip"] = ip
    return neigh


def collect_once():
    entries = inv_all()
    if not entries:
        return
    neigh = locate_aps(entries)

    def one(e):
        ts, mac = int(time.time()), e["mac"]
        ip = next((i for i, m in neigh.items() if m == mac), None)
        row = (ts, mac, 0, None, None, None, None, None, None, None, None, None)
        if ip:
            IP_MAC[ip] = mac
            try:
                rc, out, err = ssh(ip, owrt.either(owrt.STATS_CMD, "mca-dump"), timeout=25)
                if owrt.is_openwrt(out):
                    ap, clients = owrt.stats(out)
                    if ap["mac"] != mac:
                        raise ValueError("en esa IP responde otro AP")
                    for c in clients:   # el AP no reparte las IP y puede no saberlas: las de la tabla ARP de este equipo
                        c["ip"] = c["ip"] or next((i for i, m in neigh.items() if m == c["mac"]), "")
                    DHCP_NAMES.update(ap.pop("names"))
                    name_clients(clients)
                else:
                    if json.loads(out).get("mac", mac).lower() != mac:
                        raise ValueError("en esa IP responde otro AP")
                    ap, clients = parse_dump(out)
                ap.update(ip=ip)
                LAST[mac] = {"ts": ts, "ap": ap, "clients": clients}
                row = (ts, mac, 1, ap["num_sta"], ap["tx_bytes"], ap["rx_bytes"], ap["cpu"], ap["mem"],
                       ap["sat"], ap["cu"], ap["sig"], ap["uptime"])
            except (APError, ValueError, KeyError, TypeError):
                pass
        if row[2] == 0:
            LAST.pop(mac, None)
        return row

    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(one, entries))
    crows, known, rrows = [], [], []
    for r in rows:
        last = LAST.get(r[1])
        if not r[2] or not last:
            continue
        rrows += [(r[0], r[1], x["band"], x["channel"], x["cu"], x["num_sta"]) for x in last["ap"].get("radios", [])]
        for c in last["clients"]:
            if not c.get("mac"):
                continue
            crows.append((r[0], c["mac"], r[1], c.get("signal"), c.get("tx_bytes"), c.get("rx_bytes"),
                          c.get("uptime"), c.get("satisfaction")))
            known.append((c["mac"], c.get("hostname") or "", c.get("ip") or "", r[0], r[0], r[1]))
    with STATS_LOCK:
        db = stats_db()
        with db:
            db.executemany("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            db.executemany("INSERT INTO csamples VALUES (?,?,?,?,?,?,?,?)", crows)
            db.executemany("INSERT INTO rsamples VALUES (?,?,?,?,?,?)", rrows)
            db.executemany("""INSERT INTO clients VALUES (?,?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET
                              hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE hostname END,
                              ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE ip END,
                              last_seen = excluded.last_seen, ap_mac = excluded.ap_mac""", known)
            old = int(time.time()) - setting("keep_days") * 86400
            db.execute("DELETE FROM samples WHERE ts < ?", (old,))
            db.execute("DELETE FROM csamples WHERE ts < ?", (old,))
            db.execute("DELETE FROM rsamples WHERE ts < ?", (old,))
            db.execute("DELETE FROM clients WHERE last_seen < ?", (old,))
            db.execute("DELETE FROM events WHERE end IS NOT NULL AND end < ?", (old,))
            evaluate_alerts(db, entries, int(time.time()))
        db.close()


def collector():
    while True:
        try:
            collect_once()
            fix_log_targets()
        except Exception as e:  # el recolector no debe morir nunca
            print("estadísticas: error al recoger:", e, flush=True)
        SETTINGS_CHANGED.wait(stats_every())   # se despierta antes si cambian los ajustes
        SETTINGS_CHANGED.clear()


def stats_history(rng):
    """Series por AP: clientes y Mbps de bajada/subida, agrupadas en ~240 puntos."""
    now = int(time.time())
    since = now - rng
    bucket = max(stats_every(), rng // 240)
    with STATS_LOCK:
        db = stats_db()
        rows = db.execute("SELECT ts, mac, up, num_sta, tx_bytes, rx_bytes, uptime, sat, cu, cpu, mem FROM samples "
                          "WHERE ts >= ? ORDER BY mac, ts", (since - 2 * stats_every(),)).fetchall()
        # uso del canal por banda: {mac: {banda: [[ts, %], …]}}, con los mismos intervalos que las demás series
        bands = {}
        for mac, band, k, cu in db.execute("SELECT mac, band, (ts - ?) / ? AS k, AVG(cu) FROM rsamples WHERE ts >= ? "
                                           "GROUP BY mac, band, k ORDER BY mac, band, k", (since, bucket, since)):
            bands.setdefault(mac, {}).setdefault(band, []).append([since + k * bucket + bucket // 2, cu])
        db.close()
    per = {}
    prev = {}
    for ts, mac, up, n, tx, rx, upt, sat, cu, cpu, mem in rows:
        p = prev.get(mac)
        down = upl = None
        if up and p and p[2] and tx is not None and p[3] is not None and upt and p[5] and upt > p[5]:
            dt = ts - p[0]
            if dt > 0 and tx >= p[3] and rx >= p[4]:  # contadores reiniciados → sin dato
                down, upl = (tx - p[3]) * 8 / dt / 1e6, (rx - p[4]) * 8 / dt / 1e6
        prev[mac] = (ts, mac, up, tx, rx, upt)
        if ts < since:
            continue
        b = per.setdefault(mac, {}).setdefault((ts - since) // bucket, [])
        b.append((ts, n if up else None, down, upl, *(x if up else None for x in (sat, cu, cpu, mem))))
    out = {}
    for mac, buckets in per.items():
        pts = []
        for k in sorted(buckets):
            vals = buckets[k]
            def avg(i):
                xs = [v[i] for v in vals if v[i] is not None]
                return round(sum(xs) / len(xs), 3) if xs else None
            pts.append([since + k * bucket + bucket // 2, *(avg(i) for i in range(1, 8))])
        out[mac] = pts
    return {"range": rng, "bucket": bucket, "now": now, "series": out, "bands": bands}


# Umbrales de las alertas: en los ajustes. Cada uno tiene un margen para cerrarse (que no se enciendan y
# apaguen continuamente): señal +3 dBm, canal -10 puntos, memoria -5 puntos.


def ap_label(e):
    h = e.get("hostname") or ""
    return h if h and h != "UBNT" else (e.get("model") or e["mac"])


def evaluate_alerts(db, entries, now):
    cfg = load_settings()
    every = cfg["stats_every_s"]
    WEAK_SIGNAL, WEAK_SIGNAL_OK = cfg["weak_signal_dbm"], cfg["weak_signal_dbm"] + 3
    BUSY_CHANNEL, BUSY_CHANNEL_OK = cfg["busy_channel_pct"], cfg["busy_channel_pct"] - 10
    HIGH_MEM, HIGH_MEM_OK = cfg["high_mem_pct"], cfg["high_mem_pct"] - 5
    need_weak = max(2, round(0.8 * 600 / every))     # muestras para abrir: ~8 de los 10 min
    need_recent = max(2, round(300 / every))         # ~5 min de muestras de los 15
    open_ = {k: (i, mac) for i, k, mac in db.execute("SELECT id, key, mac FROM events WHERE end IS NULL")}
    active = {}  # key -> (kind, severity, mac, message, start)
    names = {e["mac"]: ap_label(e) for e in entries}
    for e in entries:
        mac, name = e["mac"], names[e["mac"]]
        rows = db.execute("SELECT ts, up, uptime, cu, mem FROM samples WHERE mac = ? AND ts >= ? ORDER BY ts DESC",
                          (mac, now - 24 * 3600)).fetchall()
        if not rows:
            continue
        # AP sin conexión: dos muestras seguidas sin respuesta
        down = 0
        for r in rows:
            if r[1]:
                break
            down += 1
        if down >= 2:
            first_down = rows[down - 1][0]
            active[f"ap_offline:{mac}"] = ("ap_offline", "critical", mac, f"{name} no responde", first_down, None, None)
        # AP reiniciado: el tiempo encendido baja entre dos muestras con respuesta
        ups = [r for r in rows if r[1] and r[2] is not None]
        if len(ups) >= 2 and ups[0][2] < ups[1][2] and ups[0][0] >= now - 2 * every:
            key = f"ap_reboot:{mac}:{ups[0][0]}"
            if not db.execute("SELECT 1 FROM events WHERE key = ?", (key,)).fetchone():
                when = ups[0][0] - ups[0][2]
                db.execute("INSERT INTO events (key, kind, severity, mac, message, start, end) VALUES (?,?,?,?,?,?,?)",
                           (key, "ap_reboot", "info", mac, f"{name} se ha reiniciado", when, when))
        # Canal muy ocupado / memoria alta: media de los últimos 15 min
        recent = [r for r in rows if r[0] >= now - 15 * 60 and r[1]]
        if len(recent) >= need_recent:
            for kind, col, hi, ok, text in (("busy_channel", 3, BUSY_CHANNEL, BUSY_CHANNEL_OK, "canal muy ocupado"),
                                            ("high_mem", 4, HIGH_MEM, HIGH_MEM_OK, "memoria casi llena")):
                vals = [r[col] for r in recent if r[col] is not None]
                if not vals:
                    continue
                avg = sum(vals) / len(vals)
                key = f"{kind}:{mac}"
                if avg >= hi or (key in open_ and avg >= ok):
                    active[key] = (kind, "warning", mac, f"{name}: {text} (hasta {avg:.0f} % de media en 15 min)", now, None, avg)
        for band, avg, n in db.execute("SELECT band, AVG(cu), COUNT(cu) FROM rsamples WHERE mac = ? AND ts >= ? GROUP BY band",
                                       (mac, now - 15 * 60)).fetchall():
            key = f"busy_channel:{mac}:{band}"
            if n >= need_recent and (avg >= BUSY_CHANNEL or (key in open_ and avg >= BUSY_CHANNEL_OK)):
                active[key] = ("busy_channel", "warning", mac,
                               f"{name}: canal muy ocupado en {band} (hasta {avg:.0f} % de media en 15 min)", now, None, avg)
    # Clientes con señal débil, por cliente y AP: solo cuenta la señal en el AP al que está conectado
    # ahora (el de su última muestra), desde que llegó a él. Si cambia de AP, la alerta del antiguo se cierra y, si en el
    # nuevo sigue débil, se abre otra con el AP nuevo sin esperar a reunir 10 minutos de muestras.
    # (Alertas abiertas de versiones anteriores, con clave sin AP: se les añade.)
    for i, k, ap in db.execute("SELECT id, key, ap_mac FROM events WHERE kind = 'weak_signal' AND end IS NULL "
                               "AND ap_mac IS NOT NULL AND length(key) = 29").fetchall():
        db.execute("UPDATE events SET key = ? WHERE id = ?", (f"{k}:{ap}", i))
        open_[f"{k}:{ap}"] = open_.pop(k)
    current = db.execute(
        """SELECT s.mac, s.ap_mac, COALESCE(NULLIF(a.alias, ''), c.hostname) FROM csamples s
           JOIN (SELECT mac, MAX(ts) AS ts FROM csamples WHERE ts >= ? GROUP BY mac) l ON l.mac = s.mac AND l.ts = s.ts
           LEFT JOIN clients c ON c.mac = s.mac LEFT JOIN aliases a ON a.mac = s.mac""",
        (now - 2 * every,)).fetchall()
    for cmac, ap_mac, host in current:
        # solo desde que llegó a este AP (si estuvo antes en él, esas muestras no cuentan)
        left = db.execute("SELECT MAX(ts) FROM csamples WHERE mac = ? AND ap_mac != ?", (cmac, ap_mac)).fetchone()[0] or 0
        avg, n = db.execute("SELECT AVG(signal), COUNT(*) FROM csamples WHERE mac = ? AND ap_mac = ? AND ts >= ? "
                            "AND ts > ? AND signal IS NOT NULL", (cmac, ap_mac, now - 10 * 60, left)).fetchone()
        if avg is None:
            continue
        key = f"weak_signal:{cmac}:{ap_mac}"
        roamed_weak = any(k.startswith(f"weak_signal:{cmac}:") and k != key for k in open_)
        if (n >= need_weak and avg < WEAK_SIGNAL) or (key in open_ and avg < WEAK_SIGNAL_OK) or (roamed_weak and avg < WEAK_SIGNAL):
            # el AP no va en el texto: se guarda su MAC y se añade su nombre actual al mostrarlo
            active[key] = ("weak_signal", "warning", cmac, f"{host or cmac} tiene señal débil (hasta {avg:.0f} dBm de media)", now, ap_mac, -avg)
    for key, (kind, sev, mac, msg, start, ap_mac, worse) in active.items():
        if key in open_:
            # El texto guarda el peor valor mientras ha estado abierta (no el del momento en que se cierra).
            # «worse»: cuanto mayor, peor (la señal va en negativo). Se compara con el número del texto guardado.
            old = db.execute("SELECT message FROM events WHERE id = ?", (open_[key][0],)).fetchone()[0] or ""
            nums = re.findall(r"\((?:hasta )?(-?\d+)", old)
            if worse is not None and nums:
                prev = float(nums[-1]) * (-1 if kind == "weak_signal" else 1)
                if worse <= prev:
                    msg = old
            db.execute("UPDATE events SET message = ?, ap_mac = ? WHERE id = ?", (msg, ap_mac, open_[key][0]))
        else:
            db.execute("INSERT INTO events (key, kind, severity, mac, message, start, end, ap_mac) VALUES (?,?,?,?,?,?,NULL,?)",
                       (key, kind, sev, mac, msg, start, ap_mac))
    for key, (i, mac) in open_.items():
        if key not in active:
            db.execute("UPDATE events SET end = ? WHERE id = ?", (now, i))


# Cada mensaje empieza por el nombre del AP o del cliente, seguido de una de estas marcas. Al leer
# el historial se cambia ese nombre por el actual (alias del cliente, nombre del AP), aunque la
# alerta se guardara con otro.
NAME_MARK = {"weak_signal": " tiene señal", "ap_offline": " no responde", "ap_reboot": " se ha reiniciado",
             "log_target": " envía sus registros",
             "busy_channel": ": canal", "high_mem": ": memoria"}


def current_names(db):
    names = {m: (a or h or m) for m, h, a in db.execute(
        "SELECT c.mac, c.hostname, NULLIF(a.alias, '') FROM clients c LEFT JOIN aliases a ON a.mac = c.mac")}
    names.update({m: a for m, a in db.execute("SELECT mac, alias FROM aliases WHERE alias != ''")})
    names.update({e["mac"]: ap_label(e) for e in inv_all()})
    return names


def rename_msg(kind, msg, name):
    mark = NAME_MARK.get(kind)
    i = msg.find(mark) if mark and name else -1
    return name + msg[i:] if i > 0 else msg


def stats_events(since):
    with STATS_LOCK:
        db = stats_db()
        rows = db.execute("SELECT id, kind, severity, mac, message, start, end, ap_mac, acked FROM events "
                          "WHERE end IS NULL OR end >= ? ORDER BY end IS NULL DESC, start DESC LIMIT 300",   # las activas, y luego por cuándo empezaron
                          (since,)).fetchall()
        names = current_names(db) if rows else {}
        db.close()
    ev = [dict(zip(("id", "kind", "severity", "mac", "message", "start", "end", "ap_mac", "acked"), r)) for r in rows]
    for e in ev:
        e["message"] = rename_msg(e["kind"], e["message"], names.get(e["mac"]))
        if e["ap_mac"]:
            e["message"] += f" en {names.get(e['ap_mac'], e['ap_mac'])}"
    return {"active": [e for e in ev if e["end"] is None],
            "recent": [e for e in ev if e["end"] is not None], "now": int(time.time())}


def ack_event(i, on):
    """Marca una alerta activa como vista (o de nuevo como pendiente): sigue abierta y en la página, pero deja de contar como pendiente. Si se cierra y vuelve a
    ocurrir es una alerta nueva, pendiente."""
    if isinstance(i, bool) or not isinstance(i, int) or not isinstance(on, bool):
        raise APError("petición no válida")
    with STATS_LOCK:
        db = stats_db()
        with db:
            n = db.execute("UPDATE events SET acked = ? WHERE id = ? AND end IS NULL", (int(time.time()) if on else None, i)).rowcount
        db.close()
    if not n:
        raise APError("esa alerta ya no está activa")
    return {"active": stats_events(int(time.time()))["active"]}


def client_history(cmac, rng):
    now = int(time.time())
    since = now - rng
    bucket = max(stats_every(), rng // 240)
    with STATS_LOCK:
        db = stats_db()
        info = db.execute("SELECT hostname, ip, first_seen, last_seen, ap_mac FROM clients WHERE mac = ?",
                          (cmac,)).fetchone()
        al = db.execute("SELECT alias, note FROM aliases WHERE mac = ?", (cmac,)).fetchone() or ("", "")
        rows = db.execute("SELECT ts, ap_mac, signal, tx_bytes, rx_bytes, uptime FROM csamples WHERE mac = ? "
                          "AND ts >= ? ORDER BY ts", (cmac, since - 2 * stats_every())).fetchall()
        db.close()
    if not info:
        raise APError("cliente desconocido")
    buckets, prev = {}, None
    for ts, ap_mac, sig, tx, rx, upt in rows:
        down = upl = None
        if prev and ap_mac == prev[1] and None not in (tx, rx, prev[3], prev[4]) and upt and prev[5] \
                and upt > prev[5] and tx >= prev[3] and rx >= prev[4] and 0 < ts - prev[0] <= 3 * stats_every():
            dt = ts - prev[0]
            down, upl = (tx - prev[3]) * 8 / dt / 1e6, (rx - prev[4]) * 8 / dt / 1e6
        prev = (ts, ap_mac, sig, tx, rx, upt)
        if ts >= since:
            buckets.setdefault((ts - since) // bucket, []).append((sig, down, upl, ap_mac))
    pts = []
    for k in sorted(buckets):
        vals = buckets[k]
        def avg(i):
            xs = [v[i] for v in vals if v[i] is not None]
            return round(sum(xs) / len(xs), 3) if xs else None
        aps = [v[3] for v in vals]
        pts.append([since + k * bucket + bucket // 2, avg(0), avg(1), avg(2), max(set(aps), key=aps.count)])
    segments, roams = connection_timeline(rows, since)
    return {"mac": cmac, "maker": maker(cmac), "hostname": info[0], "ip": info[1], "first_seen": info[2], "last_seen": info[3],
            "ap_mac": info[4], "alias": al[0] or "", "note": al[1] or "", "range": rng, "bucket": bucket, "now": now,
            "points": pts, "segments": segments, "roams": roams, "gap": disconnect_gap()}


def connection_timeline(rows, since):
    """A partir de las muestras del cliente (cada minuto), tramos [inicio, fin, AP] en que estuvo conectado
    a cada AP y cambios de AP (roaming). Si entre dos muestras pasa más del tiempo de desconexión de los
    ajustes, se considera que se desconectó: un AP distinto después de eso es una conexión nueva, no un roaming."""
    gap = disconnect_gap()
    segments, roams, prev = [], [], None
    for ts, ap_mac, sig, *_ in rows:
        cont = prev is not None and ts - prev[0] <= gap
        if cont and ap_mac != prev[1] and ts >= since:
            roams.append({"ts": ts, "from": prev[1], "to": ap_mac, "sig_before": prev[2], "sig_after": sig})
        if ts >= since:
            if segments and cont and segments[-1][2] == ap_mac:
                segments[-1][1] = ts
            else:
                start = max(since, prev[0]) if cont else ts  # sin hueco entre tramos seguidos
                segments.append([start, ts, ap_mac])
        prev = (ts, ap_mac, sig)
    return segments, roams


# ---------- redes vecinas y elección de canal ----------
SCAN_DIR = os.path.join(STATE, "scan")
SCAN_LOCK = threading.Lock()
CHANNELS_24 = list(range(1, 14))  # España/UE: 1-13


def channel_report(networks, own_channel, own_serial, options=None, width=20):
    """Interferencia estimada por canal (por omisión, en 2,4 GHz): suma de la potencia de las redes que se solapan con
    cada canal, ponderada por cuánto se solapan. Los canales que no se pisan entre sí son 1, 6 y 11.
    options: canales de otra banda, [{"channel", "dfs"}]; se recomienda uno que no sea de radar."""
    others = [n for n in networks if n.get("serial", "").upper() != own_serial]
    per = []
    for c in [o["channel"] for o in options] if options else CHANNELS_24:
        mw, hits = 0.0, []
        # con 40 MHz en 5 GHz se ocupan dos canales: cuentan las redes de los dos
        first = 149 if c >= 149 else 36
        pair = [first + (c - first) // 8 * 8 + x for x in (0, 4)] if options and width >= 40 and c != 165 else [c]
        for n, c_ in [(n, x) for n in others for x in pair]:
            centre = n.get("centre") or n.get("channel")
            half = {40: 4, 80: 8, 160: 16}.get(n.get("bw"), 2)   # semiancho en canales (5 MHz por canal)
            gap = abs(c_ - centre)
            if gap >= half + 2.5:
                continue
            factor = 1.0 if gap <= half - 2 else max(0.0, (half + 2.5 - gap) / 4.5)
            if n.get("signal") is not None:
                mw += factor * 10 ** (n["signal"] / 10)
                if n.get("channel") == c and n not in hits:
                    hits.append(n)
        per.append({"channel": c, "interference": round(10 * math.log10(mw), 1) if mw > 0 else None,
                    "networks": len(hits)})
    score = {p["channel"]: (p["interference"] if p["interference"] is not None else -100) for p in per}
    best = min([o["channel"] for o in options if not o["dfs"]] or list(score) if options else (1, 6, 11), key=lambda c: (score[c], c != own_channel))
    return {"channels": per, "recommended": best, "current": own_channel,
            "gain_db": round(score.get(own_channel, -100) - score[best], 1) if own_channel in score else None}


def neighbors_for(e):
    """Una entrada por AP; con OpenWrt, una por banda."""
    try:
        with open(os.path.join(SCAN_DIR, e["mac"].replace(":", "-") + ".json")) as f:
            scan = json.load(f)
    except (OSError, ValueError):
        scan = None
    last, ow = LAST.get(e["mac"]), e.get("platform") == "openwrt"
    if scan and ow != ("bands" in scan):   # escaneado con el otro firmware
        scan = None
    channel = last["ap"]["channel"] if last else (scan or {}).get("channel")
    want = e.get("desired") or {}
    base = {"mac": e["mac"], "name": ap_label(e), "platform": e.get("platform", "ubnt"), "online": bool(last), "channel": channel, "scan": None,
            "sfx": "", "auto": str(want.get("channel", "")) == "0"}  # canal automático en su configuración
    if not scan:
        return [base]
    if not ow:
        base["scan"] = {"ts": scan["ts"], "networks": scan["networks"],
                        **channel_report(scan["networks"], channel, e["mac"].replace(":", "").upper())}
        return [base]
    now = {r["band"]: r["channel"] for r in last["ap"].get("radios") or []} if last else {}
    macs, out = [x["mac"].split(":") for x in inv_all()], []
    def ours(bssid):   # cada red de un AP usa su MAC con el primer o el último byte cambiado
        b = bssid.split(":")
        return any(b[1:5] == m[1:5] and abs(int(b[5], 16) - int(m[5], 16)) < 8 for m in macs) if MAC_RE.fullmatch(bssid) else False
    for x in scan["bands"]:
        ch = now.get(x["band_name"], channel if len(scan["bands"]) == 1 and last else x["channel"])
        nets = [{**n, "own": ours(n["bssid"])} for n in scan["networks"] if n["band"] == x["band"]]
        rep = channel_report(nets, ch, "-", None if x["band"] == "2g" else x["channels"], x["width"])
        out.append({**base, "sfx": x["sfx"], "band": x["band"], "channel": ch, "auto": str(want.get("channel" + x["sfx"], "")) == "0",
                    "band_name": x["band_name"] if len(scan["bands"]) > 1 else "", "scan": {"ts": scan["ts"], "networks": nets, **rep}})
    return out


def stats_neighbors():
    return {"aps": [x for e in inv_all() for x in neighbors_for(e)]}


def scan_openwrt(ip, mac):
    """Con OpenWrt el AP escucha las demás redes sin echar a sus clientes, aunque unos segundos irán más lentos."""
    info = owrt.summarize(ip, "", ssh(ip, owrt.INFO_CMD)[1])
    if info["mac"] != mac:
        raise APError("en esa IP responde otro AP")
    bands = [{"band": r["band"], "band_name": r["band_name"], "sfx": r["sfx"], "channel": r["channel"], "channels": r["channels"],
              "width": int(r["width"] or 20)} for r in info["radios"] if r["up"]]
    if not bands:
        raise APError("la WiFi del AP está apagada: enciéndela para poder escanear")
    nets = owrt.scan(ssh(ip, owrt.SCAN_CMD, timeout=100)[1])
    if not nets:
        raise APError("el escaneo no ha encontrado ninguna red; vuelve a intentarlo")
    return {"bands": bands, "networks": nets}


def run_scan(mac):
    """Escaneo activo: la radio recorre todos los canales unos 10 s (sus clientes pierden la WiFi mientras)."""
    e = inv_load(mac)
    if not e:
        raise APError("ese AP no está en el inventario")
    last = LAST.get(mac)
    ip = last["ap"]["ip"] if last else None
    if not ip:
        raise APError("el AP no está en línea")
    ow = e.get("platform") == "openwrt"
    radio = last["ap"].get("radio", "wifi0")
    if not re.fullmatch(r"wifi\d", radio):
        raise APError("radio desconocida")
    if not SCAN_LOCK.acquire(blocking=False):
        raise APError("ya hay un escaneo en marcha")
    if DEMO:
        try:
            return demo_mod().fake_scan(sys.modules[__name__], mac)
        finally:
            SCAN_LOCK.release()
    try:
        if ow:
            found = scan_openwrt(ip, mac)
            nets = found["networks"]
        rc, out, err = (0, "{}", "") if ow else ssh(ip, f"{SYSWRAPPER} scan_radio {radio} >/dev/null 2>&1; sleep 1; mca-dump", timeout=60)
        d = json.loads(out)
        if d.get("mac", mac).lower() != mac:
            raise APError("en esa IP responde otro AP")
        rt = next((r for r in d.get("radio_table", []) if r.get("name") == radio), {})
        own = {v.get("bssid", "").lower() for v in d.get("vap_table", [])}
        nets = nets if ow else []
        for n in rt.get("scan_table", []):
            if n.get("bssid", "").lower() in own:
                continue
            centre = round((n["center_freq"] - 2407) / 5) if isinstance(n.get("center_freq"), int) else n.get("channel")
            nets.append({"essid": n.get("essid", ""), "bssid": n.get("bssid", ""), "channel": n.get("channel"),
                         "centre": centre, "bw": n.get("bw"), "signal": n.get("signal"),
                         "security": n.get("security", ""), "serial": n.get("serialno", "") if n.get("is_unifi") else "",
                         "model": n.get("model_display", "") if n.get("is_unifi") else ""})
        nets.sort(key=lambda n: -(n["signal"] if n["signal"] is not None else -999))
        os.makedirs(SCAN_DIR, mode=0o700, exist_ok=True)
        path = os.path.join(SCAN_DIR, mac.replace(":", "-") + ".json")
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"ts": int(time.time()), "channel": last["ap"]["channel"], "networks": nets,
                       **({"bands": found["bands"]} if ow else {})}, f)
        os.replace(path + ".tmp", path)
    except ValueError:
        raise APError("el AP no devolvió el resultado del escaneo")
    finally:
        SCAN_LOCK.release()
    return neighbors_for(e)


def stats_current():
    aps = []
    hist = stats_history(15 * 60)["series"]
    for e in inv_all():
        mac = e["mac"]
        last = LAST.get(mac)
        pts = [p for p in hist.get(mac, []) if p[2] is not None]
        rate = pts[-1] if pts else None
        row = {"mac": mac, "name": e.get("hostname", ""), "model": e.get("model", ""), "platform": e.get("platform", "ubnt"), "online": bool(last)}
        if last:
            row.update({k: last["ap"][k] for k in ("ip", "num_sta", "cpu", "mem", "sat", "cu", "sig", "noise",
                                                   "channel", "tx_power", "uptime", "essids")})
            row["radios"] = last["ap"].get("radios", [])
            row.update(down_mbps=rate[2] if rate else None, up_mbps=rate[3] if rate else None, ts=last["ts"])
        aps.append(row)
    clients = []
    for mac, last in list(LAST.items()):   # copia: el recolector lo cambia a la vez
        name = next((a["name"] for a in aps if a["mac"] == mac), mac)
        clients += [{**c, "ap_mac": mac, "ap_name": name} for c in last["clients"]]
    clients.sort(key=lambda c: (c["ap_name"], -(c.get("signal") or -999)))
    online = {c["mac"] for c in clients}
    with STATS_LOCK:
        db = stats_db()
        gone = db.execute("SELECT mac, hostname, ip, last_seen, ap_mac FROM clients WHERE last_seen >= ? "
                          "ORDER BY last_seen DESC", (int(time.time()) - 30 * 86400,)).fetchall()   # el periodo más largo que ofrece la página
        aliases = {m: (a or "", n or "") for m, a, n in db.execute("SELECT mac, alias, note FROM aliases")}
        db.close()
    seen = {m: (h, ip) for m, h, ip, *_ in gone}
    for c in clients:   # con OpenWrt el AP puede no saber el nombre o la IP: valen los últimos conocidos
        host, ip = seen.get(c["mac"], ("", ""))
        c["hostname"], c["ip"] = c.get("hostname") or host, c.get("ip") or ip
        c["alias"], c["note"] = aliases.get(c["mac"], ("", ""))
        c["maker"] = maker(c["mac"])
    names = {a["mac"]: a["name"] for a in aps}
    recent = [{"mac": m, "maker": maker(m), "hostname": h, "ip": ip, "last_seen": ls, "ap_mac": ap, "ap_name": names.get(ap, ap),
               "alias": aliases.get(m, ("", ""))[0], "note": aliases.get(m, ("", ""))[1]}
              for m, h, ip, ls, ap in gone if m not in online]
    return {"aps": aps, "clients": clients, "recent_clients": recent, "every": stats_every(), "settings": load_settings(),
            "alerts": stats_events(int(time.time()))["active"]}


def set_alias(cmac, alias, note):
    alias = " ".join(str(alias or "").split())          # sin saltos de línea ni espacios de más
    note = str(note or "").strip()
    if len(alias) > 60 or len(note) > 500:
        raise APError("el alias admite 60 caracteres y la nota 500")
    if any(ord(ch) < 32 and ch not in "\n\t" for ch in note):
        raise APError("la nota tiene caracteres no válidos")
    with STATS_LOCK:
        db = stats_db()
        with db:
            if alias or note:
                db.execute("INSERT INTO aliases VALUES (?,?,?,?) ON CONFLICT(mac) DO UPDATE SET alias = excluded.alias, "
                           "note = excluded.note, updated = excluded.updated", (cmac, alias, note, int(time.time())))
            else:
                db.execute("DELETE FROM aliases WHERE mac = ?", (cmac,))
        db.close()
    return {"mac": cmac, "alias": alias, "note": note}


# ---------- servidor HTTP ----------

# ---------- autenticación del gestor ----------

SESSION_COOKIE = "uapman_session"
SESSION_TTL = 12 * 3600          # caduca tras 12 h sin uso
SCRYPT = dict(n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024)
SESSIONS = {}                    # token -> {"user", "expires"}; en memoria
FAILS = {}                       # ip cliente -> (fallos seguidos, bloqueado_hasta)
AUTH_LOCK = threading.Lock()
USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")


def load_auth():
    try:
        with open(AUTH_FILE) as f:
            a = json.load(f)
        return a if a.get("user") and a.get("hash") and a.get("salt") else None
    except (OSError, ValueError):
        return None


def hash_pw(pw, salt):
    return hashlib.scrypt(pw.encode(), salt=salt, dklen=32, **SCRYPT).hex()


def check_new_password(user, pw):
    if not USER_RE.fullmatch(user or ""):
        raise APError("usuario no válido: letras, números, . _ - (máx. 32)")
    if not pw:
        raise APError("la contraseña del gestor no puede estar vacía")


def save_auth(user, pw):
    check_new_password(user, pw)
    salt = secrets.token_bytes(16)
    data = {"user": user, "salt": salt.hex(), "hash": hash_pw(pw, salt),
            "changed": datetime.datetime.now().isoformat(timespec="seconds")}
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    tmp = AUTH_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, AUTH_FILE)
    with AUTH_LOCK:
        SESSIONS.clear()  # al cambiar la contraseña se cierran todas las sesiones


def verify_login(user, pw):
    a = load_auth()
    if not a:
        return False
    good = hash_pw(pw or "", bytes.fromhex(a["salt"]))
    # compare_digest en los dos para no dar pistas por tiempo de respuesta
    ok_user = hmac.compare_digest((user or "").encode(), a["user"].encode())
    ok_pw = hmac.compare_digest(good, a["hash"])
    return ok_user and ok_pw


def lockout_left(client):
    with AUTH_LOCK:
        n, until = FAILS.get(client, (0, 0))
    return max(0, int(until - time.time()))


def register_fail(client):
    with AUTH_LOCK:
        n, _ = FAILS.get(client, (0, 0))
        n += 1
        # 5 intentos libres; luego 30 s, 60 s, 120 s… hasta 15 min
        until = time.time() + min(30 * 2 ** (n - 5), 900) if n >= 5 else 0
        FAILS[client] = (n, until)


def new_session(user):
    token = secrets.token_urlsafe(32)
    with AUTH_LOCK:
        now = time.time()
        for t in [t for t, v in SESSIONS.items() if v["expires"] < now]:
            del SESSIONS[t]
        SESSIONS[token] = {"user": user, "expires": now + SESSION_TTL}
    return token


def session_user(token):
    if not token:
        return None
    with AUTH_LOCK:
        sess = SESSIONS.get(token)
        if not sess or sess["expires"] < time.time():
            SESSIONS.pop(token, None)
            return None
        sess["expires"] = time.time() + SESSION_TTL
        return sess["user"]


def cli_set_password():
    a = load_auth()
    print("Usuario del gestor UAP Manager" + (f" (actual: {a['user']})" if a else ""))
    user = input(f"Usuario [{a['user'] if a else 'admin'}]: ").strip() or (a["user"] if a else "admin")
    pw = getpass.getpass("Contraseña nueva: ")
    if pw != getpass.getpass("Repítela: "):
        sys.exit("Las contraseñas no coinciden; no se ha cambiado nada.")
    try:
        save_auth(user, pw)
    except APError as e:
        sys.exit(f"Error: {e}")
    print(f"Guardado en {AUTH_FILE}. Si el gestor está en marcha, las sesiones abiertas se cierran al reiniciarlo.")


# icon.png es el mismo dibujo para la pantalla de inicio del móvil, que no admite SVG.
ICONS = {"/icon.svg": "image/svg+xml", "/icon.png": "image/png"}


class Handler(BaseHTTPRequestHandler):
    # Registro: no se anotan las consultas periódicas que salen bien (serían miles al día);
    # sí los cambios (POST), los errores y lo demás, con la IP de quien pide.
    QUIET = ("/api/panel/resumen", "/api/panel/series", "/api/panel/avisos", "/api/panel/registros", "/api/session",
             "/api/inventory", "/api/inventory/refresh")

    timeout = 60   # una conexión que no envía nada no ocupa un hilo para siempre

    def log_request(self, code="-", size="-"):
        path = urlparse(getattr(self, "path", "")).path
        ok = str(code).startswith(("2", "3"))
        if ok and self.command == "GET" and (path in self.QUIET or not path.startswith("/api/")):
            return
        print(f"{self.client_ip()} {self.command} {path} → {code}", flush=True)

    def log_message(self, fmt, *args):
        pass

    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def send_json(self, obj, code=200, cookie=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def send_page(self, name, ctype="text/html; charset=utf-8"):
        with open(os.path.join(BASE, name), "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def client_ip(self):
        return self.client_address[0]

    def is_local(self):
        return ipaddress.ip_address(self.client_ip()).is_loopback

    def token(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        m = c.get(SESSION_COOKIE)
        return m.value if m else None

    def user(self):
        return session_user(self.token())

    def cookie(self, token, max_age):
        return (f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
                + ("; Secure" if SECURE_COOKIE else ""))

    def same_origin(self):
        # Las peticiones POST solo pueden venir de la propia página: el Origin del navegador
        # tiene que coincidir con la dirección por la que se ha llegado al servidor.
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        if not origin:
            return True  # clientes que no son navegador (curl); la cookie sigue siendo obligatoria
        return origin in (f"http://{host}", f"https://{host}")

    def ip_param(self, ip):
        if not ip or not valid_ip(ip):
            raise APError("IP no válida")
        return ip

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if url.path == "/api/session":
                return self.send_json({"user": self.user(), "configured": load_auth() is not None,
                                       "can_setup": load_auth() is None and self.is_local()})
            if url.path in ICONS:   # también sin sesión: salen en la página de entrada
                return self.send_page(url.path[1:], ICONS[url.path])
            if not self.user():
                if url.path in ("/", "/index.html"):
                    return self.send_page("login.html")
                return self.send_json({"error": "sesión no iniciada"}, 401)
            if url.path == "/":
                self.send_page("index.html")
            elif url.path == "/api/inventory":
                self.send_json({"aps": [inv_public(e, status="checking") for e in inv_all()]})
            elif url.path == "/api/inventory/refresh":
                self.send_json(inventory_refresh())
            elif url.path == "/api/panel/resumen":
                self.send_json(stats_current())
            elif url.path == "/api/panel/series":
                rng = int(q.get("range", "86400"))
                if rng not in (3600, 86400, 7 * 86400, 30 * 86400):
                    raise APError("periodo no válido")
                self.send_json(stats_history(rng))
            elif url.path == "/api/panel/cliente":
                rng = int(q.get("range", "86400"))
                cmac = str(q.get("mac", "")).lower()
                if rng not in (3600, 86400, 7 * 86400, 30 * 86400) or not MAC_RE.fullmatch(cmac):
                    raise APError("petición no válida")
                self.send_json(client_history(cmac, rng))
            elif url.path == "/api/panel/sucesos":
                self.send_json(stats_events(int(time.time()) - 7 * 86400))
            elif url.path == "/api/panel/avisos":
                self.send_json({"active": stats_events(int(time.time()))["active"], "logs": logs_in_use()})
            elif url.path == "/api/panel/registros":
                mac, level = str(q.get("mac", "")).lower(), int(q.get("level", "7"))
                before, limit = int(q.get("before", "0")), int(q.get("limit", "200"))
                if (mac and not MAC_RE.fullmatch(mac)) or not 0 <= level <= 7 or not 0 <= before < 2 ** 62 or not 1 <= limit <= 2000:
                    raise APError("petición no válida")
                self.send_json(logs_query(mac, level, str(q.get("q", "")).strip()[:100], before, limit))
            elif url.path == "/api/ajustes":
                self.send_json({"settings": load_settings(), "meta": [dict(zip(
                    ("key", "section", "label", "unit", "min", "max", "default", "hint"), m)) for m in SETTINGS_META]})
            elif url.path == "/api/panel/vecinos":
                self.send_json(stats_neighbors())
            elif url.path == "/api/discover":
                self.send_json(discover())
            elif url.path == "/api/ap":
                self.send_json(ap_info(self.ip_param(q.get("ip"))))
            elif url.path == "/api/ap/backup":
                ip = self.ip_param(q.get("ip"))
                rc, cfg, err = ssh(ip, owrt.either(owrt.BACKUP_CMD, "cat /tmp/system.cfg"))
                body = cfg.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{ip}-system.cfg"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_json({"error": "no encontrado"}, 404)
        except APError as e:
            self.send_json({"error": str(e)}, 400)
        except ValueError:
            self.send_json({"error": "petición no válida"}, 400)
        except Exception as e:  # que el navegador reciba un mensaje y quede rastro en el registro
            traceback.print_exc()
            self.send_json({"error": f"error interno del gestor ({type(e).__name__}); mira el registro"}, 500)

    def do_POST(self):
        # Solo peticiones de la propia página (evita que otra web abierta en el navegador las haga)
        if not self.same_origin():
            return self.send_json({"error": "origen no permitido"}, 403)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n < 0:
                raise ValueError
            if n > 64 * 1024:
                return self.send_json({"error": "petición demasiado grande"}, 413)
            data = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(data, dict):
                raise ValueError
            path = urlparse(self.path).path
            if path in ("/api/login", "/api/setup", "/api/logout"):
                return self.auth_post(path, data)
            user = self.user()
            if not user:
                return self.send_json({"error": "sesión no iniciada"}, 401)
            if path == "/api/password":
                if not verify_login(user, str(data.get("current") or "")):
                    raise APError("la contraseña actual no es correcta")
                save_auth(user, str(data.get("password") or ""))
                token = new_session(user)  # sigue dentro tras cerrar las demás sesiones
                return self.send_json({"ok": True}, cookie=self.cookie(token, SESSION_TTL))
            if path == "/api/ajustes":
                changes = data.get("settings")
                if not isinstance(changes, dict):
                    raise APError("petición no válida")
                return self.send_json({"settings": save_settings(changes)})
            if path == "/api/panel/alias":
                cmac = str(data.get("mac") or "").lower()
                if not MAC_RE.fullmatch(cmac):
                    raise APError("petición no válida")
                return self.send_json(set_alias(cmac, data.get("alias"), data.get("note")))
            if path == "/api/panel/aviso":
                return self.send_json(ack_event(data.get("id"), data.get("ack")))
            if path == "/api/panel/vecinos/buscar":
                mac = str(data.get("mac") or "").lower()
                if not MAC_RE.fullmatch(mac):
                    raise APError("petición no válida")
                run_scan(mac)
                return self.send_json({"aps": neighbors_for(inv_load(mac))})
            if path == "/api/inventory/forget" and not DEMO:
                return self.send_json(inv_forget(str(data.get("mac") or "").lower()))
            if DEMO and path in ("/api/inventory/forget", "/api/inventory/adopt", "/api/inventory/apply-saved", "/api/inventory/copy",
                                 "/api/ap/creds", "/api/ap/apply", "/api/ap/verify", "/api/ap/action"):
                raise APError(DEMO_MSG)
            ip = self.ip_param(data.get("ip"))
            if path == "/api/inventory/copy":
                return self.send_json(inv_copy(ip, str(data.get("from") or "").lower(), data.get("name") is True, data.get("fixed_ip") is True))
            if path in ("/api/inventory/adopt", "/api/inventory/apply-saved") and is_owrt(ip):
                return self.send_json(owrt_adopt(ip) if path == "/api/inventory/adopt" else owrt_apply_saved(ip))
            if path in ("/api/ap/apply", "/api/ap/verify", "/api/ap/action") and is_owrt(ip):
                return self.send_json(owrt_apply(ip, data.get("changes") or {}) if path == "/api/ap/apply"
                                      else owrt_verify(ip) if path == "/api/ap/verify" else owrt_action(ip, data.get("action")))
            if path == "/api/inventory/adopt":
                return self.send_json(inv_adopt(ip))
            if path == "/api/inventory/apply-saved":
                return self.send_json(inv_apply_saved(ip))
            if path == "/api/ap/creds":
                CREDS[ip] = (str(data.get("user") or "ubnt"), str(data.get("password") or ""))
                self.send_json(ap_info(ip))
            elif path == "/api/ap/apply":
                self.send_json(ap_apply(ip, data.get("changes") or {}))
            elif path == "/api/ap/verify":
                expect = data.get("expect") or {}
                if not isinstance(expect, dict):
                    raise APError("petición no válida")
                self.send_json(ap_verify(ip, {str(k): (None if v is None else str(v)) for k, v in expect.items()}))
            elif path == "/api/ap/action":
                action = data.get("action")
                if action == "locate":
                    ssh(ip, f"{SYSWRAPPER} set-locate")
                elif action == "unlocate":
                    ssh(ip, f"{SYSWRAPPER} unset-locate")
                elif action == "reboot":
                    try:
                        ssh(ip, "reboot", timeout=8)
                    except APError:
                        pass  # la conexión se corta al reiniciar
                else:
                    raise APError("acción desconocida")
                self.send_json({"ok": True})
            else:
                self.send_json({"error": "no encontrado"}, 404)
        except APError as e:
            self.send_json({"error": str(e)}, 400)
        except (ValueError, json.JSONDecodeError):
            self.send_json({"error": "petición no válida"}, 400)
        except Exception as e:
            traceback.print_exc()
            self.send_json({"error": f"error interno del gestor ({type(e).__name__}); mira el registro"}, 500)

    def auth_post(self, path, data):
        client = self.client_ip()
        if path == "/api/logout":
            with AUTH_LOCK:
                SESSIONS.pop(self.token() or "", None)
            return self.send_json({"ok": True}, cookie=self.cookie("", 0))
        if path == "/api/setup":
            # Crear el primer usuario solo es posible desde el propio equipo y si aún no existe.
            if load_auth() is not None:
                return self.send_json({"error": "el gestor ya tiene usuario"}, 409)
            if not self.is_local():
                return self.send_json({"error": "el primer usuario solo se puede crear desde el propio equipo"}, 403)
            user = str(data.get("user") or "")
            save_auth(user, str(data.get("password") or ""))
            return self.send_json({"ok": True}, cookie=self.cookie(new_session(user), SESSION_TTL))
        # /api/login
        if load_auth() is None:
            return self.send_json({"error": "el gestor aún no tiene usuario"}, 409)
        left = lockout_left(client)
        if left:
            return self.send_json({"error": f"demasiados intentos; espera {left} s"}, 429)
        user = str(data.get("user") or "")
        if verify_login(user, str(data.get("password") or "")):
            with AUTH_LOCK:
                FAILS.pop(client, None)
            return self.send_json({"ok": True}, cookie=self.cookie(new_session(user), SESSION_TTL))
        register_fail(client)
        print(f"login fallido desde {client}", flush=True)
        return self.send_json({"error": "usuario o contraseña incorrectos"}, 401)


if __name__ == "__main__":
    if sys.argv[1:] == ["set-password"]:
        cli_set_password()
        sys.exit(0)
    if not load_auth():
        print("Aún no hay usuario del gestor: créalo abriendo la página desde este equipo,"
              " o con:  python3 server.py set-password", flush=True)
    if DEMO:
        demo = demo_mod()
        print("MODO DEMOSTRACIÓN: datos simulados, no se conecta a ningún AP", flush=True)
        threading.Thread(target=demo.run, args=(sys.modules[__name__],), daemon=True, name="demo").start()
    else:
        threading.Thread(target=collector, daemon=True, name="estadisticas").start()
        logs = threading.Thread(target=log_receiver, daemon=True, name="registros")
        logs.start()
    print(f"UAP Manager en http://{HOST}:{PORT}  (Ctrl+C para salir)", flush=True)
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)

    def stop(signum, frame):   # «docker stop» envía SIGTERM: se sale enseguida y sin cortar una escritura a medias
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, stop)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    httpd.server_close()
    LOG_STOP.set()
    if not DEMO:
        logs.join(timeout=5)   # guarda lo último recibido
    if STATS_LOCK.acquire(timeout=20):   # espera a que termine la muestra que se esté guardando
        STATS_LOCK.release()
    print("UAP Manager parado", flush=True)
