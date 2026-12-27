<p align="center">
  <img src="icon.svg" alt="Icono de uapman: un marciano en un platillo que emite WiFi" width="96" height="96">
</p>

# uapman — gestor de APs UniFi sin controlador

## Instalar sin descargar el código
Hay una imagen ya construida para PC y Raspberry Pi (64 y 32 bits, modelo 2 o posterior). En una carpeta nueva, crea este
`docker-compose.yml`:

    services:
      uapman:
        image: ghcr.io/j04npou/uapman:latest
        container_name: uapman
        init: true
        network_mode: host          # necesita ver la red local
        environment:
          UAPMAN_HOST: 0.0.0.0      # 127.0.0.1 = solo este equipo
        volumes:
          - ./backups:/data/backups
          - ./state:/data/state
        restart: unless-stopped

Y en esa carpeta:

    mkdir -p backups state           # antes de arrancar, para que sean de tu usuario (tiene que ser el 1000: `id -u`)
    docker compose up -d
    docker exec -it uapman python3 server.py set-password    # crea el usuario con el que entrarás

Para actualizar: `docker compose pull && docker compose up -d`.

## Con Docker, desde el código
    docker compose up -d --build     # arrancar (se reinicia solo con el PC)
    docker compose logs -f           # ver el registro
    docker compose down              # parar

Abrir http://<IP de este PC>:8088. Está abierto a la red local y pide usuario y contraseña.
Las copias de configuración quedan en `./backups/` y el usuario del gestor en `./state/`.

### Usuario del gestor
- La primera vez, la página pide crear el usuario (solo desde este PC).
- Cambiar la contraseña: botón «Contraseña» en la página, o
  `docker exec -it uapman python3 server.py set-password`
- Si se olvida: ejecutar ese mismo comando (no pide la anterior).

### Red local
`UAPMAN_HOST: 0.0.0.0` en `docker-compose.yml` lo abre a la red local; con `127.0.0.1` solo responde a este PC.
Va por HTTP sin cifrar: está bien en casa, pero no lo expongas a Internet sin HTTPS.

## AP con OpenWrt
Además de los AP con el firmware de Ubiquiti, uapman gestiona los que llevan OpenWrt, en las mismas pantallas y con las mismas
funciones. Diferencias:
- Maneja las dos bandas.
- La red de invitados reparte sus propias direcciones y no se combina con VLAN.
- La satisfacción es una estimación de uapman (señal, reenvíos y pérdidas).
- El nombre de un cliente nuevo sale cuando se conecta y pide su IP; hasta entonces se ve el fabricante o «MAC privada».
- Los cambios se aplican sin reiniciar y, si uapman no puede comprobarlos, el AP vuelve solo a lo anterior a los 2 minutos: no
  cierres la página mientras se comprueban.

Al buscarlos aparecen como «Credenciales»: el usuario es `root` y la contraseña, la del AP.

## Sin Docker
    python3 -I server.py

Requiere: sshpass, nmap, iproute2, openssl y OpenSSH ≤ 9.x.

## Licencia
Copyright (C) 2026 Joan Pou

uapman es software libre: puedes usarlo, modificarlo y distribuirlo según la Licencia Pública General de GNU (GPL), versión 3 o,
si lo prefieres, cualquier versión posterior. Se distribuye sin ninguna garantía. El texto completo está en [LICENSE](LICENSE).
