# uapman — gestor de APs UniFi sin controlador

## Con Docker (recomendado)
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
Además de los AP con el firmware de Ubiquiti, uapman muestra los que llevan OpenWrt: estado, redes, clientes,
estadísticas y alertas. De momento **solo los consulta**; para cambiar algo hay que usar su página (LuCI).
Al buscarlos aparecen como «Credenciales»: el usuario es `root` y la contraseña, la del AP.

## Sin Docker
    python3 -I server.py

Requiere: sshpass, nmap, iproute2, openssl y OpenSSH ≤ 9.x.
