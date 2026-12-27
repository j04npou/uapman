#!/bin/sh
# Comprueba una imagen antes de publicarla: solo lleva lo que debe, tiene sus herramientas y la página responde.
#   sh .github/probar-imagen.sh imagen [plataforma]
set -eu
img=$1
run() { docker run --rm --network none ${2:+--platform "$2"} --entrypoint sh "$img" -c "$1"; }
files=$(run 'ls -A /app | tr "\n" " "; find /data -type f' "${2:-}")
[ "$files" = "LICENSE demo.py icon.png icon.svg index.html login.html openwrt.py server.py " ] || { echo "La imagen lleva otros archivos: $files"; exit 1; }
run 'uname -m; ssh -V; for x in sshpass nmap ip ping openssl; do command -v $x >/dev/null || { echo "falta $x"; exit 1; }; done; [ "$(id -u)" != 0 ]' "${2:-}"
id=$(docker run -d --network none ${2:+--platform "$2"} "$img")
trap 'docker rm -f "$id" >/dev/null' EXIT
i=0
until docker exec "$id" python3 -c 'import urllib.request as u, sys
b = u.urlopen("http://127.0.0.1:8088/", timeout=10).read(); sys.exit(b"UAP Manager" not in b)' 2>/dev/null; do
  i=$((i + 1)); [ $i -lt 30 ] || { echo "la página no responde"; docker logs "$id"; exit 1; }
  sleep 2
done
echo "Correcta: $img"
