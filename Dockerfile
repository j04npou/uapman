# Debian 12 (bookworm) y no Alpine: el OpenSSH 10 de Alpine no consigue conectar con el
# dropbear antiguo de los UAP (corta durante el intercambio de claves). Bookworm trae OpenSSH 9.2.
FROM python:3.12-slim-bookworm

# Herramientas que usa el gestor: SSH a los AP, descubrimiento de red y cifrado de contraseñas.
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-client sshpass nmap iproute2 iputils-ping openssl \
    && rm -rf /var/lib/apt/lists/*

# Usuario sin privilegios (UID/GID configurables para que backups/ sea del usuario del host).
ARG UID=1000
ARG GID=1000
RUN groupadd -g ${GID} uapman && useradd -m -u ${UID} -g uapman uapman

WORKDIR /app
COPY server.py openwrt.py demo.py index.html login.html icon.svg icon.png LICENSE ./
RUN mkdir -p /data/backups /data/state && chown -R uapman:uapman /data && chmod 700 /data/state

USER uapman
ENV UAPMAN_HOST=127.0.0.1 \
    UAPMAN_PORT=8088 \
    UAPMAN_BACKUPS=/data/backups \
    UAPMAN_STATE=/data/state \
    PYTHONUNBUFFERED=1

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD python3 -c "import os,urllib.request; urllib.request.urlopen(f'http://{os.environ[\"UAPMAN_HOST\"]}:{os.environ[\"UAPMAN_PORT\"]}/', timeout=4)" || exit 1

CMD ["python3", "-I", "server.py"]
