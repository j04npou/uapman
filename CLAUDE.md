# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

uapman manages UniFi access points over SSH, without the UniFi controller: with Ubiquiti's stock firmware or OpenWrt. The goal is one interface and the same features for both. It is a Python standard-library HTTP server plus static HTML pages: no pip/npm dependencies, no build step. UI text, comments, error messages and docs are all in Spanish; keep it that way.

## Commands

```bash
docker compose up -d --build        # run the real manager on :8088 (code is copied into the image: rebuild after any edit)
docker compose logs -f
docker compose --profile demo up -d uapman-demo   # simulated data on :8089; reuses the uapman:latest image, so build first
docker exec -it uapman python3 server.py set-password   # create/reset the manager user

python3 -I server.py                # without Docker; needs sshpass, nmap, iproute2, openssl, OpenSSH ≤ 9.x
```

Demo mode without Docker, isolated from the real `state/` (the first start takes about a minute to generate 30 days of history):

```bash
UAPMAN_DEMO=1 UAPMAN_PORT=8089 UAPMAN_STATE=/some/tmp/dir UAPMAN_BACKUPS=/some/tmp/dir/backups python3 -I server.py
```

There is no test suite or linter. Demo mode is the safe way to exercise the statistics, alerts and settings UI, but it blocks AP configuration actions and shows every AP as offline in the "Puntos de acceso" tab, so the configuration forms can't be tested there.

**The normal mode acts on real hardware.** With the default `state/`, the server SSHes into the household's APs. Saving a change writes the AP's flash and reboots it (1–2 min without WiFi), and a channel scan drops its clients for about 10 s. `state/` and `backups/` contain plaintext SSH and WiFi passwords.

## Architecture

- `server.py`: the whole backend, divided by `# ---------- section ----------` comments.
- `index.html`: the whole frontend (CSS, markup and vanilla JS inline). `login.html` is served at `/` when there is no session.
- `openwrt.py`: commands and parsers for APs running OpenWrt. It never connects by itself; `server.py` runs the commands.
- `demo.py`: replaces the collector when `UAPMAN_DEMO=1`. It receives the `server` module as `S`, writes samples to the same SQLite schema and reuses `S.evaluate_alerts`, so changes to the stats tables or `LAST` must be mirrored in its `step`/`write`/`setup`.
- New runtime files must be added to the `COPY` line in `Dockerfile`. Python runs with `-I`, so the script folder is not on `sys.path`; sibling modules are loaded by path for that reason (`load_mod`).

### AP configuration flow

An AP's configuration is `/tmp/system.cfg` (`key=value` lines with numbered sections such as `wireless.N`, `aaa.N`, `netconf.N`), plus `/etc/persistent/cfg/mgmt` for the LED and the "not factory" flag.

1. `ap_info` reads everything in one SSH command; `summarize`, `fields_from_cfg` and `fields_adv` turn raw keys into logical fields (`ssid`, `channel`, `nets`…).
2. The page keeps edits in `drafts[mac]` across sections and sends one `/api/ap/apply` with only the changed fields.
3. `ap_apply` validates and maps fields back to raw keys (`adv_changes`, `nets_changes`; a `None` value deletes the key), backs up the old config to `backups/`, writes flash with `cfgmtd`, reads it back to compare, then reboots. The result is stored as the desired config in the inventory.
4. The page polls `/api/ap/verify` until the AP has rebooted and holds the expected values.

Constraints learned on real hardware:
- Never use `syswrapper.sh apply-config` or `reload`: the former hangs these APs, the latter reconfigures the WiFi.
- `mgmt.is_default=false` must be written, or the firmware boots with factory config. An existing `mgmt` file belongs to a controller: only `mgmt.led_enabled` may be changed in it.
- Management always stays on untagged `br0`; VLANs apply only to additional networks.
- Config key formats were captured from a real UniFi 5.6.42 controller. Check `notas/` (local only, git-ignored) before writing new keys rather than guessing.
- The image is Debian bookworm, not Alpine, because OpenSSH 10 cannot connect to the APs' old dropbear.

Adding an AP setting touches: `fields_adv` (or `fields_from_cfg`), `adv_changes` (or `ap_apply`), `FIELDS` and possibly `show_field` in `server.py`; and `FLD`, `VIEWS`, `checkDraft` and possibly `baseOf`/`saveDraft` in `index.html`. Fields validated together must be sent together: see the groups in `inv_apply_saved` and `saveDraft`.

### OpenWrt APs

- The firmware is detected on every connection: `owrt.either(openwrt_cmd, ubiquiti_cmd)` lets the AP pick the branch, and OpenWrt output starts with `@@openwrt`. The inventory records it as `platform` (missing = `ubnt`).
- When an AP changes firmware, `inv_platform` sets the previous firmware's desired config aside in `other_firmware`, so it is never applied to the wrong one.
- Writes go through `owrt_apply` / `owrt_verify`: `openwrt.plan` validates against what the AP currently has and builds `uci` commands; `apply_cmd` backs up the config in the AP's `/tmp`, starts a timer that restores it after `REVERT_AFTER` seconds, and reloads WiFi without rebooting. uapman must reconnect, see the expected state (`outcome`) and send `confirm_cmd`, or the AP reverts by itself. Never write to an OpenWrt AP outside this mechanism.
- Changes may touch `wireless`, `system`, `network`, `firewall`, `dhcp` (`PACKAGES`) and the root password; `apply_cmd` backs up and restores exactly the packages it changes.
- `infrastructure` derives what the WiFi networks need: sections named `uapman_*`, created and deleted by uapman, never edited by hand. Guests get a routed network of the AP (`br-uguest`, own DHCP, NAT, firewall zone `uinvitados` that blocks private ranges); `outcome` refuses to confirm if that filter is not loaded. VLANs are a bridge without an address, tagged on the cable; on APs whose uplink goes through the switch only AR8327 is accepted. Guests and VLAN are exclusive here, unlike on Ubiquiti.
- When the management IP changes, `owrt_where` finds the AP by MAC before sending credentials.
- Anonymous uci sections are renumbered when another is deleted, so deletions go last and comparisons ignore network ids (`without_ids`, `same_field`).
- The neighbour scan (`SCAN_CMD`) doesn't disconnect clients; `neighbors_for` returns one entry per band.
- `openwrt.fields` returns the same logical fields as `fields_from_cfg`/`fields_adv`, so the page, `desired` and `drift` are shared; `isOw(ap)` in `index.html` marks the few differences. A second band adds suffixed fields (`channel_5g`…, labels in `FIELDS_OWRT`), `on` turns a network on or off, `main_bands` picks the main network's bands (it must stay the first network of the first band), and identical networks on two bands are shown as one (`id` = `section+section`).
- An AP with several radios leaves `samples.cu` empty and stores channel usage per band in `rsamples`. CPU and channel usage are computed from counter differences between two readings, so the first one is empty.
- `quality` estimates client satisfaction (Ubiquiti's formula is not public). Client names come from DHCP requests: `_NAMES` (in `STATS_CMD`) keeps a second, mute `dnsmasq` running in the AP's memory that dumps them, and `dhcp_names` parses the dump. Nothing is installed on the AP; keep it that way. mDNS (`name_clients`) and `maker` are the fallbacks.
- WiFi keys are sent to the page (shown masked with a «Ver» button), as with Ubiquiti APs. The SSH password never is.

### Identity, credentials and inventory

APs are identified by MAC, never by IP. `state/aps/<mac>.json` holds the SSH credentials, the `desired` logical fields and the full `system_cfg`; `drift` compares these with the active config. `IP_MAC` maps an IP to a verified MAC, and stored credentials are used only for an IP verified this way, so they aren't sent to another device that inherited the address. `inv_public` never exposes the SSH password. `locate_aps` finds APs that changed IP through the ARP table, then ping, then a rate-limited nmap scan (hence `network_mode: host`).

`inv_copy` (`/api/inventory/copy`) translates the saved config of an offline AP to what another AP supports (other firmware, bands, limits) and returns it with notes on what couldn't be copied. It writes nothing: the page loads it into `drafts[mac]` and it is saved like any other edit. When adding a setting, consider it there too.

### Background threads and storage

- `collector` runs `mca-dump` on each AP every `stats_every_s`, writes to `state/stats.db` and evaluates alerts. `LAST` keeps the latest report per AP in memory. DB writes take `STATS_LOCK`.
- `log_receiver` listens for AP syslog on UDP 5514 and stores it in `state/logs.db`. The text comes from the network and is untrusted.
- `fix_log_targets` runs after each collection: if this machine's IP changed, OpenWrt APs that log to uapman are switched to the new one (via `owrt_apply`/`owrt_verify`, no reboot). Ubiquiti APs are left alone because it would reboot them; the user has the "Corregir" button.
- `events.acked` (`/api/panel/aviso`, ✓/↶ buttons, "vista"/"pendiente" in the UI) only stops an active alert from counting in the badge; a new occurrence is a new, pending row.
- Manager settings are defined in `SETTINGS_META`; the settings form is generated from it, so a new numeric setting is one line there.
- State files are written with mode 600, and JSON ones atomically (`.tmp` + `os.replace`).

### HTTP layer

Routes are `if/elif` chains in `Handler.do_GET`/`do_POST`. Raise `APError("mensaje")` for any user-facing error: it becomes a 400 with that text. The exact message `"auth"` is a sentinel for rejected SSH credentials. New POST actions that reach an AP must be added to the `DEMO` block list. The first manager user can only be created from loopback or with `set-password`. In the frontend, escape anything interpolated into HTML with `esc()`. Never use the browser's `confirm`/`alert`: use `await ask(title, [paragraphs], yesLabel, {danger})`; it doesn't block the page, so auto-refreshes check `asking()` and any "change in progress" check goes after it. Form errors go under the field (`fieldError`). Passwords have no length or complexity policy, only "not empty", unless the standard requires it (WPA2: 8–63).

`TODO.md` (local only, git-ignored, so it may be missing in a clone) is the project's working log (in Spanish): done items with dates and rationale, discarded ideas and pending work. Check it before proposing or reworking a feature.
