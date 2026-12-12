# localsend-pi

A small, receive-only [LocalSend](https://localsend.org) server for a
Raspberry Pi, a NAS or any Linux box, with a web admin. Open the LocalSend app
on your phone, pick the server, enter the PIN, and the files land in a folder
on the machine.

It implements the receiving side of the
[LocalSend protocol v2](https://github.com/localsend/protocol).

## Features

- Appears in LocalSend apps on your network (UDP multicast discovery).
- Accepts files only from senders that enter the right **PIN**, then accepts
  them automatically. Wrong guesses are rate limited per sender and overall.
- Saves into one folder, never overwrites (`name (1).ext`), strips path parts
  from file names, enforces a per-file size cap and a free-disk floor.
- Talks only to private-network addresses.
- Admin UI over HTTPS with its own login: transfer log, browse, download and
  delete received files, disk usage, device name and PIN.
- One static binary, one image (`linux/amd64`, `linux/arm64`). Only
  dependency outside Go's standard library: `golang.org/x/crypto`.

## Quick start

```bash
git clone https://github.com/LucienC/localsend-pi && cd localsend-pi
cp .env.example .env            # set LOCALSEND_INITIAL_PIN (and PUID/PGID: run `id`)
mkdir -p data received
docker compose up -d
```

Open **https://127.0.0.1:8080**. Your browser warns about the self-signed
certificate the first time. Choose the admin password on the first screen.

Then allow port **53317** (TCP and UDP) through the host firewall for your
local network, and send a file from the LocalSend app.

The receiver uses host networking so that discovery works. That is a Linux
feature: on Docker Desktop (macOS, Windows) the server will not show up in the
app, but you can still add it there by IP address.

## Configuration

Environment variables (set them in `.env` or the compose file):

| Variable | Default | Used by | Meaning |
|---|---|---|---|
| `LOCALSEND_INITIAL_PIN` | none | receiver | PIN used on the first start. Change it later in the admin UI. With no PIN the receiver refuses every transfer. |
| `LOCALSEND_PORT` | `53317` | receiver | LocalSend port. |
| `LOCALSEND_MAX_FILE_BYTES` | 2 GB | both | Largest accepted file. |
| `LOCALSEND_MIN_FREE_BYTES` | 5 GB | both | Refuse transfers that would leave less free disk. |
| `LOCALSEND_DATA_DIR` | `/data` | both | Settings, transfer log, certificates. |
| `LOCALSEND_RECEIVE_DIR` | `/received` | both | Where files are saved. |
| `ADMIN_ADDR` | `:8080` | admin | Listen address. |
| `ADMIN_PASSWORD_HASH` | none | admin | bcrypt hash of the admin password. When set, it replaces the first-run setup (create one with `docker run --rm -i ghcr.io/lucienc/localsend-pi hash-password`; keep the single quotes in `.env`). |
| `ADMIN_TLS` | `on` | admin | `off` serves plain HTTP, for use behind a reverse proxy that does TLS. |
| `ADMIN_TLS_CERT`, `ADMIN_TLS_KEY` | self-signed | admin | Paths to your own certificate and key (mount them into the container). |
| `ADMIN_TRUSTED_PROXY` | none | admin | Comma-separated IPs or CIDRs of your reverse proxy, whose `X-Forwarded-*` headers are then trusted. |

### Behind a reverse proxy

Set `ADMIN_TLS=off` and `ADMIN_TRUSTED_PROXY=<proxy address or network>`, put
the admin container on the proxy's Docker network, and point the proxy at
`http://<container>:8080`. Do not publish the port.

## Updating

Pin an explicit version (`LOCALSEND_VERSION` in `.env`), change it, then
`docker compose pull && docker compose up -d`.

## Develop

No Go installation needed:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.26-alpine \
  sh -c 'go vet ./... && go test -p 4 ./...'
```

Pushing a `v*` tag runs the tests and publishes the image to GHCR.

## License

MIT. See [LICENSE](LICENSE). To report a vulnerability, see
[SECURITY.md](SECURITY.md).
