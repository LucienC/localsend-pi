# localsend-pi

**A tiny, receive-only [LocalSend](https://localsend.org) server for the
Raspberry Pi.** Send files from your phone to your Pi in two taps, with nothing
running on it but a few megabytes of Go.

- **Simple:** one static binary, one Docker image, one `docker compose up`. No
  database, no runtime, no build step. The only dependency outside Go's
  standard library is `golang.org/x/crypto`.
- **Light:** on a Raspberry Pi 4 each container idles at about **5 MiB of RAM
  and 0% CPU**. The image is **16 MB**.
- **Safe by default:** PIN-protected, rate limited, LAN only, and the admin is
  served over HTTPS with its own login.

It implements the receiving side of the
[LocalSend protocol v2](https://github.com/localsend/protocol), so the Pi shows
up as a device in the official LocalSend apps.

## Features

- Appears in LocalSend apps on your network (UDP multicast discovery).
- Accepts files only from senders that enter the right **PIN**, then accepts
  them automatically. Wrong guesses are rate limited per sender and overall.
- Saves into one folder, strips path parts from file names, enforces a
  per-file size cap and a free-disk floor.
- Talks only to private-network addresses.
- **Admin UI** with its own login: transfer log, browse, download and delete
  received files, disk usage, device name, PIN and admin password.

## Quick start

```bash
git clone https://github.com/LucienC/localsend-pi && cd localsend-pi
cp .env.example .env            # set LOCALSEND_INITIAL_PIN (and PUID/PGID: run `id`)
mkdir -p data received
docker compose up -d
```

Open **https://127.0.0.1:8080** and choose the admin password on the first
screen. Allow port **53317** (TCP and UDP) through the host firewall for your
local network, then send a file from the LocalSend app.

Received files land in `./received` (set `RECEIVE_DIR` to change it).

## Configuration

Environment variables, set in `.env` or the compose file:

| Variable | Default | Used by | Meaning |
|---|---|---|---|
| `LOCALSEND_INITIAL_PIN` | none | receiver | PIN used on the first start. Change it later in the admin UI. With no PIN the receiver refuses every transfer. |
| `LOCALSEND_PORT` | `53317` | receiver | LocalSend port. |
| `LOCALSEND_MAX_FILE_BYTES` | 2 GB | both | Largest accepted file. |
| `LOCALSEND_MIN_FREE_BYTES` | 5 GB | both | Refuse transfers that would leave less free disk. |
| `LOCALSEND_DATA_DIR` | `/data` | both | Settings, transfer log, certificates. |
| `LOCALSEND_RECEIVE_DIR` | `/received` | both | Where files are saved. |
| `ADMIN_ADDR` | `:8080` | admin | Listen address. |
| `ADMIN_PASSWORD_HASH` | none | admin | bcrypt hash of the admin password. When set, it replaces the first-run setup. Create one with `docker run --rm -i ghcr.io/lucienc/localsend-pi hash-password` and keep the single quotes in `.env`. |
| `ADMIN_TLS` | `on` | admin | `off` serves plain HTTP. |
| `ADMIN_TLS_CERT`, `ADMIN_TLS_KEY` | self-signed | admin | Paths to your own certificate and key. |
| `ADMIN_TRUSTED_PROXY` | none | admin | Comma-separated IPs or CIDRs of your reverse proxy, whose `X-Forwarded-*` headers are then trusted. |

## Reverse proxy

Running the admin behind your own reverse proxy is supported with the
`ADMIN_TLS` and `ADMIN_TRUSTED_PROXY` options.

## Updating

`docker compose pull && docker compose up -d` fetches the newest release. To
stay on a specific version, set `LOCALSEND_VERSION` in `.env` (for example
`0.2.2`).

## Contributing

Pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE). To report a vulnerability, see
[SECURITY.md](SECURITY.md).
