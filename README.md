# localsend-pi

**A tiny, receive-only [LocalSend](https://localsend.org) server for Raspberry Pi.** Send files from your phone to your Pi in two taps.

- **Simple:** one static binary, one Docker image, one `docker compose up`. No
  database, no runtime, no build step. The only dependency outside Go's
  standard library is `golang.org/x/crypto`.
- **Light:** on a Raspberry Pi 4 each container idles at about **5 MiB of RAM**.
- **Safety:** PIN-protected, rate limited, LAN only, and the admin is served over HTTPS with its own login.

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
- **Admin UI** with its own login: transfer log, browse, download and delete received files, disk usage, device name, PIN and admin password.

## Quick start

You need Docker with Compose on a **64-bit ARM** system, such as a Raspberry Pi 4
with a 64-bit OS (`uname -m` prints `aarch64`). The published image is `arm64`
only.

```bash
git clone https://github.com/LucienC/localsend-pi && cd localsend-pi
mkdir -p data received
docker compose up -d
```

password on the first screen. Then, in **Settings**, **change the PIN**: a fresh install uses `0000`.

Allow port **53317** (TCP and UDP) through the host firewall for your local
network, then send a file from the LocalSend app and enter the PIN.

Received files land in `./received`. The containers run as user `1000:1000`; if
yours differs (see `id`), or to use another folder, copy `.env.example` to
`.env` and edit it.

## Configuration

Set these in `.env`:

| Variable | Default | Meaning |
|---|---|---|
| `PUID`, `PGID` | `1000` | User and group the containers run as, and so the owner of received files. |
| `RECEIVE_DIR` | `./received` | Folder on the host where files are saved. |
| `LOCALSEND_VERSION` | `latest` | Image version. |
| `LOCALSEND_MAX_FILE_BYTES` | 2 GB | Largest accepted file, in bytes. |
| `LOCALSEND_MIN_FREE_BYTES` | 5 GB | Refuse transfers that would leave less free disk, in bytes. |
| `ADMIN_TLS` | `on` | `off` serves the admin over plain HTTP. |
| `ADMIN_TRUSTED_PROXY` | none | Comma-separated IPs or CIDRs of your reverse proxy, whose `X-Forwarded-*` headers are then trusted. |

The variables below are not read from `.env`. To change one, add it under
`environment:` in `docker-compose.yml`:

| Variable | Default | Service | Meaning |
|---|---|---|---|
| `LOCALSEND_PORT` | `53317` | receiver | LocalSend port. |
| `ADMIN_ADDR` | `:8080` | admin | Listen address inside the container; update `ports:` to match. |
| `ADMIN_TLS_CERT`, `ADMIN_TLS_KEY` | self-signed | admin | Paths inside the container to your own certificate and key, which you also need to mount. |
| `LOCALSEND_DATA_DIR` | `/data` | both | Settings, transfer log, certificates, inside the container. |
| `LOCALSEND_RECEIVE_DIR` | `/received` | both | Where files are saved, inside the container. |

## Reverse proxy

Running the admin behind your own reverse proxy is supported with the
`ADMIN_TLS` and `ADMIN_TRUSTED_PROXY` options.

## Updating

`docker compose pull && docker compose up -d` fetches the newest release. To
stay on a specific version, set `LOCALSEND_VERSION` in `.env` (for example
`0.2.4`).

## Forgot your password?

Open `data/config.json` and set the admin password to an empty string:

```json
"adminHash": ""
```

Then run `docker compose restart admin` and open the admin: it asks for a new
password, as on the first start. The PIN is unchanged.

To reset the PIN the same way, set `"pinHash": ""` and run
`docker compose restart receiver`: the PIN goes back to `0000`.

## Contributing

Pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE). To report a vulnerability, see
[SECURITY.md](SECURITY.md).
