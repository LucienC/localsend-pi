# localsend-pi

A small, receive-only [LocalSend](https://localsend.org) server for a
Raspberry Pi (or any Linux box), with a web admin. Open the LocalSend app on
your phone, pick the Pi, enter the PIN, and the files land in a folder on the
Pi.

It implements the receiving side of the
[LocalSend protocol v2](https://github.com/localsend/protocol). It cannot send
files, and it is not affiliated with LocalSend.

## What it does

- Shows up in LocalSend apps on the LAN (UDP multicast discovery) as a
  "server" device.
- Accepts files only from senders that give the right **PIN**, then accepts
  them automatically. Five wrong PINs lock that sender out for 15 minutes.
- Saves files in one folder, never overwrites (`name (1).ext`), strips path
  parts from file names, refuses files above a size cap and refuses transfers
  when free disk space would drop below a floor.
- Only talks to private-network addresses (a second barrier after your
  firewall).
- Admin UI (separate process): transfer log, browse/download/delete received
  files, disk usage, change the device name and the PIN.

## Design

One static binary, one image, two containers:

| Container | Network | Does |
|---|---|---|
| `receiver` | host (multicast discovery needs it) | TLS server on port 53317, discovery, saves files |
| `admin` | a private proxy network, no published port | login-protected UI behind your reverse proxy |

They share a data volume (settings, transfer log, TLS certificate) and the
received-files folder. The admin cannot affect reception if it crashes.

The only dependency outside Go's standard library is `golang.org/x/crypto`
(bcrypt). It is vendored.

## Run it

1. Copy `compose.example.yaml` to your stack folder as `compose.yaml` and
   `.env.example` to `.env`; fill in `.env`.
2. Create the admin password hash:
   `docker run --rm -i <image> hash-password` and paste the result, in single
   quotes, as `ADMIN_PASSWORD_HASH`.
3. Open TCP and UDP port 53317 for your LAN in the host firewall. Nothing else
   needs to be exposed; put the admin container behind your reverse proxy.
4. Start it. The first start reads `LOCALSEND_INITIAL_PIN`; change the PIN
   later in the admin UI.

Images are built by GitHub Actions for `linux/arm64` when a `v*` tag is
pushed, and published as `ghcr.io/<owner>/localsend-pi:<version>`. Always pin
an explicit version.

## Configuration

| Variable | Default | Used by |
|---|---|---|
| `LOCALSEND_DATA_DIR` | `/data` | both |
| `LOCALSEND_RECEIVE_DIR` | `/received` | both |
| `LOCALSEND_PORT` | `53317` | receiver |
| `LOCALSEND_MAX_FILE_BYTES` | 2 GB | both |
| `LOCALSEND_MIN_FREE_BYTES` | 5 GB | both |
| `LOCALSEND_INITIAL_PIN` | none | receiver (first start only) |
| `ADMIN_PASSWORD_HASH` | required | admin |
| `ADMIN_ADDR` | `:8080` | admin |

With no PIN configured the receiver refuses every transfer.

## Develop

No Go install needed:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.26-alpine \
  sh -c 'go vet ./... && go test -p 4 ./...'
```

## Secrets

Nothing sensitive belongs in this repository. The admin password hash, the PIN
and the TLS key exist only on the machine that runs it (`.env`, the data
volume). `.gitignore` excludes them.
