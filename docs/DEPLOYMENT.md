# Deployment: Windows, Ubuntu / Debian, Docker

SSH Pro AI is one Rust binary with an embedded web UI. It runs in three ways.

| | Windows | Ubuntu / Debian | Docker / server |
|---|---|---|---|
| Start | installer, desktop window | `sshpro` (opens the browser) | `sshpro --serve` or the image |
| Listens on | `127.0.0.1:<random>` | `127.0.0.1:<random>` | `0.0.0.0:8080` (configurable) |
| Access | per-launch token (automatic) | per-launch token (automatic) | fixed `SSHPRO_TOKEN`, sign in on `/login` |
| Secrets at rest | Windows DPAPI | AES-256-GCM | AES-256-GCM |
| Data folder | `%LOCALAPPDATA%\SSH-Pro-AI` | `~/.local/share/ssh-pro-ai` | `/data` |
| "Local" AI steps | PowerShell | bash | bash (inside the container) |

## Settings (flags and environment)

| Flag | Environment | Meaning | Default |
|---|---|---|---|
| `--serve` | | backend only, no window; prints the URL | off (Windows / Linux desktop open the UI) |
| `--host ADDR` | `SSHPRO_HOST` | address to listen on | `127.0.0.1` |
| `--port N` | `SSHPRO_PORT` | port | random free port |
| `--token SECRET` | `SSHPRO_TOKEN` | fixed access token, at least 12 characters | random per start |
| | `SSHPRO_SECRET_KEY` | key for saved SSH secrets (Linux): 64 hex characters or base64 of 32 bytes | `secret.key` in the data folder |
| | `SSHPRO_DATA_DIR` | data folder | see table above |
| | `SSHPRO_LOG` | log filter (`info`, `debug`, ...) | `info` |
| | `SSHPRO_AGY` | path of the AGY CLI | looked up on `PATH` |
| | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` (`OPENAI_BASE_URL`), `GEMINI_API_KEY` | API keys for the AI providers (the UI can store them too) | unset |

Command-line flags win over environment variables.

## Ubuntu / Debian

```bash
sudo apt install ./ssh-pro-ai_<version>_amd64.deb
sshpro                      # desktop use: app window in Chrome/Chromium, else the default browser
```

Build the package yourself with `packaging/linux/build-deb.sh` (needs Rust and `build-essential`).
Without the package: `cargo build --release`, then run `target/release/sshpro`.

### As a service

```bash
sudoedit /etc/default/sshpro     # SSHPRO_TOKEN=$(openssl rand -base64 24)
sudo systemctl enable --now sshpro
journalctl -u sshpro -f
```

The unit runs as the system user `sshpro` with data in `/var/lib/sshpro`. Open
`http://<server-ip>:8080`.

## Docker

```bash
docker build -t sshpro .
docker run -d --name sshpro --restart unless-stopped \
  -p 8080:8080 -e SSHPRO_TOKEN="$(openssl rand -base64 24)" \
  -v sshpro-data:/data sshpro
```

or `docker compose up -d` with `SSHPRO_TOKEN=...` in a `.env` file. Browse to
`http://<host-ip>:8080`.

- The image runs as an unprivileged user (uid 10001) under `tini`, with a `/healthz` health check.
- Everything that must survive an upgrade is in the `/data` volume: database, `secret.key`, settings.
- Upgrade: rebuild or pull the image, then `docker compose up -d`.
- Back up with **Backup** in the UI (a `.sshpro` file with credentials in plain text: guard it) or
  by copying the volume together with `secret.key` / `SSHPRO_SECRET_KEY`.
- AI chat: the easiest way in a container is an API key: `-e ANTHROPIC_API_KEY=...` (or
  `OPENAI_API_KEY`, `GEMINI_API_KEY`), or add one in the UI under **AI providers**. CLIs (`agy`,
  `claude`, `codex`) are not in the image; mount one with its sign-in folder if you want it.
  Ollama on the Docker host is found automatically at `host.docker.internal:11434`: add
  `--add-host=host.docker.internal:host-gateway` on Linux and let Ollama listen on all interfaces
  (`OLLAMA_HOST=0.0.0.0`). Or run Ollama as another container and set `OLLAMA_HOST=http://ollama:11434`
  for SSH Pro AI.
  Terminals, Direct mode and `--mcp` need nothing extra.

## Security when it listens on the network

The token is the only gate, and whoever holds it can run commands on every server in the list.

1. Prefer a private network or VPN, or publish to the host only (`-p 127.0.0.1:8080:8080`) and put
   a reverse proxy with HTTPS in front. The UI uses `wss://` automatically on HTTPS pages.
2. Proxy WebSockets (`/ws/events`, `/ws/term`). Caddy does this by default; for nginx add
   `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";` and a long
   `proxy_read_timeout`.
3. Use a long random token. A wrong token is answered after a 300 ms delay.
4. Keep `SSHPRO_SECRET_KEY` outside the data volume if the volume might be copied.
5. "This computer" in AI steps, uploads and downloads is the machine or container running the app.

Caddy example:

```
sshpro.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

## Platform differences

- Linux has no native window; the UI is shown in a browser.
- Windows-only: DPAPI, the WebView2 window, the installer, the PowerShell command allowlist for
  local steps (on Linux local steps use the same bash allowlist as the servers).
- A database moved between Windows and Linux keeps its servers, but saved secrets cannot be opened
  on the other system (DPAPI vs AES). Move servers with **Backup / Restore** instead.
