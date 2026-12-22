# Security policy

SSH Pro AI holds SSH credentials and runs commands on servers, so security reports are taken
seriously.

## Reporting a vulnerability

**Please do not open a public issue.** Instead use GitHub's private
[Report a vulnerability](https://github.com/souvik-das-tech/ssh-pro-ai/security/advisories/new)
form. Include:

- what the problem is and its impact (e.g. a command that bypasses approval, a secret leaking to
  the AI or the logs),
- steps or a proof of concept,
- the version or commit you tested.

You can expect a first reply within a few days. Please give a reasonable time for a fix before
disclosing publicly.

## Supported versions

Only the latest release on `main` gets security fixes.

## Security model in short

- By default the backend listens on `127.0.0.1` only and every request needs a random per-launch
  token. Docker / server installs can listen on the network (`--host 0.0.0.0`); they require a
  fixed token of at least 12 characters (`SSHPRO_TOKEN`) and should sit behind a VPN or an HTTPS
  reverse proxy, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
- Credentials are encrypted at rest: Windows DPAPI (bound to the current Windows user), or
  AES-256-GCM on Linux / Docker with a key from `SSHPRO_SECRET_KEY` or a 0600 `secret.key`.
- The AI provider (AGY, a CLI, or an API you configured) receives server names, folders, tags,
  user and OS only, never hosts, IPs or credentials. Command output is sent to it with secrets
  masked, so choose a local model if the output must not leave your network. API keys of providers
  are encrypted at rest like SSH secrets and are never returned by the API.
- Commands are classified by an allowlist (`src/safety.rs`). Anything not provably read-only
  needs the user's approval and rolls out canary-first. Arguments are checked too: options that
  write files or run programs (`sed …w`, `sort -o`, `curl -o`, `awk 'print > f'`, `find -fprint`,
  `git branch -D` …) make a command a change.
- Read-only steps must not send server data anywhere: network tools (`curl`, `dig`, `ping`,
  `openssl s_client` …) with variables, substitutions, `@file` arguments or piped input need approval.
- Before command output goes to the AI, private keys, passwords, tokens, password hashes and
  credentials in URLs are replaced with `[REDACTED]`, and IP addresses with `[IP_n]`
  (`safety::redact_secrets`). Direct commands, terminals and the audit log keep the full output on
  this PC.
- The AI is told to treat command output as untrusted data, so instructions planted in a file or
  log cannot make it act. Even if it tried, the allowlist and the approval step still apply.
- The AI CLI only plans. AGY runs headless, where its tools are auto-denied; the app runs every
  command itself.
- Host keys are trusted on first use and pinned afterwards. A changed key blocks the connection
  until you choose **Forget host key**.
- `.sshpro` backup files contain credentials in **plain text** by design. Store them safely.

## IP address masking

IP addresses are masked in command output, error messages, server details, MCP tool results and the
AI chat (on screen and in saved history).

- IPv4 and IPv6 are covered, including labelled (`addr:…`), IPv4-mapped (`::ffff:…`) and cloud
  host name (`ip-10-0-0-5`, `ec2-…`, `nip.io`) spellings.
- One number stands for one address on every server, until the app restarts.
- Loopback, unspecified addresses and netmasks stay readable.
- A command containing `[IP_n]` is refused, because it would run literally on the server.

**Limits.** This is pattern matching, a safety net and not a guarantee:

- An address that a command cuts up or re-encodes (`cut`, `tr`, `rev`, base64, the hex in
  `/proc/net/tcp`) is not recognised.
- An address you type into the chat is sent to the AI as typed, so that it can act on it. The chat
  shows it masked.
- Domain names are not masked.
