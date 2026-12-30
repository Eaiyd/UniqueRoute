# UniqueRoute

Per-application rotating unique-IP router for Windows (C# / .NET 8.0 WinForms).

Select **any** Windows `.exe` (with optional child-process inheritance for WebView2/Electron helpers) and route only its outbound TCP traffic through a rotating, never-before-used public IP—leaving the rest of Windows completely untouched on your normal ISP connection.

## Architecture

- **Local SOCKS5 listener (`127.0.0.1:10808`)** — pure C# RFC 1928 server. Never modifies Windows global system proxy settings.
- **Per-app routing** — powered by [ProxiFyre](https://github.com/wiresock/proxifyre) (AGPLv3) + the [Windows Packet Filter](https://www.ntkernel.com/windows-packet-filter/download/) (`ndisrd.sys`) driver. Uses verified `app-config.json` v2.10+/v2.11+ schema (`id`, `enabled`, `includeChildren`, `bypassLan`, `excludes`, `dns`).
- **Automated free IP pipeline**:
  - **Tor Expert Bundle** (isolated background instance on custom `SocksPort 127.0.0.1:19050` / `ControlPort 127.0.0.1:19051` inside `deps/tor-data`) with Cookie Authentication and `ExitNodes` fingerprint pinning (`StrictNodes 1`, respecting the 10-second `NEWNYM` cooldown).
  - **Free public proxy feeds** (SOCKS5 and HTTP/HTTPS CONNECT) from user-editable plain-text/JSON URLs.
- **Strict No-Repeat Guarantee** — every used/blacklisted IP is saved permanently to `data/used_ips.txt` + `data/used_ips_log.jsonl` using `ReaderWriterLockSlim` and durable flush (`Flush(true)`).
- **Fail-Closed Kill-Switch** — rejects/closes proxied sockets if the active IP is missing or rotating. Never falls back to direct ISP.
- **Warm Pool** — maintains a bounded-concurrency background queue (default 8) of live, verified, never-used IPs for instant swaps via **Refresh & Blacklist IP** (`Ctrl+Shift+R`).
- **Process Hygiene** — attaches spawned `tor.exe` and `ProxiFyre.exe` processes to a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and cleans up orphans from `deps/` on startup.

## First-Time Setup

1. Run `UniqueRoute.exe` from a writable folder (e.g., `C:\Tools\UniqueRoute\`) — it requests Administrator elevation for packet filtering.
2. Open the **Logs & Setup** tab:
   - Install **Windows Packet Filter** from the official installer page (`https://www.ntkernel.com/windows-packet-filter/download/`).
   - Click **Download / Verify Dependencies** to fetch ProxiFyre (`deps/proxifyre/`) and Tor Expert Bundle (`deps/tor/`), or extract them manually into those folders.
3. On the **Dashboard** tab, click **Add .exe...** to pick any target application, keep **Include Children** checked if it spawns helpers, then click **Connect**.
4. Use **Verify No-Leak Self-Test** to confirm your proxied exit IP differs from your real ISP public IP.

## Security & DNS Limitations

- Free public proxies should only be used with **HTTPS** API endpoints so credentials stay encrypted end-to-end.
- ProxiFyre DNS routing covers conventional **port-53** DNS only. Applications using built-in encrypted DNS (DoH/DoT/QUIC) may bypass port-53 rules.
- Because Tor and HTTP CONNECT proxies do not support SOCKS5 UDP ASSOCIATE, ProxiFyre DNS mode defaults to `Direct`; domain-name requests (`ATYP=0x03`) sent over TCP still resolve remotely through the active upstream.

## Building via GitHub Actions

Push this repository to GitHub (branch `main` or `master`). The `.github/workflows/build-exe.yml` workflow builds and publishes a self-contained single-file `UniqueRoute.exe` artifact (`UniqueRoute-win-x64`) with `PublishTrimmed=false`.
