<div align="center">
  <img src="assets/app.png" width="112" height="112" alt="HFUT WebVPN Clash Logo" />
  <h1>HFUT WebVPN Clash</h1>
  <p><strong>Turn your HFUT WebVPN cookie into one-click FlClash / Clash Meta / Shadowrocket subscriptions across Windows, macOS, and Linux</strong></p>
  <p>
    <a href="README.md">简体中文</a> · <a href="README_EN.md">English</a> ·
    <a href="https://github.com/xiaozhangwangxue/hfut-webvpn-clash/releases">Releases (Win / Mac / Linux)</a>
  </p>
</div>

---

## Overview

**HFUT WebVPN Clash** authenticates with Hefei University of Technology CAS using pure HTTP + lightweight 13 MB ONNX CAPTCHA recognition (zero browser automation), auto-renews your WebVPN session ticket daily at `08:00`, and exposes a single-port (`8790`) local gateway + subscription server:

* **Airport Coexistence Fusion**: Paste any existing Clash subscription URL to automatically merge your overseas proxies with campus routes (`*.hfut.edu.cn`, `172.31.0.0/16`, `210.45.240.0/20`, `121.251.16.0/20`, `222.195.0.0/18`) into a single unified profile—no manual profile switching or timeouts on `172.31.*`.
* **Local AI Reverse Proxy (`/v1`)**: Exposes `http://127.0.0.1:8790/v1` forwarding directly to `http://172.31.243.207/v1` (customizable) so Node.js / Undici AI clients (Antigravity, OpenClaw, Cherry Studio, Claude Code) work cleanly without OS proxy bypass or TUN configuration.
* **One-Click AI Client Configurator (Modify & Restore)**: Built into the desktop app, web console, and `cli.py` (`configure-clients` / `restore-clients`) for **Codex / Claude Code / DeepSeek Harness / ZCode / WorkBuddy / Antigravity (obsidian-prism) / Cherry Studio**, automatically snapshotting originals before editing for exact one-click restore.
* **Single-Port HTTP / CONNECT TLS MITM / SOCKS5 / WebSocket Multiplexer**: Handles Clash System Proxy and TUN mode (`CONNECT host:80` plain HTTP and `CONNECT host:443` TLS), strips WebVPN injected scripts (`vpn_eval`, `vpn_rewrite_js`), and restores redirects/cookies back to original campus hosts.
* **Cross-Platform Desktop & CLI**: Prebuilt portable packages for **Windows (`x64`)**, **macOS (`arm64`)**, and **Linux (`x86_64`)** plus headless `cli.py`.

## Downloads (Releases)

Download the archive for your OS from [**Releases**](https://github.com/xiaozhangwangxue/hfut-webvpn-clash/releases):
- **Windows (`x64`)**: `HFUT-WebVPN-Clash-Setup-x64.exe` (recommended per-user installer, no admin required) or `HFUT-WebVPN-Clash-Windows-x64.zip` (portable archive — unzip and launch `HFUT-WebVPN-Clash.exe`)
- **macOS (`Apple Silicon`)**: `HFUT-WebVPN-Clash-macOS-arm64.dmg` — drag `HFUT-WebVPN-Clash.app` to Applications (`xattr -cr /Applications/HFUT-WebVPN-Clash.app` if Gatekeeper prompts)
- **Linux (`x86_64`)**: `HFUT-WebVPN-Clash-Linux-x86_64.tar.gz` — extract and run `./HFUT-WebVPN-Clash/HFUT-WebVPN-Clash`

## Run from Source & CLI

```bash
git clone https://github.com/xiaozhangwangxue/hfut-webvpn-clash.git
cd hfut-webvpn-clash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Headless CLI:

```bash
python cli.py login
python cli.py trust-ca
python cli.py serve --host 127.0.0.1   # loopback only (pass 0.0.0.0 for LAN sharing)
python cli.py links
```

### AI Agent Safe Deployment Notes

- On Windows, prefer the prebuilt `HFUT-WebVPN-Clash-Setup-x64.exe` (or portable `.zip`). Do **not** run `pip install -r requirements.txt` on Python 3.15+ (`onnxruntime` currently supports Python 3.11–3.14).
- In sandboxed environments where `%LOCALAPPDATA%` is not writable, set `HFUT_DATA_DIR=<writable-dir>` instead of overriding `LOCALAPPDATA`.
- Always verify `/health`, `/v1/models`, and a `stream: true` `/v1/chat/completions` call return HTTP 200 **before** pointing a client at `http://127.0.0.1:8790/v1`, and never install a background config-guard script that fights a running client (restart DSH after updating `cordis.patch.yml`).
- The gateway automatically bridges WebVPN `/chat/completions` `stream: true` requests via non-streaming fetch + `: keepalive` heartbeats + standard OpenAI SSE synthesis to prevent `malformed server-sent event JSON` truncation. Keep client models on `openai-completions` and `input: ["text"]` for text-only campus models.

## Testing & Building

```bash
python3 -m unittest discover -s tests -v
pyinstaller --noconfirm build_macos.spec   # or build_windows.spec / build_linux.spec
iscc installer.iss                         # build Windows Setup.exe (requires Inno Setup 6)
```

## Changelog

### v1.0.5 (2026-12-27)
* **Fix Windows `WinError 1231` (`WSAENETUNREACH`) Login Failure**: Added Windows default-route IPv4 probing in `get_lan_ip()` and `iphlpapi.GetIpAddrTable` matching so `if_index` and `local_ip` always come from the same physical adapter (never virtual WSL/VMware/Hyper-V NICs), with automatic fallback to unbound default routing when physical binding fails.
* **Add Windows Installer (`HFUT-WebVPN-Clash-Setup-x64.exe`)**: Added `installer.iss` (per-user, no admin required, separates program dir from `%LOCALAPPDATA%` data dir) to CI releases alongside the portable `.zip`.
* **Add `/chat/completions` SSE Stream Bridge**: Bridges WebVPN `stream: true` requests via non-streaming upstream fetch + 2s `: keepalive` heartbeats + standard OpenAI SSE synthesis to prevent `malformed server-sent event JSON` truncation.
* **Add `HFUT_DATA_DIR`, Fix CLI `--host` Loopback Binding & Update Agent Guide**: Sandbox-friendly data dir override, explicit `--host 127.0.0.1` disables `allow_lan`, DSH model config explicitly sets `input: ["text"]`, and added AI Agent safe-deployment notes.

### v1.0.4 (2026-12-26)
* **Fix WebVPN `HTTP 302` CookieJar Poisoning**: Enabled `DummyCookieJar()` in `aiohttp.ClientSession`, stripped client `wengine_vpn_ticket*` cookies on forward, and added automatic 302 cookie-refresh retry in `/api/probe`.
* **Fix macOS Button Click Unresponsiveness**: Switched macOS builds to Python 3.14 + Tcl/Tk `9.0.5`, reorganized main action buttons into two non-crushed rows, and added `SubjectKeyIdentifier` / `AuthorityKeyIdentifier` X509 extensions to generated leaf certificates for strict OpenSSL verification.
* **One-Click AI Client Configurator (Modify & Snapshot Restore)**: Added GUI dialog, Web UI tab, `/api/clients*` endpoints, and CLI subcommands (`configure-clients` / `restore-clients`) covering **Codex, Claude Code, DeepSeek Harness, ZCode, WorkBuddy, Antigravity (obsidian-prism), and Cherry Studio**.

## License

MIT License. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
