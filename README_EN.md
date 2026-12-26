<div align="center">
  <img src="assets/app.png" width="112" height="112" alt="HFUT WebVPN Clash Logo" />
  <h1>HFUT WebVPN Clash</h1>
  <p><strong>Turn your HFUT WebVPN cookie into one-click FlClash / Clash Meta / Shadowrocket subscriptions for seamless off-campus intranet access</strong></p>
  <p>
    <a href="README.md">简体中文</a> · <a href="README_EN.md">English</a> ·
    <a href="https://github.com/xiaozhangwangxue/hfut-webvpn-clash/releases">Releases</a>
  </p>
</div>

---

## Overview

**HFUT WebVPN Clash** authenticates with Hefei University of Technology CAS using pure HTTP + lightweight 13 MB ONNX CAPTCHA recognition (zero browser automation), auto-renews your WebVPN session ticket daily, and exposes a single-port (`8790`) local gateway + subscription server:

* **One-Click FlClash / Clash Meta Import**: Generates `http://127.0.0.1:8790/sub/clash.yaml`, `flclash://install-config?...`, `clash://install-config?...`, QR codes, Proxy Provider YAML, PAC scripts, and a **FlClash Coexist Override JS** so you keep your existing proxy nodes while transparently routing `*.hfut.edu.cn`, `172.31.0.0/16`, `210.45.240.0/20`, `121.251.16.0/20`, and library journals via WebVPN.
* **Single-Port HTTP / CONNECT TLS MITM / SOCKS5 / WebSocket Multiplexer**: Handles both Clash System Proxy and TUN mode (`CONNECT host:80` plain HTTP and `CONNECT host:443` TLS), strips WebVPN injected scripts, and restores `Location` redirects and `Set-Cookie` domains back to the original campus hostnames.
* **Local Root CA Trust**: Generates `HFUT WebVPN Clash Root CA` locally and provides one-click macOS System Keychain trust for seamless `https://` campus portal access.

## Quick Start (macOS)

```bash
git clone https://github.com/xiaozhangwangxue/hfut-webvpn-clash.git
cd hfut-webvpn-clash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Or run headlessly via CLI:

```bash
python cli.py login
python cli.py trust-ca
python cli.py serve
```

## Testing & Packaging

```bash
python3 -m unittest discover -s tests -v
pyinstaller --noconfirm build_macos.spec
codesign --force --deep --sign - dist/HFUT-WebVPN-Clash.app
./dist/HFUT-WebVPN-Clash.app/Contents/MacOS/HFUT-WebVPN-Clash --smoke-test
```

## License

MIT License. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
