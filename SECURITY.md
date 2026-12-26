# Security Policy

* Credentials (`username`, `password_enc`), `.cookie`, and generated MITM Root CA private keys (`certs/root_ca.key`) are stored exclusively inside your local OS user data directory (`~/Library/Application Support/HFUT-WebVPN-Clash` on macOS, `%LOCALAPPDATA%\HFUT-WebVPN-Clash` on Windows, `~/.config/HFUT-WebVPN-Clash` on Linux) with `0600`/`0700` permissions on POSIX systems.
* Do **not** commit `certs/` or `.cookie` files or expose LAN access (`0.0.0.0`) on untrusted public Wi-Fi networks without keeping the generated `token` confidential.
* If you suspect a security issue, please open a private report or GitHub issue without sharing any real student ID, password, or session cookie.
