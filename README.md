<div align="center">
  <img src="assets/app.png" width="112" height="112" alt="HFUT WebVPN Clash Logo" />
  <h1>HFUT WebVPN Clash · 合工大校园内网直连助手</h1>
  <p><strong>自动获取 WebVPN Cookie，生成可直接导入 FlClash / Clash Meta / Shadowrocket 的校园网直连订阅链接（Windows / macOS / Linux）</strong></p>
  <p>
    <a href="README.md">简体中文</a> · <a href="README_EN.md">English</a> ·
    <a href="https://github.com/xiaozhangwangxue/hfut-webvpn-clash/releases">下载客户端 (Win / Mac / Linux)</a> ·
    <a href="https://github.com/xiaozhangwangxue/hfut-webvpn-clash/issues">反馈问题</a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-2563EB?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Client-FlClash%20%7C%20Clash%20Meta%20%7C%20Shadowrocket-10B981?style=flat-square" alt="Client" />
    <img src="https://img.shields.io/badge/Python-3.11%2B-0EA5E9?style=flat-square" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/License-MIT-6366F1?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## 核心解决什么问题？

平时在宿舍以外或外网访问合工大校内系统（`jxglstu.hfut.edu.cn`、`one.hfut.edu.cn`、`172.31.*`、`222.195.*`、知网 / IEEE 文献库等），直接打开校内地址会连接超时；用 WebVPN 浏览器每次都要输验证码、还要忍受 `/http/777264...` 套娃域名和内嵌脚本重写问题。

**HFUT WebVPN Clash** 把 WebVPN 登录态转换成 **标准 Clash / FlClash 可订阅的本地校园网网关**（单端口默认 `8790`）：

* **纯协议自动获取并续期 Cookie**：复用轻量化 13MB ONNX 图形验证码识别模型（零 Playwright、零浏览器依赖），支持每日早 `08:00` 自动保活与代理 `302` 过期无感重试。
* **机场订阅一键无损融合**：粘贴现有 Clash 机场订阅链接即可将全部外网节点与合工大校园规则融合成单一订阅，无需切换配置文件或手写脚本，外网与 `172.31.*` / `*.hfut.edu.cn` 同时连通。
* **AI 客户端本机直连反代 (`/v1`)**：针对 Node.js / Antigravity / OpenClaw / Cherry Studio / Claude Code 等默认绕过系统代理导致 `172.31.243.207:80` `UND_ERR_CONNECT_TIMEOUT` 的场景，直接将 Base URL 设为 `http://127.0.0.1:8790/v1` 即可无需 TUN 稳定直连校内模型平台。
* **7 款 AI 客户端一键配置与无损备份恢复**：桌面端「一键配置 AI 客户端」、Web 控制台与 CLI (`configure-clients` / `restore-clients`) 均支持输入 API Key 后一键配置 **Codex / Claude Code / DeepSeek Harness / ZCode / WorkBuddy / Antigravity (obsidian-prism) / Cherry Studio**，修改前自动保存原始配置快照，支持随时一键还原。
* **多种导入与跨设备分享**：
  * **FlClash 一键唤起深链**（`flclash://install-config?url=...`）与 **Clash / Mihomo 订阅链接**（`http://127.0.0.1:8790/sub/clash.yaml`）
  * **FlClash 全局覆写 Script** 与 **Proxy Provider 链接**
  * **局域网扫码导入**：默认开启「允许局域网设备导入 (`0.0.0.0`)」，自动生成包含本机局域网 IP 与随机 Token 的二维码与分享链接
* **单端口全协议透明穿透 + HTTPS 根证书信任**：同时监听 HTTP Proxy、HTTP CONNECT（支持 TUN 模式 80 端口明文与 443 端口 TLS）、SOCKS5 与 WebSocket；内置本地 Root CA（`HFUT WebVPN Clash Root CA`）支持 macOS / Windows 一键信任及 Linux 手动导入命令。

> **协议能力边界说明**：WebVPN 网关本身仅代理 HTTP / HTTPS / WebSocket 流量，无法穿透 SSH（22）、RDP（3389）等非 HTTP 原生 TCP/UDP 协议（此类协议仍需校园 EasyConnect VPN）。

---

## 各平台下载安装（Windows / macOS / Linux）

前往 [**GitHub Releases**](https://github.com/xiaozhangwangxue/hfut-webvpn-clash/releases) 下载对应系统安装包（均控制在 100 MB 以内）：

### 1. macOS (Apple Silicon / arm64)
* 下载 `HFUT-WebVPN-Clash-macOS-arm64.dmg`，打开后将 `HFUT-WebVPN-Clash.app` 拖入「应用程序」。
* 若首次打开提示“无法验证开发者”，在终端执行一次即可：
  ```bash
  xattr -cr /Applications/HFUT-WebVPN-Clash.app
  ```

### 2. Windows (x64)
* **标准安装包（推荐）**：下载 `HFUT-WebVPN-Clash-Setup-x64.exe`，双击安装到 `%LOCALAPPDATA%\Programs\HFUT-WebVPN-Clash`（免管理员权限，可选创建桌面快捷方式与开机自启；覆盖升级不丢失本地配置）。
* **绿色便携版**：下载 `HFUT-WebVPN-Clash-Windows-x64.zip`，解压后双击运行 `HFUT-WebVPN-Clash.exe`（支持最小化到系统托盘及开机自启）。
* 如访问 `https://` 校内站点，点击界面「一键信任根证书」即可自动写入当前用户受信任根证书存储（无需每次手动 `certutil`）。

### 3. Linux (x86_64)
* 下载 `HFUT-WebVPN-Clash-Linux-x86_64.tar.gz`，解压后运行：
  ```bash
  tar -xzf HFUT-WebVPN-Clash-Linux-x86_64.tar.gz
  ./HFUT-WebVPN-Clash/HFUT-WebVPN-Clash
  ```
* 如无桌面环境可直接使用仓库中的 `cli.py`（见下文）。

---

## 3 步快速使用

1. **登录获取 Cookie**：打开软件，输入合工大学号与统一身份认证（CAS）密码，点击 **「登录并生成 FlClash 链接」**，自动识别验证码并打开交互式控制台（`http://127.0.0.1:8790/`）。
2. **（推荐）融合现有梯子订阅**：在桌面端或控制台「融合原机场订阅」输入框粘贴你原有的机场 Clash URL 并点 **「应用融合」**。
3. **一键导入 FlClash（访问 `172.31.*` 请开启 TUN）**：
   * 点击 **「一键导入 FlClash」**，并在 FlClash 左侧选择导入后的配置，出站模式选择 **「规则 (Rule)」**，并开启 **TUN 虚拟网卡**（因为 macOS/Windows 系统代理默认把 `172.31.*` 列入绕过清单）。
   * 若需要接入 AI 客户端（Antigravity / Cherry Studio / OpenClaw 等），直接将模型接口 Base URL 填为 `http://127.0.0.1:8790/v1`（无需开启 FlClash TUN 也能直接穿透到 `172.31.243.207/v1`）。

---

## 命令行 / AI Agent 部署指南

```bash
git clone https://github.com/xiaozhangwangxue/hfut-webvpn-clash.git
cd hfut-webvpn-clash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. 登录并保存加密凭据与 Cookie
python cli.py login

# 2. (可选) 信任本地 HTTPS Root CA
python cli.py trust-ca

# 3. 启动网关与 Clash 订阅服务 (默认 127.0.0.1:8790；如需局域网共享请传 --host 0.0.0.0)
python cli.py serve

# 4. 查看可导入的 FlClash / Clash / PAC / AI 接口链接
python cli.py links
```

### AI Agent 安全部署指南（给 Codex / DSH / Claude Code 等必读）

> 为避免出现“强装依赖破坏环境 / 停旧起新导致断连 / 配置守卫与客户端内存对抗 / 发截图报 400”等常见问题，AI Agent 部署时请严格遵循以下步骤：

1. **Windows 优先直接用成品**：引导用户安装 `HFUT-WebVPN-Clash-Setup-x64.exe`（或绿色版 `.zip`），**不要**在用户的 **Python 3.15+** 环境里强行 `pip install` 源码（`onnxruntime` 当前仅支持 Python **3.11–3.14**）。无头源码部署前先确认 `python --version` 在 `3.11–3.14` 范围内。
2. **沙箱环境用 `HFUT_DATA_DIR`**：若沙箱禁止写入 `%LOCALAPPDATA%`，请设置环境变量 `HFUT_DATA_DIR=<可写目录>`（**不要**篡改系统 `LOCALAPPDATA`）。
3. **只监听本机时显式传 `--host 127.0.0.1`**：`cli.py serve --host 127.0.0.1` 会强制关闭局域网监听与令牌校验。
4. **先验通再改配置，严禁写“配置守卫”脚本**：
   - 修改任何 AI 客户端 `baseURL` 前，**必须先**确认 `GET http://127.0.0.1:8790/health`、`GET /v1/models` 和一次 `POST /v1/chat/completions`（`stream: true`）全部返回 HTTP 200；
   - 重启/切换守护进程时，不要让客户端长时间指向空端口；
   - 若 DeepSeek Harness（DSH）正在运行，修改 `~/.dsh/profiles/desktop/cordis.patch.yml` 后**请提醒用户重启 DSH**（防止内存里的旧地址回写磁盘），**严禁**私自安装每 5 秒强改配置的 watchdog 守卫脚本。
5. **校内纯文本模型与协议选择**：
   - 若发截图时报 `400 messages.content.type 参数非法，取值范围 ["text"]`，确保客户端模型配置中 `input` 为 `["text"]`（不要标 `image`；本项目 `configure-clients` 已默认写入 `["text"]`）；
   - 客户端协议务必选 **OpenAI Chat Completions**（`/v1/chat/completions` 已内置 WebVPN 非流式拉取 + `: keepalive` 心跳 + 标准 SSE 桥接，规避 `malformed server-sent event JSON`；`/v1/responses` 流仍会被 WebVPN 截断）。

端到端验证命令：

```bash
curl -sS http://127.0.0.1:8790/health
curl -sS http://127.0.0.1:8790/sub/clash.yaml | head -n 40
curl -sS http://127.0.0.1:8790/v1/models -H "Authorization: Bearer <你的校内AI平台API Key>"
```

---

## 仓库结构

```text
.
├── app.py               # Windows / macOS / Linux 跨平台桌面 GUI、机场融合、证书与 08:00 自动续期
├── bridge_server.py     # 单端口异步多协议网关（HTTP / CONNECT TLS MITM / SOCKS5 / WS / AI 反代 / 订阅合并）
├── wrdvpn_cipher.py     # 纯 Python AES-128-ECB/CFB、WebVPN URL 加解密与 HTML/JS/CSS 反向剥离
├── cert_manager.py      # 本地 Root CA 生成、动态 SAN 叶证书签发与系统信任管理
├── clash_profiles.py    # Clash YAML / 机场订阅合并 / Proxy Provider / FlClash 覆写 JS / PAC 生成器
├── auth_helper.py       # 纯 HTTP CAS 登录、ONNX 验证码识别、物理网卡绑定、本机加密存储、三平台自启
├── cli.py               # 无头跨平台命令行入口
├── console.html         # 交互式 Web 控制台（融合订阅、AI /v1 直连、二维码、实时穿网日志与测速）
├── build_windows.spec   # PyInstaller Windows x64 打包配置
├── installer.iss        # Inno Setup Windows 安装向导脚本
├── build_macos.spec     # PyInstaller macOS .app 打包配置
├── build_linux.spec     # PyInstaller Linux x86_64 打包配置
├── tests/               # 单元测试与端到端 Mock WebVPN 隧道测试
└── assets/              # 含合工大校徽的应用图标与内置 ONNX 识别模型
```

---

## 版本更新说明 (Changelog)

### v1.0.5 (2026-12-27)
* **修复 Windows 登录报 `WinError 1231`（不能访问网络位置）**：`get_lan_ip()` 补齐 Windows 默认路由探测分支，新增 `iphlpapi.GetIpAddrTable` 精确匹配同一网卡的 `if_index` 与 IPv4 地址（避免与 WSL/VMware/Hyper-V 虚拟网卡错配绑定）；物理网卡绑定直连失败时自动回退系统默认路由重试。
* **新增 Windows 标准安装向导（`HFUT-WebVPN-Clash-Setup-x64.exe`）**：新增 `installer.iss` 并接入 GitHub Actions，保留绿色便携 `.zip` 的同时产出免管理员安装包（程序与数据目录分离，覆盖升级不丢配置）。
* **新增 `/chat/completions` SSE 流式桥接与心跳**：对走 WebVPN 的 `stream: true` 请求自动转为上游非流式拉取 + 2 秒 `: keepalive` 心跳 + 标准 SSE 事件合成，规避校内 WebVPN 截断 SSE 导致的 `malformed server-sent event JSON`。
* **新增 `HFUT_DATA_DIR` 环境变量支持与 CLI `--host` 修复**：沙箱/便携部署无需篡改 `LOCALAPPDATA`；`cli.py serve --host 127.0.0.1` 现在会强制关闭 `allow_lan` 并输出本机回环地址。
* **修复 DSH 模型 `input` 能力声明 & 补充 AI Agent 安全部署指南**：`configure-clients` 写入 DeepSeek Harness 时显式声明 `input: ["text"]`（避免发截图触发 400），并补充 Windows 优先成品、Python 3.11–3.14 限制、先验通再改配置与禁止强装配置守卫等指引。

### v1.0.4 (2026-12-26)
* **修复 WebVPN `HTTP 302` 死循环 Bug**：显式为 `aiohttp.ClientSession` 启用 `DummyCookieJar()`，防止 302 响应下发的失效 `wengine_vpn_ticket` 污染连接池；转发时剥离客户端旧票据，并在 `/api/probe` 遇 302 时自动单飞刷新重试。
* **彻底修复 macOS 客户端按钮点击无响应**：macOS 端升级使用 Python 3.14 + Tcl/Tk `9.0.5` 构建（解决 Tcl/Tk `8.6.12` 在新版 macOS 上吞掉按钮点击事件的问题），主界面按钮改为双排等宽防挤压布局，并为 Root CA 叶证书补全 `SKI/AKI` X509 扩展以兼容严格 TLS 校验。
* **新增 7 款 AI 客户端一键配置与备份恢复**：桌面弹窗、Web 控制台与 `cli.py`（`configure-clients` / `restore-clients`）均支持输入 API Key 后一键写入并自动快照备份 **Codex / Claude Code / DeepSeek Harness / ZCode / WorkBuddy / Antigravity (obsidian-prism) / Cherry Studio** 配置，随时一键还原原文件。

---

## 安全与声明

* 本工具仅用于在本地电脑为合法拥有合工大统一身份认证账号的师生提供便携校园网代理接入，不收集、不上传任何学号、密码、Cookie、机场链接或流量数据；凭据使用本机硬件标识密钥流加密（macOS/Linux）或 DPAPI（Windows）保存于本地用户目录。详见 [SECURITY.md](SECURITY.md)。
* 图标中合肥工业大学校徽标识仅用于标注适用院校，校徽版权归合肥工业大学所有。本项目代码采用 [MIT License](LICENSE) 开源。
