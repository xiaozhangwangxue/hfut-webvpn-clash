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
* **标准安装包（推荐）**：下载 `HFUT-WebVPN-Clash-Setup-x64.exe`，双击安装到 `%LOCALAPPDATA%\Programs\HFUT-WebVPN-Clash`（免管理员权限，可选创建桌面快捷方式与开机自启；覆盖升级不丢失 `%LOCALAPPDATA%\HFUT-WebVPN-Clash` 中的配置与登录态）。
* **绿色便携版**：下载 `HFUT-WebVPN-Clash-Windows-x64.zip`，解压后双击运行 `HFUT-WebVPN-Clash.exe`（支持最小化到系统托盘及开机自启）。
* 如首次弹出 Windows SmartScreen「已保护你的电脑」（安装包无商业代码签名证书），点击**「更多信息」→「仍要运行」**即可。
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

### 给普通用户的复制指令（直接发给 Codex / DSH / Claude Code / Antigravity）

> 请阅读 `https://github.com/xiaozhangwangxue/hfut-webvpn-clash` 的 README「AI Agent 安全部署 Playbook」，按我的系统协助部署最新 Release（不要停留在旧版本链接）。Windows 优先引导我安装 `HFUT-WebVPN-Clash-Setup-x64.exe`；若必须用命令行无头运行，请先检查 Python 版本（需 `3.11–3.14`）并用 `HFUT_DATA_DIR` 隔离数据目录。**先启动网关并验证 `/health`、`/v1/models` 和一次完整的 `stream: true` 对话全部通过，再经我确认修改客户端配置；严禁部署任何自动覆写客户端配置的守护/守卫脚本。**

### 命令行快速参考

```bash
git clone https://github.com/xiaozhangwangxue/hfut-webvpn-clash.git
cd hfut-webvpn-clash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. 登录并保存加密凭据与 Cookie（可用 HFUT_DATA_DIR 自定义数据目录）
python cli.py login

# 2. (可选) 信任本地 HTTPS Root CA
python cli.py trust-ca

# 3. 启动网关与 Clash 订阅服务 (默认 127.0.0.1:8790；如需局域网共享请传 --host 0.0.0.0)
python cli.py serve

# 4. 查看可导入的 FlClash / Clash / PAC / AI 接口链接
python cli.py links
```

### AI Agent 安全部署 Playbook（脱敏实战避坑清单）

> 以下规则提炼自真实 Windows / DSH 部署排障经验，旨在彻底避免“依赖装坏环境 / 沙箱权限死锁 / 停旧起新断网 / 守卫脚本覆写用户配置 / 误发图片报 400”等事故。

1. **下载最新 Release（优先成品，兼容校园网下载）**
   - 始终查 `releases/latest` 获取最新版本（**不要**死守用户粘贴的旧版 tag 链接）。
   - Windows 普通用户**优先引导下载安装 `HFUT-WebVPN-Clash-Setup-x64.exe`**（或绿色版 `.zip`），避免为无 GUI 脚本折腾 Python 环境。
   - 若直连 `github.com` 下载 Release 资产超时，可改走 GitHub API 资产接口（请求头带 `Accept: application/octet-stream`），并在下载后用返回的 `digest`（或 `SHA256SUMS.txt`）核对 SHA256。
2. **源码 / 无头 CLI 环境检查（Python 3.15+ 避坑）**
   - 当前 `onnxruntime` **最高仅支持 Python 3.14**；运行前务必先查 `python --version`，必须在 **`3.11–3.14`** 范围内。**严禁**在 Python 3.15+ 环境下强行 `pip install -r requirements.txt`。
   - 若本机只有 Python 3.15+，可单独使用 Python 3.12 嵌入式包或独立虚拟环境（尽量使用与目标版本匹配的 Python 执行 `pip install`，**避免跨版本 `pip --target`**，否则 `typing_extensions` 等依赖可能被误判为已满足而漏装）。
   - 若 `files.pythonhosted.org` DNS 解析失败，可临时改用国内 PyPI 镜像（如清华 TUNA）。
   - Windows 受限沙箱下 `pip --target` 可能将临时目录的受限 ACL 权限带入目标包目录导致 `Access is denied`；遇到时改用常规用户目录/虚拟环境重装或直接改用官方 `Setup-x64.exe`。
3. **沙箱与数据目录隔离**
   - 若沙箱禁止写入系统 `%LOCALAPPDATA%`，请设置环境变量 **`HFUT_DATA_DIR=<可写目录>`**（如工作区内子目录），**不要**篡改系统 `LOCALAPPDATA`。
   - 仅本机调用时显式传 `cli.py serve --host 127.0.0.1`（`v1.0.5+` 会强制关闭 `allow_lan` 并输出 `http://127.0.0.1:8790/v1`）。
4. **严格的变更与回滚顺序（防止断连）**
   - **先启动并完整验收，再修改任何客户端配置**：依次验证 `GET /health`、`GET /v1/models`（读取完整响应体，不要只截前几百字节导致 JSON 误判）、`POST /v1/chat/completions`（`stream: false` 与 `stream: true`，确认所有 SSE `data:` 块均为合法 JSON 且以 `[DONE]` 结束）全部通过。
   - **禁止“先停旧服务、后起新服务”的危险空窗**：切换或重启代理进程时，若启动失败或被中断，**必须第一时间将客户端配置回滚至原可用地址**，绝不能让客户端指向无人监听的空端口。
   - **严禁部署“配置守卫 / 自动改写地址”的 watchdog 脚本**：如 DeepSeek Harness（DSH）等客户端会在运行中切换模型时用内存里的旧配置覆写磁盘上的 `cordis.patch.yml`。正确做法是改完后**提醒用户重启客户端一次**使内存状态刷新，绝不要写后台脚本每几秒强行把用户改回直连的地址又改回去。
5. **模型能力与协议声明**
   - 若使用 `cli.py configure-clients` 或手工写入 DSH / Codex 等客户端，务必选择 **OpenAI Chat Completions**（`openai-completions` / `wire_api = "chat"`）。校内平台的 `/v1/responses` 流同样会被 WebVPN 截断。
   - 校内部分模型仅支持纯文本，模型配置中请保持 **`input: ["text"]`**（不要标 `image`，否则发截图会触发 `400 messages.content.type`）。本项目 `v1.0.5+` 的 `configure-clients` 已默认写入 `["text"]`。
6. **验收边界说明与隐私脱敏**
   - **如实区分测试网络**：在校园网内测通 `127.0.0.1:8790` 只证明代理链和协议层正常，**不代表已实测脱离校园网**；务必提醒用户切换热点/校外网络后复测一次。
   - **凭据与排障包脱敏**：严禁将学号、密码、Cookie、API Key 写入代码库或日志；若用户需要打包环境发给他人排查，务必提醒剔除 `.cookie`、`config.json`、`~/.dsh/.credentials.yaml` 等私密文件。

### 常见问题排查（Troubleshooting）

| 现象 / 报错 | 常见原因 | 解决办法 |
| :--- | :--- | :--- |
| 登录报 `WinError 1231`（不能访问网络位置） | `v1.0.4` 及更早版本在 Windows 多网卡（WSL / VMware / Hyper-V 等）环境下错配绑定了物理网卡 | 升级到 **`v1.0.5+`**（已用 `GetIpAddrTable` 精确匹配网卡并支持失败自动回退默认路由）；若仍报错请检查本机是否断网或开启异常代理 |
| 客户端报 `Connection error`（校内也用不了） | 客户端 `baseURL` 仍指向 `127.0.0.1:8790/v1`，但本地网关未运行或已退出 | 启动网关确认 `/health` 返回 200；或暂时将客户端地址改回校内直连 |
| 发截图报 `400 messages.content.type 参数非法，取值范围 ["text"]` | 纯文本模型被配置为支持图片输入（`input: [text, image]`） | 在客户端配置中去掉 `image`，仅保留 `["text"]`（`v1.0.5+` 一键配置已自动处理） |
| 报 `malformed server-sent event JSON` | 校内 WebVPN 截断了长 SSE 流，或客户端误用了 `/v1/responses` 协议 | 升级到 **`v1.0.5+`**（已内置 `/chat/completions` 非流式拉取 + `: keepalive` + 标准 SSE 桥接），并确保客户端协议选 `openai-completions` |
| 频繁跳 `HTTP 302` / 登录态失效 | 浏览器同时登录 WebVPN 可能顶掉旧票据；或使用了 `v1.0.3` 及更早版本 | 升级到 `v1.0.5+`，尽量避免在浏览器和网关间频繁重复登录同一账号 |
| 改回校内直连后过几秒又被改回 `127.0.0.1` | 曾由 AI 或脚本安装过后台“配置守卫 / watchdog” | 结束后台守护进程、移除相关自启项并确认无脚本监控配置文件 |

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

### v1.0.6 (2026-12-27)
* **彻底修复 Windows 端每 5 秒闪黑框 cmd 窗口**：Web 控制台每 5 秒轮询状态触发 `cert_manager.is_ca_trusted()` 调用 `certutil.exe` 且未传 `CREATE_NO_WINDOW`。现已优先改用 Windows 原生 `ssl.enum_certificates("ROOT")` 内存检测（零子进程、零弹窗），并将缓存 TTL 提至 30 秒，同时为所有 `certutil` 回退与安装调用加上 `CREATE_NO_WINDOW` + `SW_HIDE`。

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
