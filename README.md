<div align="center">
  <img src="assets/app.png" width="112" height="112" alt="HFUT WebVPN Clash Logo" />
  <h1>HFUT WebVPN Clash · 合工大校园内网直连助手</h1>
  <p><strong>自动获取 WebVPN Cookie，生成可直接导入 FlClash / Clash Meta / Shadowrocket 的校园网直连订阅链接</strong></p>
  <p>
    <a href="README.md">简体中文</a> · <a href="README_EN.md">English</a> ·
    <a href="https://github.com/xiaozhangwangxue/hfut-webvpn-clash/releases">下载 macOS 版本</a> ·
    <a href="https://github.com/xiaozhangwangxue/hfut-webvpn-clash/issues">反馈问题</a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Platform-macOS%20(Apple%20Silicon)%20%7C%20CLI%20Cross--Platform-2563EB?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Client-FlClash%20%7C%20Clash%20Meta%20%7C%20Shadowrocket-10B981?style=flat-square" alt="Client" />
    <img src="https://img.shields.io/badge/Python-3.11%2B-0EA5E9?style=flat-square" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/License-MIT-6366F1?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## 核心解决什么问题？

平时在宿舍以外或外网访问合工大校内系统（`jxglstu.hfut.edu.cn`、`one.hfut.edu.cn`、`172.31.*`、知网 / IEEE 文献库等），直接打开校内地址会连接超时；用 WebVPN 浏览器每次都要输验证码、还要忍受 `/http/777264...` 套娃域名和局部 JS 重写问题。

**HFUT WebVPN Clash** 把 WebVPN 登录态转换成 **标准 Clash / FlClash 可订阅的本地校园网网关**（单端口默认 `8790`）：

* **纯协议自动获取并续期 Cookie**：复用轻量化 13MB ONNX 图形验证码识别模型（零 Playwright、零浏览器依赖），支持每日凌晨 `03:00` 自动保活与代理 `302` 过期无感重试。
* **一键生成多种可导入链接**：
  * **FlClash 一键唤起深链**（`flclash://install-config?url=...`）与 **Clash / Mihomo 订阅链接**（`http://127.0.0.1:8790/sub/clash.yaml`）
  * **与现有机场共存**：内置 **FlClash 全局覆写 Script** 与 **Proxy Provider 链接**，保留原有科学上网节点同时自动让校内域名/IP 走校园通道
  * **扫码给手机/其他设备用**：默认开启「允许局域网设备导入 (`0.0.0.0`)」，自动生成包含本机局域网 IP 与随机 Token 的二维码与分享链接
* **单端口全协议透明穿透**：同时监听 **HTTP Proxy**、**HTTP CONNECT（自动识别 TUN 模式下 80 端口明文 HTTP 与 443 端口 TLS）**、**SOCKS5** 与 **WebSocket**，自动将请求加密转换为 `webvpn.hfut.edu.cn` 路径，并反向剥离 WebVPN `Location`、`Set-Cookie` 与页面内嵌脚本。
* **原生直连校内 HTTPS 站点**：内置本地 Root CA（`HFUT WebVPN Clash Root CA`），在客户端一键授权信任即可让 Chrome / Safari / `curl` 无警告打开 `https://one.hfut.edu.cn`、`https://ehall.hfut.edu.cn` 等 HTTPS 校园服务（`http://` 校内站点无需安装证书即可直接使用）。

> **协议能力边界说明**：WebVPN 网关本身仅代理 HTTP / HTTPS / WebSocket 流量，无法穿透 SSH（22）、RDP（3389）等非 HTTP 原生 TCP/UDP 协议（此类协议仍需校园 EasyConnect VPN）。

---

## macOS 安装与使用（3 步直连校园内网）

### 第一步：下载安装
前往 [**Releases**](https://github.com/xiaozhangwangxue/hfut-webvpn-clash/releases) 下载 `HFUT-WebVPN-Clash-macOS-arm64.dmg`，打开后将 `HFUT-WebVPN-Clash.app` 拖入「应用程序」文件夹。

> 若首次打开提示“无法验证开发者”，在终端执行一次即可解除隔离提示：
> ```bash
> xattr -cr /Applications/HFUT-WebVPN-Clash.app
> ```

### 第二步：登录获取 Cookie 并信任证书
1. 打开 **HFUT WebVPN Clash**，输入合工大学号与统一身份认证（CAS）密码。
2. 点击 **「登录并生成 FlClash 链接」**，自动识别验证码并登录成功后，会自动在浏览器打开交互式控制台（`http://127.0.0.1:8790/`）。
3. 如需访问 `https://one.hfut.edu.cn` 等校内 HTTPS 站点，点击界面右下 **「一键信任根证书 (支持 HTTPS)」** 并授权写入系统钥匙串即可。

### 第三步：导入到 FlClash

* **方式 A：独立配置一键导入（最简单）**
  * 点击桌面端 **「一键导入 FlClash」**（或在控制台点击按钮），会自动通过 `flclash://install-config?...` 唤起 FlClash 并写入「HFUT校园内网」配置。
  * 开启 FlClash 的 **系统代理** 或 **TUN 虚拟网卡模式**，即可直接访问 `http://jxglstu.hfut.edu.cn`、`https://one.hfut.edu.cn`、`http://172.31.243.207`、知网、IEEE 等。
* **方式 B：与现有机场共存（推荐给日常挂梯子的同学）**
  * 点击桌面端 **「复制共存覆写脚本」**（或控制台切换到「与现有机场共存」）。
  * 在 FlClash 的 **覆写 / Script** 中粘贴启用，即可保留原有全部机场节点，仅将 `*.hfut.edu.cn`、`172.31.0.0/16`、`210.45.240.0/20`、`121.251.16.0/20`、`222.195.0.0/18` 与学术文献库分流到本地 WebVPN 网关。

---

## 命令行 / AI Agent 部署指南

无桌面环境或开发者可直接使用 `cli.py`：

```bash
git clone https://github.com/xiaozhangwangxue/hfut-webvpn-clash.git
cd hfut-webvpn-clash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. 登录并保存加密凭据与 Cookie
python cli.py login

# 2. (可选) 信任本地 HTTPS Root CA
python cli.py trust-ca

# 3. 启动网关与 Clash 订阅服务 (默认 127.0.0.1:8790)
python cli.py serve

# 4. 查看可导入的 FlClash / Clash / PAC / Proxy 链接
python cli.py links
```

端到端验证命令：

```bash
# 检查本地服务、Cookie 与 CA 信任状态
curl -sS http://127.0.0.1:8790/health

# 检查生成的 FlClash 订阅 YAML
curl -sS http://127.0.0.1:8790/sub/clash.yaml | head -n 40
```

---

## 仓库结构

```text
.
├── app.py               # macOS / 跨平台桌面主界面、一键导入 FlClash、根证书管理、定时保活
├── bridge_server.py     # 单端口异步多协议网关（HTTP / CONNECT TLS MITM / SOCKS5 / WS）与订阅服务器
├── wrdvpn_cipher.py     # 纯 Python AES-128-ECB/CFB、WebVPN URL 加解密与 HTML/Location/Cookie 重写
├── cert_manager.py      # 本地 Root CA 生成、动态 SAN 叶证书签发与系统钥匙串信任助手
├── clash_profiles.py    # Clash YAML / Proxy Provider / FlClash 共存覆写 JS / PAC 生成器
├── auth_helper.py       # 纯 HTTP CAS 登录、ONNX 验证码识别、本机加密存储、LaunchAgent 自启
├── cli.py               # 无头跨平台命令行入口
├── console.html         # 交互式 Web 控制台（二维码、覆写脚本复制、实时穿网日志与测速）
├── build_macos.spec     # PyInstaller macOS .app 打包配置
├── tests/               # 单元测试与端到端 Mock WebVPN 隧道测试
└── assets/              # 含合工大校徽的应用图标与内置 ONNX 识别模型
```

---

## 从源码测试与构建 macOS `.app` / `.dmg`

```bash
pip install -r requirements.txt
python3 -m unittest discover -s tests -v
pyinstaller --noconfirm build_macos.spec
codesign --force --deep --sign - dist/HFUT-WebVPN-Clash.app
./dist/HFUT-WebVPN-Clash.app/Contents/MacOS/HFUT-WebVPN-Clash --smoke-test
```

---

## 安全与声明

* 本工具仅用于在本地电脑为合法拥有合工大统一身份认证账号的师生提供便携校园网代理接入，不收集、不上传任何学号、密码、Cookie 或流量数据；凭据使用本机硬件标识密钥流加密（macOS/Linux）或 DPAPI（Windows）保存于本地用户目录。详见 [SECURITY.md](SECURITY.md)。
* 图标中合肥工业大学校徽标识仅用于标注适用院校，校徽版权归合肥工业大学所有。本项目代码采用 [MIT License](LICENSE) 开源。
