#!/usr/bin/env python3
"""
跨平台命令行入口（适用于 macOS / Linux / Windows 无 GUI 服务器或 AI Agent 部署）：
不依赖 tkinter / pystray，直接复用 auth_helper / cert_manager / bridge_server。

用法：
  python cli.py login                # 登录 WebVPN 并保存加密凭据与 Cookie
  python cli.py refresh              # 使用已保存凭据刷新 Cookie
  python cli.py links                # 输出 FlClash / Clash / Proxy Provider / 共存覆写脚本链接
  python cli.py trust-ca             # 安装并信任本地 HTTPS Root CA（macOS/Windows）
  python cli.py serve                # 启动校园网统一代理与订阅服务（默认 127.0.0.1:8790）
  python cli.py status               # 查看当前凭据、Cookie 与根证书信任状态
"""

import argparse
import asyncio
import datetime
import getpass
import json
import os
import secrets
import socket
import sys
import time
from pathlib import Path

from auth_helper import (
    fetch_webvpn_cookie,
    get_data_dir,
    get_lan_ip,
    protect_secret,
    resolve_webvpn_ip,
    unprotect_secret,
)
from bridge_server import BridgeServer
from cert_manager import CertManager
from clash_profiles import build_import_links

DEFAULT_PORT = 8790


def resolve_serve_binding(host_arg: str, cfg: dict) -> tuple[str, bool]:
    """根据 --host 参数与配置决定实际监听地址和 allow_lan 开关。

    显式传 --host 127.0.0.1 / localhost / ::1 时必须强制关闭 allow_lan，
    避免配置文件里保存的 allow_lan=True 导致仍对外暴露或打印局域网地址。
    """
    explicit = (host_arg or "").strip()
    if explicit:
        return explicit, explicit == "0.0.0.0"
    allow_lan = bool(cfg.get("allow_lan", False))
    return ("0.0.0.0" if allow_lan else "127.0.0.1"), allow_lan


class CliStore:
    def __init__(self) -> None:
        self.data_dir = get_data_dir()
        self.config_file = self.data_dir / "config.json"
        self.cookie_file = self.data_dir / ".cookie"
        self.certs_dir = self.data_dir / "certs"

    def load_config(self) -> dict:
        if self.config_file.exists():
            try:
                return json.loads(self.config_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {
            "username": "",
            "password_enc": "",
            "port": DEFAULT_PORT,
            "allow_lan": False,
            "include_academic": True,
            "auto_refresh": True,
            "auth_token": "",
            "last_refresh_ts": 0,
            "last_refresh_date": "",
        }

    def save_config(self, cfg: dict) -> None:
        self.config_file.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(self.config_file, 0o600)

    def read_cookie(self) -> str:
        if self.cookie_file.exists():
            return self.cookie_file.read_text(encoding="utf-8").strip()
        return ""

    def write_cookie(self, cookie: str) -> None:
        self.cookie_file.write_text(cookie, encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(self.cookie_file, 0o600)


def cmd_login(args: argparse.Namespace, store: CliStore) -> int:
    cfg = store.load_config()
    username = (args.username or os.environ.get("HFUT_USERNAME") or cfg.get("username") or "").strip()
    password = args.password or os.environ.get("HFUT_PASSWORD") or ""

    if not username:
        username = input("请输入合工大学号: ").strip()
    if not password:
        saved = unprotect_secret(cfg.get("password_enc", ""))
        password = saved if (saved and not args.prompt) else getpass.getpass("请输入 CAS 密码: ")

    if not username or not password:
        print("学号和密码不能为空。", file=sys.stderr)
        return 1

    cookie = fetch_webvpn_cookie(username, password, headed=args.headed, max_attempts=5)
    store.write_cookie(cookie)
    cfg["username"] = username
    cfg["password_enc"] = protect_secret(password)
    cfg["last_refresh_ts"] = time.time()
    cfg["last_refresh_date"] = datetime.date.today().isoformat()
    store.save_config(cfg)
    print(f"登录成功，Cookie 已保存至: {store.cookie_file}")
    return 0


def cmd_refresh(args: argparse.Namespace, store: CliStore) -> int:
    cfg = store.load_config()
    username = (os.environ.get("HFUT_USERNAME") or cfg.get("username") or "").strip()
    password = os.environ.get("HFUT_PASSWORD") or unprotect_secret(cfg.get("password_enc", ""))
    if not username or not password:
        print("未找到已保存凭据，请先执行 `python cli.py login`。", file=sys.stderr)
        return 1

    cookie = fetch_webvpn_cookie(username, password, headed=args.headed, max_attempts=5)
    store.write_cookie(cookie)
    cfg["last_refresh_ts"] = time.time()
    cfg["last_refresh_date"] = datetime.date.today().isoformat()
    store.save_config(cfg)
    print("Cookie 刷新成功。")
    return 0


def cmd_links(args: argparse.Namespace, store: CliStore) -> int:
    cfg = store.load_config()
    port = int(args.port or cfg.get("port", DEFAULT_PORT))
    use_lan = args.lan or cfg.get("allow_lan", True)
    include_academic = not args.no_academic and bool(cfg.get("include_academic", True))
    token = cfg.get("auth_token", "") if use_lan else ""
    links = build_import_links(
        host="127.0.0.1",
        port=port,
        include_academic=include_academic,
        token=token,
        lan_host=get_lan_ip() if use_lan else "",
    )
    print(json.dumps(links, ensure_ascii=False, indent=2))
    return 0


def cmd_trust_ca(store: CliStore) -> int:
    cm = CertManager(store.certs_dir)
    if cm.is_ca_trusted():
        print(f"本地 Root CA 已处于系统受信任状态: {cm.ca_cert_path}")
        return 0
    ok, msg = cm.install_ca_trust()
    print(msg)
    if not ok:
        print("可手动执行以下命令完成根证书信任:")
        print(" ", cm.install_command_hint())
        return 1
    return 0


async def _serve_async(args: argparse.Namespace, store: CliStore) -> None:
    cfg = store.load_config()
    host, allow_lan = resolve_serve_binding(args.host, cfg)
    port = int(args.port or cfg.get("port", DEFAULT_PORT))
    include_academic = not args.no_academic and bool(cfg.get("include_academic", True))
    auth_token = cfg.get("auth_token", "")
    if allow_lan and not auth_token:
        auth_token = secrets.token_urlsafe(12)
        cfg["auth_token"] = auth_token
        store.save_config(cfg)

    webvpn_ip = await asyncio.to_thread(resolve_webvpn_ip)
    console_path = Path(__file__).resolve().parent / "console.html"
    cm = CertManager(store.certs_dir)

    async def refresh_cb() -> str | None:
        c = store.load_config()
        u = (os.environ.get("HFUT_USERNAME") or c.get("username") or "").strip()
        p = os.environ.get("HFUT_PASSWORD") or unprotect_secret(c.get("password_enc", ""))
        if not u or not p:
            return None
        cookie = await asyncio.to_thread(fetch_webvpn_cookie, u, p, False, 5)
        store.write_cookie(cookie)
        c["last_refresh_ts"] = time.time()
        c["last_refresh_date"] = datetime.date.today().isoformat()
        store.save_config(c)
        return cookie

    server = BridgeServer(
        get_cookie=store.read_cookie,
        cert_manager=cm,
        refresh_cookie_cb=refresh_cb,
        console_html_path=console_path,
        webvpn_ip=webvpn_ip,
        include_academic=include_academic,
        allow_lan=allow_lan,
        auth_token=auth_token if allow_lan else "",
        lan_ip_cb=get_lan_ip,
        upstream_sub_url=cfg.get("upstream_sub_url", ""),
        ai_target_url=cfg.get("ai_target_url", "http://172.31.243.207"),
        data_dir=store.data_dir,
    )
    await server.start(host=host, port=port)

    links = build_import_links(
        host=get_lan_ip() if allow_lan else "127.0.0.1",
        port=port,
        include_academic=include_academic,
        token=auth_token if allow_lan else "",
    )
    print(f"FlClash / Clash 订阅链接: {links['sub_url']}", flush=True)
    print(f"FlClash 一键导入深链: {links['flclash_deeplink']}", flush=True)
    print(f"AI 本地直连接口: http://127.0.0.1:{port}/v1", flush=True)
    print(f"Web 控制台地址: {links['base_url']}/", flush=True)

    async def _daily_loop() -> None:
        while True:
            await asyncio.sleep(60)
            if args.no_auto_refresh:
                continue
            c = store.load_config()
            now = datetime.datetime.now()
            today = now.date().isoformat()
            last_ts = float(c.get("last_refresh_ts") or 0)
            if (now.hour == 8 and c.get("last_refresh_date") != today) or (last_ts > 0 and time.time() - last_ts >= 22 * 3600):
                try:
                    await refresh_cb()
                    print("[scheduler] 每日定时刷新 Cookie 成功。", flush=True)
                except Exception as e:
                    print(f"[scheduler] 定时刷新失败: {e}", flush=True)

    sched = asyncio.create_task(_daily_loop())
    try:
        await asyncio.Future()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        sched.cancel()
        await server.stop()


def cmd_status(store: CliStore) -> int:
    cfg = store.load_config()
    cm = CertManager(store.certs_dir)
    last_ts = float(cfg.get("last_refresh_ts") or 0)
    last_str = datetime.datetime.fromtimestamp(last_ts).isoformat(timespec="seconds") if last_ts else "never"
    info = {
        "data_dir": str(store.data_dir),
        "username_saved": bool(cfg.get("username")),
        "password_saved": bool(cfg.get("password_enc")),
        "has_cookie": bool(store.read_cookie()),
        "ca_cert_path": str(cm.ca_cert_path),
        "ca_trusted": cm.is_ca_trusted(),
        "port": int(cfg.get("port", DEFAULT_PORT)),
        "allow_lan": bool(cfg.get("allow_lan", False)),
        "last_refresh": last_str,
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="HFUT WebVPN Clash · 校园内网网关与订阅生成器 CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_login = sub.add_parser("login", help="登录 WebVPN 并保存加密凭据与 Cookie")
    p_login.add_argument("--username", default="", help="合工大学号（也可设环境变量 HFUT_USERNAME）")
    p_login.add_argument("--password", default="", help="CAS 密码（也可设环境变量 HFUT_PASSWORD）")
    p_login.add_argument("--prompt", action="store_true", help="强制交互输入密码")
    p_login.add_argument("--headed", action="store_true", help="打开浏览器手动登录")

    p_ref = sub.add_parser("refresh", help="使用已保存凭据刷新 Cookie")
    p_ref.add_argument("--headed", action="store_true", help="打开浏览器手动登录")

    p_links = sub.add_parser("links", help="生成 FlClash / Clash 导入链接")
    p_links.add_argument("--port", type=int, default=0, help="代理与订阅端口")
    p_links.add_argument("--lan", action="store_true", help="使用当前局域网 IP 生成链接")
    p_links.add_argument("--no-academic", action="store_true", help="不包含学术文献库规则")

    sub.add_parser("trust-ca", help="安装并信任本地 Root CA 证书（用于校内 HTTPS 网站）")

    p_serve = sub.add_parser("serve", help="启动本地校园网网关与订阅服务器")
    p_serve.add_argument("--host", default="", help="监听地址（默认 127.0.0.1，如需局域网共享请传 0.0.0.0）")
    p_serve.add_argument("--port", type=int, default=0, help=f"监听端口（默认 {DEFAULT_PORT}）")
    p_serve.add_argument("--no-auto-refresh", action="store_true", help="禁用后台定时刷新 Cookie")
    p_serve.add_argument("--no-academic", action="store_true", help="默认订阅不包含学术文献库")

    sub.add_parser("status", help="查看当前凭据、Cookie 与根证书状态")

    p_cfg = sub.add_parser("configure-clients", help="一键配置 7 款 AI 客户端（修改前自动备份）")
    p_cfg.add_argument("--api-key", required=True, help="校园 AI 平台 API Key (sk-...)")
    p_cfg.add_argument("--base-url", default="", help="接入地址（默认 http://127.0.0.1:<port>/v1）")
    p_cfg.add_argument("--model", default="DeepSeek-V4.1-Flash", help="默认模型名")
    p_cfg.add_argument("--clients", nargs="*", default=None, help="指定客户端 ID 列表，留空则配置全部 7 款")
    p_cfg.add_argument("--launch", action="store_true", help="同时尝试唤起 Cherry Studio 深链")

    p_rst = sub.add_parser("restore-clients", help="一键恢复被修改的 AI 客户端原始配置")
    p_rst.add_argument("--clients", nargs="*", default=None, help="指定要恢复的客户端 ID 列表，留空则恢复所有已备份项")

    args = parser.parse_args()
    store = CliStore()

    if args.command == "login":
        raise SystemExit(cmd_login(args, store))
    if args.command == "refresh":
        return_code = cmd_refresh(args, store)
        raise SystemExit(return_code)
    if args.command == "links":
        raise SystemExit(cmd_links(args, store))
    if args.command == "trust-ca":
        raise SystemExit(cmd_trust_ca(store))
    if args.command == "serve":
        try:
            asyncio.run(_serve_async(args, store))
        except KeyboardInterrupt:
            pass
        return
    if args.command == "status":
        raise SystemExit(cmd_status(store))
    if args.command == "configure-clients":
        from client_configurator import ClientConfigurator

        cfg = store.load_config()
        port = int(cfg.get("port", DEFAULT_PORT))
        base = args.base_url.strip() or f"http://127.0.0.1:{port}/v1"
        res = ClientConfigurator(store.data_dir / "client_backups").configure_clients(
            api_key=args.api_key,
            base_url=base,
            client_ids=args.clients,
            default_model=args.model,
            launch_external=args.launch,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        raise SystemExit(0 if res.get("ok") else 1)
    if args.command == "restore-clients":
        from client_configurator import ClientConfigurator

        res = ClientConfigurator(store.data_dir / "client_backups").restore_clients(client_ids=args.clients)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        raise SystemExit(0)


if __name__ == "__main__":
    main()
