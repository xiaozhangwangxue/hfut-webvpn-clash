#!/usr/bin/env python3
"""
HFUT WebVPN Clash · 合工大校园内网直连桌面端（macOS 首发，跨平台架构）
功能：
1. 输入学号密码自动识别验证码登录合工大 CAS，获取并定时自动续期 WebVPN Cookie
2. 在本机启动统一校园网协议网关（HTTP / HTTPS MITM / SOCKS5 / WebSocket）与 Clash 订阅服务
3. 自动生成可直接导入 FlClash / Clash Verge / Shadowrocket 的订阅链接与一键导入深链
4. 支持一键安装并信任本地 HTTPS Root CA、支持生成与现有机场共存的 FlClash 全局覆写脚本
"""

import argparse
import asyncio
import datetime
import json
import os
import secrets
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, scrolledtext, simpledialog, ttk

from auth_helper import (
    COOKIE_NAME,
    SERVICE_URL,
    fetch_webvpn_cookie,
    get_data_dir,
    get_lan_ip,
    is_autostart_enabled,
    protect_secret,
    resolve_webvpn_ip,
    set_autostart,
    unprotect_secret,
)
from bridge_server import BridgeServer
from cert_manager import CertManager
from clash_profiles import build_flclash_override_js, build_import_links

APP_TITLE = "HFUT WebVPN Clash · 校园内网助手"
DEFAULT_PORT = 8790


def get_resource_path(rel_path: str) -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / rel_path
    return Path(__file__).resolve().parent / rel_path


class HFUTClashBridgeApp:
    def __init__(self, start_minimized: bool = False) -> None:
        self.data_dir = get_data_dir()
        self.config_file = self.data_dir / "config.json"
        self.cookie_file = self.data_dir / ".cookie"
        self.certs_dir = self.data_dir / "certs"
        self.console_html = get_resource_path("console.html")

        self._need_cookie_upgrade = False
        self.config = self._load_config()
        self.cert_manager = CertManager(self.certs_dir)
        self._cookie_lock = threading.Lock()
        self._refresh_busy = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: BridgeServer | None = None
        self._server_thread: threading.Thread | None = None
        self._tray_icon = None
        self._stop_event = threading.Event()
        self._console_opened_this_session = False
        self._last_auto_attempt_ts = 0.0
        self._session_api_key = ""

        if sys.platform == "win32":
            try:
                import ctypes

                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except Exception:
                pass

        self.root = tk.Tk()
        self.root.title(APP_TITLE)
        self.root.geometry("760x820")
        self.root.minsize(700, 720)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close_window)
        self._apply_window_icon()
        self._setup_macos_integration()

        self._build_ui()
        # 后台预热局域网 IP，避免主线程首帧卡顿
        threading.Thread(target=get_lan_ip, daemon=True).start()
        self._start_bridge_loop()
        self._start_scheduler()
        self._init_tray()
        self._refresh_ca_label()

        if start_minimized:
            self.root.after(100, self._hide_to_tray)

        if self.config.get("username") and self.config.get("password_enc"):
            last_ts = float(self.config.get("last_refresh_ts") or 0)
            if not self._read_cookie() or self._need_cookie_upgrade or (time.time() - last_ts > 18 * 3600):
                self.root.after(800, lambda: self.trigger_login_async(open_console=False))

    def _load_config(self) -> dict:
        if self.config_file.exists():
            try:
                cfg = json.loads(self.config_file.read_text(encoding="utf-8"))
                changed = False
                if cfg.get("config_ver", 1) < 2:
                    cfg["allow_lan"] = True
                    changed = True
                if cfg.get("config_ver", 1) < 3:
                    cfg["config_ver"] = 3
                    self._need_cookie_upgrade = True
                    changed = True
                if "upstream_sub_url" not in cfg:
                    cfg["upstream_sub_url"] = ""
                    changed = True
                if "ai_target_url" not in cfg:
                    cfg["ai_target_url"] = "http://172.31.243.207"
                    changed = True
                if not cfg.get("auth_token"):
                    cfg["auth_token"] = secrets.token_urlsafe(12)
                    changed = True
                if changed:
                    self.config_file.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
                return cfg
            except Exception:
                pass
        return {
            "username": "",
            "password_enc": "",
            "port": DEFAULT_PORT,
            "allow_lan": True,
            "config_ver": 3,
            "include_academic": True,
            "auto_refresh": True,
            "upstream_sub_url": "",
            "ai_target_url": "http://172.31.243.207",
            "auth_token": secrets.token_urlsafe(12),
            "last_refresh_ts": 0,
            "last_refresh_date": "",
        }

    def _save_config(self) -> None:
        self.config_file.write_text(json.dumps(self.config, ensure_ascii=False, indent=2), encoding="utf-8")
        if sys.platform != "win32":
            try:
                os.chmod(self.config_file, 0o600)
            except Exception:
                pass

    def _read_cookie(self) -> str:
        with self._cookie_lock:
            if self.cookie_file.exists():
                return self.cookie_file.read_text(encoding="utf-8").strip()
            return ""

    def _write_cookie(self, cookie_val: str) -> None:
        with self._cookie_lock:
            self.cookie_file.write_text(cookie_val, encoding="utf-8")
            if sys.platform != "win32":
                try:
                    os.chmod(self.cookie_file, 0o600)
                except Exception:
                    pass

    def _bind_responsive_entry(self, entry: ttk.Entry, readonly_select: bool = False) -> None:
        """确保跨平台窗口回焦与第一次点击即立刻响应光标和全选快捷键。"""

        def _on_click(_event):
            if self.root.focus_displayof() is None:
                self.root.focus_force()
            entry.focus_set()
            if readonly_select:
                self.root.after(10, lambda: entry.selection_range(0, tk.END))

        def _select_all(_event):
            entry.selection_range(0, tk.END)
            entry.icursor(tk.END)
            return "break"

        entry.bind("<Button-1>", _on_click, add="+")
        entry.bind("<Command-a>", _select_all)
        entry.bind("<Control-a>", _select_all)

    def _flash_button(self, btn: ttk.Button | None, flash_text: str = "✅ 已复制") -> None:
        if btn is None:
            return
        if not hasattr(self, "_btn_orig_texts"):
            self._btn_orig_texts: dict[int, str] = {}
            self._btn_timers: dict[int, str] = {}
        key = id(btn)
        if key not in self._btn_orig_texts:
            self._btn_orig_texts[key] = str(btn.cget("text"))
        orig = self._btn_orig_texts[key]
        prev_after = self._btn_timers.get(key)
        if prev_after:
            try:
                self.root.after_cancel(prev_after)
            except Exception:
                pass
        btn.configure(text=flash_text)

        def _restore():
            self._btn_timers.pop(key, None)
            try:
                btn.configure(text=orig)
            except Exception:
                pass

        self._btn_timers[key] = self.root.after(1500, _restore)

    def _open_url_async(self, url: str) -> None:
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()

    def _build_ui(self) -> None:
        style = ttk.Style()
        try:
            if sys.platform == "win32":
                style.theme_use("vista")
            elif sys.platform == "darwin":
                style.theme_use("aqua")
            elif sys.platform.startswith("linux"):
                style.theme_use("clam")
        except Exception:
            pass

        ui_font = "PingFang SC" if sys.platform == "darwin" else ("Microsoft YaHei UI" if sys.platform == "win32" else "Sans")
        mono_font = "Menlo" if sys.platform == "darwin" else ("Consolas" if sys.platform == "win32" else "Monospace")

        style.configure("TButton", padding=(10, 6))
        style.configure("TEntry", padding=(6, 4))
        style.configure("TLabelframe", padding=10)

        main = ttk.Frame(self.root, padding=16)
        main.pack(fill=tk.BOTH, expand=True)

        header_row = ttk.Frame(main)
        header_row.pack(fill=tk.X, pady=(0, 10))
        png_path = get_resource_path("assets/app.png")
        if png_path.exists():
            try:
                from PIL import Image, ImageTk

                self._header_logo = ImageTk.PhotoImage(
                    Image.open(png_path).convert("RGBA").resize((50, 50), Image.Resampling.LANCZOS)
                )
                ttk.Label(header_row, image=self._header_logo).pack(side=tk.LEFT, padx=(0, 12))
            except Exception:
                pass

        title_col = ttk.Frame(header_row)
        title_col.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Label(title_col, text="HFUT WebVPN Clash · 校园内网直连助手", font=(ui_font, 15, "bold")).pack(anchor=tk.W)
        ttk.Label(
            title_col,
            text="自动获取 Cookie · 一键融合现有机场订阅 · 支持本地 AI /v1 免 TUN 直连",
            foreground="#64748b",
            font=(ui_font, 10),
        ).pack(anchor=tk.W, pady=(2, 0))

        # 1. CAS 表单
        form = ttk.LabelFrame(main, text="合工大统一身份认证 (CAS) 凭据", padding=10)
        form.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(form, text="学号：").grid(row=0, column=0, sticky=tk.W, pady=4)
        self.var_user = tk.StringVar(value=self.config.get("username", ""))
        self.entry_user = ttk.Entry(form, textvariable=self.var_user, width=32)
        self.entry_user.grid(row=0, column=1, sticky=tk.EW, padx=(8, 0), pady=4)
        self.entry_user.bind("<Return>", lambda _e: self.entry_pass.focus_set())
        self._bind_responsive_entry(self.entry_user)

        ttk.Label(form, text="密码：").grid(row=1, column=0, sticky=tk.W, pady=4)
        saved_pwd = unprotect_secret(self.config.get("password_enc", ""))
        self.var_pass = tk.StringVar(value=saved_pwd)
        self.entry_pass = ttk.Entry(form, textvariable=self.var_pass, show="*", width=32)
        self.entry_pass.grid(row=1, column=1, sticky=tk.EW, padx=(8, 0), pady=4)
        self.entry_pass.bind("<Return>", lambda _e: self.on_login_click())
        self._bind_responsive_entry(self.entry_pass)

        self.var_show_pwd = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            form,
            text="显示密码",
            variable=self.var_show_pwd,
            command=lambda: self.entry_pass.configure(show="" if self.var_show_pwd.get() else "*"),
        ).grid(row=1, column=2, padx=(10, 0))
        form.columnconfigure(1, weight=1)

        # 2. 网关、机场融合与选项
        opts = ttk.LabelFrame(main, text="本地网关、机场融合与运行选项", padding=10)
        opts.pack(fill=tk.X, pady=(0, 8))

        port_row = ttk.Frame(opts)
        port_row.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(port_row, text="网关端口：").pack(side=tk.LEFT)
        self.var_port = tk.StringVar(value=str(self.config.get("port", DEFAULT_PORT)))
        self.entry_port = ttk.Entry(port_row, textvariable=self.var_port, width=7)
        self.entry_port.pack(side=tk.LEFT, padx=(4, 14))
        self._bind_responsive_entry(self.entry_port)

        self.var_lan = tk.BooleanVar(value=bool(self.config.get("allow_lan", True)))
        ttk.Checkbutton(
            port_row,
            text="允许局域网导入 (0.0.0.0)",
            variable=self.var_lan,
            command=self._on_network_option_changed,
        ).pack(side=tk.LEFT, padx=(0, 14))

        self.var_academic = tk.BooleanVar(value=bool(self.config.get("include_academic", True)))
        ttk.Checkbutton(
            port_row,
            text="包含知网/IEEE 文献库规则",
            variable=self.var_academic,
            command=self._on_rule_option_changed,
        ).pack(side=tk.LEFT)

        chk_row = ttk.Frame(opts)
        chk_row.pack(fill=tk.X, pady=(0, 6))
        self.var_daily = tk.BooleanVar(value=bool(self.config.get("auto_refresh", True)))
        ttk.Checkbutton(
            chk_row,
            text="每天早上 08:00 自动续期 Cookie",
            variable=self.var_daily,
            command=self._save_options_only,
        ).pack(side=tk.LEFT, padx=(0, 16))

        self.var_autostart = tk.BooleanVar(value=is_autostart_enabled())
        ttk.Checkbutton(
            chk_row,
            text="开机自动启动并最小化",
            variable=self.var_autostart,
            command=self._on_autostart_toggle,
        ).pack(side=tk.LEFT)

        up_row = ttk.Frame(opts)
        up_row.pack(fill=tk.X)
        ttk.Label(up_row, text="融合原机场订阅(可选)：").pack(side=tk.LEFT)
        self.var_upstream = tk.StringVar(value=self.config.get("upstream_sub_url", ""))
        self.entry_upstream = ttk.Entry(up_row, textvariable=self.var_upstream)
        self.entry_upstream.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(6, 8))
        self.entry_upstream.bind("<Return>", lambda _e: self.on_apply_upstream_click())
        self._bind_responsive_entry(self.entry_upstream)
        self.btn_save_upstream = ttk.Button(up_row, text="应用融合", command=self.on_apply_upstream_click)
        self.btn_save_upstream.pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(up_row, text="清空", command=self.on_clear_upstream_click).pack(side=tk.LEFT)

        # 3. 核心操作按钮（分两行防止窄窗体挤压隐藏按钮）
        btns_row1 = ttk.Frame(main)
        btns_row1.pack(fill=tk.X, pady=(0, 6))

        self.btn_login = ttk.Button(btns_row1, text="登录并生成 FlClash 链接", command=self.on_login_click)
        self.btn_login.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

        self.btn_import = ttk.Button(btns_row1, text="一键导入 FlClash", command=self.import_into_flclash)
        self.btn_import.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.btn_cookie = ttk.Button(btns_row1, text="手动粘贴 Cookie", command=self.on_manual_cookie_click)
        self.btn_cookie.pack(side=tk.LEFT, fill=tk.X, expand=True)

        btns_row2 = ttk.Frame(main)
        btns_row2.pack(fill=tk.X, pady=(0, 8))

        self.btn_clients = ttk.Button(btns_row2, text="一键配置 AI 客户端", command=self.open_client_config_dialog)
        self.btn_clients.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.btn_console = ttk.Button(btns_row2, text="打开 Web 控制台", command=self.open_console)
        self.btn_console.pack(side=tk.LEFT, fill=tk.X, expand=True)

        # 4. 订阅链接、AI 直连与 HTTPS 根证书卡片
        link_box = ttk.LabelFrame(main, text="FlClash 订阅 · AI 客户端直连 (/v1) · HTTPS 根证书", padding=10)
        link_box.pack(fill=tk.X, pady=(0, 8))

        self.var_status = tk.StringVar(value="正在启动校园网桥接服务...")
        ttk.Label(link_box, textvariable=self.var_status, foreground="#0f766e", font=(ui_font, 11, "bold")).pack(
            anchor=tk.W
        )

        sub_entry_row = ttk.Frame(link_box)
        sub_entry_row.pack(fill=tk.X, pady=(6, 0))
        ttk.Label(sub_entry_row, text="订阅：", font=(ui_font, 9)).pack(side=tk.LEFT)
        init_sub = f"http://127.0.0.1:{self._current_port()}/sub/clash.yaml"
        self.var_sub_url = tk.StringVar(value=init_sub)
        self.entry_sub_url = ttk.Entry(sub_entry_row, textvariable=self.var_sub_url, state="readonly")
        self.entry_sub_url.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 0))
        self._bind_responsive_entry(self.entry_sub_url, readonly_select=True)

        copy_row = ttk.Frame(link_box)
        copy_row.pack(fill=tk.X, pady=(6, 0))
        self.btn_copy_sub = ttk.Button(copy_row, text="复制本机订阅", command=self.copy_sub_url)
        self.btn_copy_sub.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.btn_copy_lan = ttk.Button(copy_row, text="复制局域网订阅", command=self.copy_lan_sub_url)
        self.btn_copy_lan.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.btn_copy_js = ttk.Button(copy_row, text="复制共存覆写脚本", command=self.copy_override_js)
        self.btn_copy_js.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.btn_copy_ai = ttk.Button(copy_row, text="复制 AI 接口 (/v1)", command=self.copy_ai_base_url)
        self.btn_copy_ai.pack(side=tk.LEFT, fill=tk.X, expand=True)

        ca_row = ttk.Frame(link_box)
        ca_row.pack(fill=tk.X, pady=(8, 0))
        self.var_ca_status = tk.StringVar(value="HTTPS 根证书状态检测中...")
        self.lbl_ca = ttk.Label(ca_row, textvariable=self.var_ca_status, foreground="#2563eb", font=(ui_font, 9))
        self.lbl_ca.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(ca_row, text="一键信任根证书 (支持 HTTPS)", command=self.on_trust_ca_click).pack(side=tk.RIGHT)

        # 5. 深色日志终端
        log_box = ttk.LabelFrame(main, text="运行日志", padding=8)
        log_box.pack(fill=tk.BOTH, expand=True)
        self.log_text = scrolledtext.ScrolledText(
            log_box,
            height=8,
            state=tk.DISABLED,
            font=(mono_font, 10),
            bg="#0f172a",
            fg="#e2e8f0",
            insertbackground="#38bdf8",
            relief=tk.FLAT,
            padx=8,
            pady=8,
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)

    def _current_port(self) -> int:
        try:
            p = int(self.var_port.get().strip())
            if 1024 <= p <= 65535:
                return p
        except Exception:
            pass
        return DEFAULT_PORT

    def _ensure_lan_token(self) -> str:
        if not self.config.get("auth_token"):
            self.config["auth_token"] = secrets.token_urlsafe(12)
            self._save_config()
        return self.config["auth_token"]

    def _current_links(self) -> dict[str, str]:
        port = self._current_port()
        allow_lan = bool(self.var_lan.get()) if hasattr(self, "var_lan") else bool(self.config.get("allow_lan", True))
        include_acad = (
            bool(self.var_academic.get()) if hasattr(self, "var_academic") else bool(self.config.get("include_academic", True))
        )
        lan_host = get_lan_ip() if allow_lan else ""
        tok = self._ensure_lan_token() if allow_lan else ""
        return build_import_links(
            host="127.0.0.1",
            port=port,
            include_academic=include_acad,
            token=tok,
            lan_host=lan_host,
        )

    def log(self, msg: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}\n"

        def _append():
            self.log_text.configure(state=tk.NORMAL)
            self.log_text.insert(tk.END, line)
            self.log_text.see(tk.END)
            self.log_text.configure(state=tk.DISABLED)

        try:
            self.root.after(0, _append)
        except Exception:
            pass

    def _update_status(self, text: str) -> None:
        def _compute_and_set():
            links = self._current_links()
            sub_val = links["lan_sub_url"] if self.var_lan.get() else links["sub_url"]

            def _set():
                self.var_status.set(text)
                self.var_sub_url.set(sub_val)

            try:
                self.root.after(0, _set)
            except Exception:
                pass

        threading.Thread(target=_compute_and_set, daemon=True).start()

    def _refresh_ca_label(self) -> None:
        def _check():
            trusted = self.cert_manager.is_ca_trusted()

            def _apply():
                if trusted:
                    self.var_ca_status.set("✅ 本地 HTTPS 根证书已受信任（校内 HTTP 与 HTTPS 网站均可直连）")
                    self.lbl_ca.configure(foreground="#059669")
                else:
                    self.var_ca_status.set("⚠️ 尚未信任本地根证书（当前可用 http:// 校内站点，点击右侧启用 https://）")
                    self.lbl_ca.configure(foreground="#d97706")

            try:
                self.root.after(0, _apply)
            except Exception:
                pass

        threading.Thread(target=_check, daemon=True).start()

    def _save_options_only(self) -> None:
        self.config["port"] = self._current_port()
        self.config["allow_lan"] = bool(self.var_lan.get())
        self.config["include_academic"] = bool(self.var_academic.get())
        self.config["auto_refresh"] = bool(self.var_daily.get())
        if hasattr(self, "var_upstream"):
            self.config["upstream_sub_url"] = self.var_upstream.get().strip()
        if self.config["allow_lan"] and not self.config.get("auth_token"):
            self.config["auth_token"] = secrets.token_urlsafe(12)
        self._save_config()

    def _on_prefs_from_web(self, prefs: dict) -> None:
        changed = False
        if "upstream_sub_url" in prefs:
            val = str(prefs["upstream_sub_url"] or "").strip()
            self.config["upstream_sub_url"] = val
            changed = True
            if hasattr(self, "var_upstream"):
                self.root.after(0, lambda v=val: self.var_upstream.set(v))
        if "ai_target_url" in prefs:
            self.config["ai_target_url"] = str(prefs["ai_target_url"] or "http://172.31.243.207").strip()
            changed = True
        if changed:
            self._save_config()

    def on_apply_upstream_click(self) -> None:
        url = self.var_upstream.get().strip()
        if url and not url.startswith(("http://", "https://")):
            messagebox.showwarning(APP_TITLE, "机场订阅链接必须以 http:// 或 https:// 开头。")
            return
        self.config["upstream_sub_url"] = url
        self._save_config()
        if self._server:
            self._server.upstream_sub_url = url
            self._server._upstream_cache = ("", 0.0, "")
        self._flash_button(self.btn_save_upstream, "✅ 已应用")
        self.log(
            f"已开启机场订阅融合（外网机场 + HFUT 内网同步生效）：{url}" if url else "已清空机场订阅融合，恢复纯校园网订阅。"
        )

    def on_clear_upstream_click(self) -> None:
        self.var_upstream.set("")
        self.on_apply_upstream_click()

    def open_client_config_dialog(self) -> None:
        from client_configurator import open_client_config_dialog

        port = self._current_port()
        ai_target = (self.config.get("ai_target_url") or "http://172.31.243.207").strip().rstrip("/")
        options = [
            ("本机网关直连 · 推荐（免 FlClash TUN，Node 客户端不超时）", f"http://127.0.0.1:{port}/v1"),
            ("校内原址直连（仅当 FlClash 开启 TUN 模式时可用）", f"{ai_target}/v1"),
        ]

        def _remember(k: str) -> None:
            self._session_api_key = k

        open_client_config_dialog(
            self.root,
            backup_dir=self.data_dir / "client_backups",
            endpoint_options=options,
            initial_api_key=self._session_api_key,
            on_api_key_used=_remember,
            log_cb=self.log,
            responsive_entry_binder=self._bind_responsive_entry,
        )

    def _on_autostart_toggle(self) -> None:
        try:
            set_autostart(bool(self.var_autostart.get()))
            self.log("已" + ("开启" if self.var_autostart.get() else "关闭") + "开机自启动。")
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"设置开机自启失败：{e}")
            self.var_autostart.set(is_autostart_enabled())

    def _on_rule_option_changed(self) -> None:
        self._save_options_only()
        if self._server:
            self._server.include_academic = bool(self.var_academic.get())
        self._refresh_status_label()

    def _on_network_option_changed(self) -> None:
        self._save_options_only()
        self._restart_bridge_server()

    def _get_web_status(self) -> dict:
        last_ts = float(self.config.get("last_refresh_ts") or 0)
        return {
            "username": self.config.get("username", ""),
            "last_refresh": datetime.datetime.fromtimestamp(last_ts).strftime("%Y-%m-%d %H:%M:%S") if last_ts else "尚未登录",
        }

    def _start_bridge_loop(self) -> None:
        def _runner():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            self._loop.run_until_complete(self._boot_server())
            self._loop.run_forever()

        self._server_thread = threading.Thread(target=_runner, daemon=True)
        self._server_thread.start()

    async def _async_refresh_cookie_cb(self) -> str | None:
        user = self.config.get("username", "").strip()
        pwd = unprotect_secret(self.config.get("password_enc", ""))
        if not user or not pwd:
            return None
        try:
            cookie_val = await asyncio.to_thread(fetch_webvpn_cookie, user, pwd, False, 5, self.log)
            self._write_cookie(cookie_val)
            self.config["last_refresh_ts"] = time.time()
            self.config["last_refresh_date"] = datetime.date.today().isoformat()
            self._save_config()
            self._refresh_status_label()
            return cookie_val
        except Exception as e:
            err_text = str(e).strip() or type(e).__name__
            self.log(f"自动续期 Cookie 失败: {err_text}")
            return None

    async def _boot_server(self) -> None:
        webvpn_ip = await asyncio.to_thread(resolve_webvpn_ip)
        self.log(f"已解析 WebVPN 公网地址: {webvpn_ip}")
        allow_lan = bool(self.config.get("allow_lan"))
        tok = self._ensure_lan_token() if allow_lan else ""
        self._server = BridgeServer(
            get_cookie=self._read_cookie,
            cert_manager=self.cert_manager,
            refresh_cookie_cb=self._async_refresh_cookie_cb,
            console_html_path=self.console_html,
            log_cb=self.log,
            webvpn_ip=webvpn_ip,
            include_academic=bool(self.config.get("include_academic", True)),
            allow_lan=allow_lan,
            auth_token=tok,
            get_status_cb=self._get_web_status,
            lan_ip_cb=get_lan_ip,
            upstream_sub_url=self.config.get("upstream_sub_url", ""),
            ai_target_url=self.config.get("ai_target_url", "http://172.31.243.207"),
            save_prefs_cb=self._on_prefs_from_web,
            data_dir=self.data_dir,
        )
        host = "0.0.0.0" if allow_lan else "127.0.0.1"
        port = int(self.config.get("port", DEFAULT_PORT))
        try:
            await self._server.start(host=host, port=port)
            self._refresh_status_label()
        except OSError as e:
            self._update_status(f"端口 {port} 启动失败（可能已被占用）: {e}")
            self.log(f"端口绑定失败: {e}")

    def _restart_bridge_server(self) -> None:
        if not self._loop or not self._server:
            return

        async def _restart():
            if self._server:
                await self._server.stop()
            allow_lan = bool(self.var_lan.get())
            self._server.allow_lan = allow_lan
            self._server.auth_token = self._ensure_lan_token() if allow_lan else ""
            self._server.include_academic = bool(self.var_academic.get())
            host = "0.0.0.0" if allow_lan else "127.0.0.1"
            port = self._current_port()
            try:
                await self._server.start(host=host, port=port)
                self._refresh_status_label()
            except OSError as e:
                self._update_status(f"端口 {port} 绑定失败: {e}")

        asyncio.run_coroutine_threadsafe(_restart(), self._loop)

    def _refresh_status_label(self) -> None:
        has_cookie = bool(self._read_cookie())
        port = self._current_port()
        allow_lan = bool(self.config.get("allow_lan", True))
        last_ts = float(self.config.get("last_refresh_ts") or 0)

        def _worker():
            lan_tip = f" · 局域网 {get_lan_ip()}:{port}" if allow_lan else ""
            if has_cookie:
                t_str = datetime.datetime.fromtimestamp(last_ts).strftime("%m-%d %H:%M") if last_ts else "刚刚"
                self._update_status(f"运行中（Cookie 就绪，最近刷新 {t_str}）· 本机 {port}{lan_tip}")
            else:
                self._update_status(f"网关待命（请先登录获取 WebVPN Cookie）· 本机 {port}{lan_tip}")

        threading.Thread(target=_worker, daemon=True).start()

    def on_trust_ca_click(self) -> None:
        def _worker():
            ok, msg = self.cert_manager.install_ca_trust()
            self.log(msg)
            self._refresh_ca_label()
            if not ok:
                hint = self.cert_manager.install_command_hint()
                self.root.after(0, lambda: messagebox.showinfo(APP_TITLE, f"{msg}\n\n也可以在终端手动执行：\n{hint}"))
            else:
                self.root.after(0, lambda: messagebox.showinfo(APP_TITLE, msg))

        threading.Thread(target=_worker, daemon=True).start()

    def on_manual_cookie_click(self) -> None:
        self._open_url_async(SERVICE_URL)
        val = simpledialog.askstring(
            APP_TITLE,
            "已在浏览器打开 WebVPN 登录页。\n请登录后复制 wengine_vpn_ticketwebvpn_hfut_edu_cn 的值粘贴到此处：",
            parent=self.root,
        )
        if not val:
            return
        val = val.strip()
        cookie_val = val if val.startswith(f"{COOKIE_NAME}=") else f"{COOKIE_NAME}={val}"
        self._write_cookie(cookie_val)
        self.config["last_refresh_ts"] = time.time()
        self.config["last_refresh_date"] = datetime.date.today().isoformat()
        self._save_config()
        self.log("已手动写入 WebVPN Cookie，校园网桥接与 Clash 订阅已就绪。")
        self._refresh_status_label()
        self.open_console()

    def on_login_click(self, headed: bool = False) -> None:
        user = self.var_user.get().strip()
        pwd = self.var_pass.get()
        if not user or not pwd:
            messagebox.showwarning(APP_TITLE, "请输入学号和密码。")
            return

        self.config["username"] = user
        self.config["password_enc"] = protect_secret(pwd)
        self.config["port"] = self._current_port()
        self.config["allow_lan"] = bool(self.var_lan.get())
        self.config["include_academic"] = bool(self.var_academic.get())
        self.config["auto_refresh"] = bool(self.var_daily.get())
        if hasattr(self, "var_upstream"):
            self.config["upstream_sub_url"] = self.var_upstream.get().strip()
        self._save_config()

        self.trigger_login_async(headed=headed, open_console=True)

    def trigger_login_async(self, headed: bool = False, open_console: bool = True) -> None:
        if not self._refresh_busy.acquire(blocking=False):
            self.log("正在登录刷新中，请稍候...")
            return

        self._last_auto_attempt_ts = time.time()
        user = self.config.get("username", "").strip()
        pwd = unprotect_secret(self.config.get("password_enc", ""))
        self.root.after(0, lambda: self.btn_login.configure(state=tk.DISABLED))

        def _worker():
            try:
                cookie_val = fetch_webvpn_cookie(user, pwd, headed=headed, max_attempts=5, log_cb=self.log)
                self._write_cookie(cookie_val)
                self.config["last_refresh_ts"] = time.time()
                self.config["last_refresh_date"] = datetime.date.today().isoformat()
                self._save_config()
                self.log("登录成功！Cookie 已保存，FlClash 订阅链接已就绪。")
                self._refresh_status_label()

                if open_console or not self._console_opened_this_session:
                    self._console_opened_this_session = True
                    self.root.after(200, self.open_console)
            except Exception as e:
                self.log(f"登录失败: {e}")
                if open_console:
                    self.root.after(0, lambda err=str(e): messagebox.showerror(APP_TITLE, f"登录失败：\n{err}"))
            finally:
                self._refresh_busy.release()
                self.root.after(0, lambda: self.btn_login.configure(state=tk.NORMAL))

        threading.Thread(target=_worker, daemon=True).start()

    def import_into_flclash(self) -> None:
        links = self._current_links()
        try:
            self._open_url_async(links["flclash_deeplink"])
            self._flash_button(getattr(self, "btn_import", None), "🚀 已唤起 FlClash")
            self.log(f"已调用 FlClash 导入配置：{links['flclash_deeplink']}")
        except Exception as e:
            self.copy_sub_url()
            messagebox.showinfo(APP_TITLE, f"已自动复制订阅链接到剪贴板，请在 FlClash「配置 -> 添加 -> URL」粘贴导入。\n({e})")

    def open_console(self) -> None:
        port = self._current_port()
        url = f"http://127.0.0.1:{port}/"
        try:
            self._open_url_async(url)
            self._flash_button(getattr(self, "btn_console", None), "🌐 已打开浏览器")
            self.log(f"已在浏览器打开交互控制台与二维码导入向导: {url}")
        except Exception as e:
            self.log(f"打开控制台失败: {e}")

    def copy_sub_url(self) -> None:
        sub_url = self._current_links()["sub_url"]
        self.root.clipboard_clear()
        self.root.clipboard_append(sub_url)
        self._flash_button(getattr(self, "btn_copy_sub", None), "✅ 已复制")
        self.log(f"已复制本机 FlClash 订阅链接: {sub_url}")

    def copy_lan_sub_url(self) -> None:
        lan_url = self._current_links()["lan_sub_url"]
        self.root.clipboard_clear()
        self.root.clipboard_append(lan_url)
        self._flash_button(getattr(self, "btn_copy_lan", None), "✅ 已复制")
        self.log(f"已复制局域网分享/扫码订阅链接: {lan_url}")

    def copy_override_js(self) -> None:
        js_txt = build_flclash_override_js(
            "127.0.0.1", self._current_port(), include_academic=bool(self.var_academic.get()), auth_token=""
        )
        self.root.clipboard_clear()
        self.root.clipboard_append(js_txt)
        self._flash_button(getattr(self, "btn_copy_js", None), "✅ 已复制")
        self.log("已复制 FlClash 共存全局覆写 Script（可直接粘贴到 FlClash 覆写脚本中保留原机场节点）。")

    def copy_ai_base_url(self) -> None:
        ai_url = self._current_links()["ai_base_url"]
        self.root.clipboard_clear()
        self.root.clipboard_append(ai_url)
        self._flash_button(getattr(self, "btn_copy_ai", None), "✅ 已复制")
        self.log(f"已复制本地 AI 直连 Base URL（免 FlClash TUN 穿透 172.31.243.207/v1）: {ai_url}")

    def _start_scheduler(self) -> None:
        def _loop():
            while not self._stop_event.wait(60):
                if not self.config.get("auto_refresh", True):
                    continue
                if not self.config.get("username") or not self.config.get("password_enc"):
                    continue
                now_ts = time.time()
                if (now_ts - self._last_auto_attempt_ts) < 900:
                    continue
                now = datetime.datetime.now()
                today = now.date().isoformat()
                last_date = self.config.get("last_refresh_date", "")
                last_ts = float(self.config.get("last_refresh_ts") or 0)
                if last_ts <= 0:
                    continue
                due_daily = now.hour == 8 and last_date != today
                due_stale = (now_ts - last_ts) >= 22 * 3600
                if due_daily or due_stale:
                    self._last_auto_attempt_ts = now_ts
                    self.log("触发定时自动刷新学校 WebVPN 登录态...")
                    self.trigger_login_async(headed=False, open_console=False)

        threading.Thread(target=_loop, daemon=True).start()

    def _setup_macos_integration(self) -> None:
        if sys.platform != "darwin":
            return
        try:
            self.root.createcommand("::tk::mac::ReopenApplication", self._show_from_tray)
            self.root.createcommand("::tk::mac::Quit", self.quit_app)
        except Exception:
            pass
        menubar = tk.Menu(self.root)
        action_menu = tk.Menu(menubar, tearoff=0)
        action_menu.add_command(label="打开 Web 控制台与二维码", command=self.open_console)
        action_menu.add_command(label="一键导入到 FlClash", command=self.import_into_flclash)
        action_menu.add_command(label="复制 Clash 订阅链接", command=self.copy_sub_url)
        action_menu.add_command(label="安装并信任 HTTPS 根证书", command=self.on_trust_ca_click)
        action_menu.add_command(label="立即刷新 Cookie", command=lambda: self.trigger_login_async(open_console=False))
        action_menu.add_separator()
        action_menu.add_command(label="退出代理", command=self.quit_app)
        menubar.add_cascade(label="操作", menu=action_menu)
        self.root.configure(menu=menubar)

    def _apply_window_icon(self) -> None:
        ico_path = get_resource_path("assets/app.ico")
        png_path = get_resource_path("assets/app.png")
        if sys.platform == "win32" and ico_path.exists():
            try:
                self.root.iconbitmap(str(ico_path))
            except Exception:
                pass
        if png_path.exists():
            try:
                from PIL import Image, ImageTk

                self._tk_icon = ImageTk.PhotoImage(Image.open(png_path))
                self.root.iconphoto(True, self._tk_icon)
            except Exception:
                pass

    def _init_tray(self) -> None:
        if sys.platform != "win32":
            return
        try:
            import pystray
            from PIL import Image

            png_path = get_resource_path("assets/app.png")
            if png_path.exists():
                img = Image.open(png_path).convert("RGBA").resize((64, 64), Image.Resampling.LANCZOS)
                menu = pystray.Menu(
                    pystray.MenuItem("显示主界面", lambda: self.root.after(0, self._show_from_tray), default=True),
                    pystray.MenuItem("一键导入 FlClash", lambda: self.root.after(0, self.import_into_flclash)),
                    pystray.MenuItem("打开控制台", lambda: self.root.after(0, self.open_console)),
                    p_item := pystray.MenuItem("复制订阅链接", lambda: self.root.after(0, self.copy_sub_url)),
                    pystray.MenuItem("立即刷新 Cookie", lambda: self.trigger_login_async(open_console=False)),
                    pystray.Menu.SEPARATOR,
                    pystray.MenuItem("退出代理", lambda: self.root.after(0, self.quit_app)),
                )
                del p_item
                self._tray_icon = pystray.Icon("HFUT-WebVPN-Clash", img, APP_TITLE, menu)
                threading.Thread(target=self._tray_icon.run, daemon=True).start()
        except Exception as e:
            self.log(f"系统托盘初始化跳过: {e}")

    def _hide_to_tray(self) -> None:
        if self._tray_icon is not None or sys.platform == "darwin":
            self.root.withdraw()
        else:
            self.root.iconify()

    def _show_from_tray(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _on_close_window(self) -> None:
        if self._tray_icon is not None or sys.platform == "darwin":
            self._hide_to_tray()
        else:
            self.quit_app()

    def quit_app(self) -> None:
        self._stop_event.set()
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
        if self._loop and self._server:
            try:
                fut = asyncio.run_coroutine_threadsafe(self._server.stop(), self._loop)
                fut.result(timeout=2)
                self._loop.call_soon_threadsafe(self._loop.stop)
            except Exception:
                pass
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    parser = argparse.ArgumentParser(description=APP_TITLE)
    parser.add_argument("--minimized", action="store_true", help="启动时最小化到托盘")
    parser.add_argument("--smoke-test", action="store_true", help="打包后自检核心依赖是否完整")
    args = parser.parse_args()

    if args.smoke_test:
        import tempfile
        import traceback

        try:
            import tkinter  # noqa: F401
            import yaml  # noqa: F401
            import certifi
            import qrcode  # noqa: F401
            from PIL import ImageTk  # noqa: F401
            import auth_helper
            import client_configurator
            from cert_manager import CertManager
            from clash_profiles import build_clash_yaml, merge_clash_yaml_with_campus
            from wrdvpn_cipher import aes_ecb_encrypt, wrd_decrypt_host, wrd_encrypt_host

            assert len(client_configurator.ALL_CLIENT_IDS) == 7

            assert Path(certifi.where()).exists(), "certifi CA bundle missing"
            assert aes_ecb_encrypt("hello", "0123456789abcdef") == "Z0x+8454yr2c7JwSWCOmOQ=="
            enc = wrd_encrypt_host("one.hfut.edu.cn")
            assert wrd_decrypt_host(enc) == "one.hfut.edu.cn"
            assert "172.31.0.0/16" in build_clash_yaml("127.0.0.1", DEFAULT_PORT)
            auth_helper._get_ocr()

            with tempfile.TemporaryDirectory() as tmp:
                cm = CertManager(Path(tmp))
                ctx = cm.get_server_ssl_context("172.31.243.207")
                assert ctx is not None

            assert get_resource_path("console.html").exists(), "console.html missing"
            assert get_resource_path("assets/app.ico").exists(), "app.ico missing"
            assert get_resource_path("assets/app.png").exists(), "app.png missing"
            assert get_resource_path("assets/common_old.onnx").exists(), "common_old.onnx missing"
            assert get_resource_path("assets/old_charset.json").exists(), "old_charset.json missing"
            (Path.cwd() / "smoke_ok.txt").write_text("OK", encoding="utf-8")
        except Exception:
            (Path.cwd() / "smoke_err.txt").write_text(traceback.format_exc(), encoding="utf-8")
            raise SystemExit(1)
        return

    app = HFUTClashBridgeApp(start_minimized=args.minimized)
    app.run()


if __name__ == "__main__":
    main()
