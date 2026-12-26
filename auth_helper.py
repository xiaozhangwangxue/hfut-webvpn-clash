"""
合工大 WebVPN 纯 HTTP 自动登录（CAS AES-ECB 加密 + 轻量化 13MB ONNX 验证码识别）、
本地加密凭据存储与开机自启管理（零 Playwright、零 OpenCV）。
"""

import asyncio
import base64
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import io
import json
import os
import plistlib
import re
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Optional

import aiohttp
import certifi
import numpy as np
import onnxruntime as ort
from PIL import Image
from yarl import URL

from wrdvpn_cipher import WEBVPN_DEFAULT_IP, WEBVPN_HOST, WEBVPN_ORIGIN, aes_ecb_encrypt

SERVICE_URL = "https://webvpn.hfut.edu.cn/login?cas_login=true"
CAS_DIRECT_LOGIN = "https://cas.hfut.edu.cn/cas/login?service=" + urllib.parse.quote(SERVICE_URL, safe="")
CAS_DIRECT_INIT = "https://cas.hfut.edu.cn/cas/checkInitParams"
CAS_DIRECT_VERCODE = "https://cas.hfut.edu.cn/cas/vercode"
WEBVPN_VERIFY_URL = f"{WEBVPN_ORIGIN}/user/portal_groups"
COOKIE_NAME = "wengine_vpn_ticketwebvpn_hfut_edu_cn"
APP_NAME = "HFUT-WebVPN-Clash"
MAC_LAUNCH_LABEL = "com.hfut.webvpn-clash.app"


def get_resource_path(rel_path: str) -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / rel_path
    return Path(__file__).resolve().parent / rel_path


def get_data_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path.home() / ".config"
    data_dir = base / APP_NAME
    data_dir.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(data_dir, 0o700)
        except Exception:
            pass
    return data_dir


def get_lan_ip() -> str:
    """获取本机真实局域网 IP（自动跳过 Clash TUN 虚拟网卡 198.18.x.x / 127.x / 169.254.x）。"""
    import ipaddress
    import socket

    def _is_usable_lan(ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.version != 4 or ip_obj.is_loopback or ip_obj.is_link_local:
                return False
            # 跳过 Clash / Mihomo TUN FakeIP 段 (198.18.0.0/15)
            if ip_obj in ipaddress.ip_network("198.18.0.0/15"):
                return False
            return True
        except ValueError:
            return False

    if sys.platform == "darwin":
        for iface in ("en0", "en1", "en2", "en3", "en4", "en5", "en6"):
            try:
                ip = subprocess.check_output(
                    ["ipconfig", "getifaddr", iface],
                    text=True,
                    timeout=1.5,
                    stderr=subprocess.DEVNULL,
                ).strip()
                if _is_usable_lan(ip):
                    return ip
            except Exception:
                pass
        try:
            out = subprocess.check_output(["ifconfig"], text=True, timeout=2, stderr=subprocess.DEVNULL)
            cur_iface = ""
            for line in out.splitlines():
                if line and not line.startswith(("\t", " ")) and ":" in line:
                    cur_iface = line.split(":", 1)[0]
                elif "\tinet " in line and not cur_iface.startswith(("lo", "utun", "awdl", "llw", "bridge")):
                    ip = line.strip().split()[1]
                    if _is_usable_lan(ip):
                        return ip
        except Exception:
            pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if _is_usable_lan(ip):
                return ip
    except Exception:
        pass

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("223.5.5.5", 80))
        ip = s.getsockname()[0]
        s.close()
        if _is_usable_lan(ip):
            return ip
    except Exception:
        pass

    return "127.0.0.1"


def resolve_real_ip(host: str, fallback: str = "") -> str:
    """优先走真实 DNS，若命中 Clash FakeIP (198.18.0.0/15) 则回退阿里 DoH 解析真实公网 IP。"""
    import ipaddress
    import socket

    try:
        ipaddress.ip_address(host.strip("[]"))
        return host.strip("[]")
    except ValueError:
        pass

    try:
        ip = socket.gethostbyname(host)
        if ip and not ipaddress.ip_address(ip) in ipaddress.ip_network("198.18.0.0/15"):
            return ip
    except Exception:
        pass

    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        req = urllib.request.Request(
            f"https://dns.alidns.com/resolve?name={urllib.parse.quote(host)}&type=A",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=4, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for ans in data.get("Answer") or []:
                if ans.get("type") == 1 and ans.get("data"):
                    return ans["data"]
    except Exception:
        pass
    return fallback or host


def resolve_webvpn_ip() -> str:
    """通过阿里 DoH 查询 webvpn.hfut.edu.cn 真实公网 IP，避免被本地代理 FakeIP 劫持。"""
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        req = urllib.request.Request(
            "https://dns.alidns.com/resolve?name=webvpn.hfut.edu.cn&type=A",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=4, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for ans in data.get("Answer") or []:
                if ans.get("type") == 1 and ans.get("data"):
                    return ans["data"]
    except Exception:
        pass
    return resolve_real_ip(WEBVPN_HOST, fallback=WEBVPN_DEFAULT_IP)


class DirectWebVPNResolver(aiohttp.abc.AbstractResolver):
    """绕过本机 Clash/TUN FakeIP，直连 webvpn.hfut.edu.cn 真实 IP。"""

    def __init__(self, target_ip: str = WEBVPN_DEFAULT_IP) -> None:
        self.target_ip = target_ip

    async def resolve(self, host: str, port: int = 0, family: int = 0):
        import socket

        if host == WEBVPN_HOST and self.target_ip:
            return [
                {
                    "hostname": host,
                    "host": self.target_ip,
                    "port": port,
                    "family": socket.AF_INET,
                    "proto": 0,
                    "flags": socket.AI_NUMERICHOST,
                }
            ]
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
        return [
            {
                "hostname": host,
                "host": info[4][0],
                "port": info[4][1],
                "family": info[0],
                "proto": info[2],
                "flags": socket.AI_NUMERICHOST,
            }
            for info in infos
        ]

    async def close(self) -> None:
        pass


# --- 本地加密凭据存储（Windows DPAPI / macOS & Linux 机器密钥流加密） ---


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _get_posix_machine_key() -> bytes:
    hw_id = ""
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
            m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
            if m:
                hw_id = m.group(1)
        except Exception:
            pass
    elif Path("/etc/machine-id").exists():
        hw_id = Path("/etc/machine-id").read_text(encoding="utf-8", errors="ignore").strip()

    seed = f"{APP_NAME}:{hw_id}:{os.getuid()}:{Path.home()}".encode("utf-8")
    return hashlib.sha256(seed).digest()


def _xor_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def protect_secret(plain_text: str) -> str:
    if not plain_text:
        return ""
    raw = plain_text.encode("utf-8")
    if sys.platform == "win32":
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_blob = _DATA_BLOB(len(raw), ctypes.create_string_buffer(raw, len(raw)))
        out_blob = _DATA_BLOB()
        if not crypt32.CryptProtectData(ctypes.byref(in_blob), APP_NAME, None, None, None, 0, ctypes.byref(out_blob)):
            raise ctypes.WinError()
        try:
            encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return "dpapi:" + base64.b64encode(encrypted).decode("ascii")
        finally:
            kernel32.LocalFree(out_blob.pbData)

    key = _get_posix_machine_key()
    nonce = os.urandom(16)
    stream = _xor_keystream(key, nonce, len(raw))
    ct = bytes(a ^ b for a, b in zip(raw, stream))
    mac = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    return "hk1:" + base64.b64encode(nonce + mac + ct).decode("ascii")


def unprotect_secret(token: str) -> str:
    if not token:
        return ""
    if token.startswith("hk1:"):
        blob = base64.b64decode(token[4:])
        if len(blob) < 32:
            return ""
        nonce, mac, ct = blob[:16], blob[16:32], blob[32:]
        key = _get_posix_machine_key()
        expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(mac, expected):
            return ""
        stream = _xor_keystream(key, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")
    if token.startswith("dpapi:"):
        if sys.platform != "win32":
            return ""
        raw = base64.b64decode(token[6:])
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_blob = _DATA_BLOB(len(raw), ctypes.create_string_buffer(raw, len(raw)))
        out_blob = _DATA_BLOB()
        if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
            return ""
        try:
            plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return plain.decode("utf-8")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    return token


# --- 开机自启（macOS LaunchAgent / Windows 注册表 / Linux XDG） ---


def _mac_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{MAC_LAUNCH_LABEL}.plist"


def _linux_autostart_path() -> Path:
    cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    return cfg / "autostart" / "hfut-webvpn-clash.desktop"


def set_autostart(enabled: bool) -> None:
    if sys.platform == "win32":
        import winreg

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                if getattr(sys, "frozen", False):
                    cmd = f'"{sys.executable}" --minimized'
                else:
                    app_py = Path(__file__).resolve().parent / "app.py"
                    cmd = f'"{sys.executable}" "{app_py}" --minimized'
                winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, cmd)
            else:
                try:
                    winreg.DeleteValue(key, APP_NAME)
                except FileNotFoundError:
                    pass
    elif sys.platform == "darwin":
        plist_path = _mac_plist_path()
        if enabled:
            plist_path.parent.mkdir(parents=True, exist_ok=True)
            if getattr(sys, "frozen", False):
                prog_args = [sys.executable, "--minimized"]
            else:
                app_py = Path(__file__).resolve().parent / "app.py"
                prog_args = [sys.executable, str(app_py), "--minimized"]
            payload = {
                "Label": MAC_LAUNCH_LABEL,
                "ProgramArguments": prog_args,
                "RunAtLoad": True,
                "WorkingDirectory": str(get_data_dir()),
            }
            plist_path.write_bytes(plistlib.dumps(payload))
        else:
            if plist_path.exists():
                plist_path.unlink()
    elif sys.platform.startswith("linux"):
        desktop_path = _linux_autostart_path()
        if enabled:
            desktop_path.parent.mkdir(parents=True, exist_ok=True)
            if getattr(sys, "frozen", False):
                exec_cmd = f'"{sys.executable}" --minimized'
            else:
                app_py = Path(__file__).resolve().parent / "app.py"
                exec_cmd = f'"{sys.executable}" "{app_py}" --minimized'
            desktop_content = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=HFUT WebVPN Clash\n"
                "Comment=HFUT Campus Intranet Bridge & FlClash Generator\n"
                f"Exec={exec_cmd}\n"
                "Icon=hfut-webvpn-clash\n"
                "Terminal=false\n"
                "X-GNOME-Autostart-enabled=true\n"
            )
            desktop_path.write_text(desktop_content, encoding="utf-8")
        else:
            if desktop_path.exists():
                desktop_path.unlink()


def is_autostart_enabled() -> bool:
    if sys.platform == "win32":
        import winreg

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:
                winreg.QueryValueEx(key, APP_NAME)
                return True
        except FileNotFoundError:
            return False
    if sys.platform == "darwin":
        return _mac_plist_path().exists()
    if sys.platform.startswith("linux"):
        return _linux_autostart_path().exists()
    return False


# --- 轻量化单模型 ONNX 验证码识别 ---

_OCR_SESSION: Optional[ort.InferenceSession] = None
_OCR_CHARSET: Optional[list[str]] = None


def _get_ocr():
    global _OCR_SESSION, _OCR_CHARSET
    if _OCR_SESSION is None or _OCR_CHARSET is None:
        model_path = get_resource_path("assets/common_old.onnx")
        charset_path = get_resource_path("assets/old_charset.json")
        if not model_path.exists() or not charset_path.exists():
            raise RuntimeError("缺少内置 OCR 模型文件（common_old.onnx / old_charset.json）。")
        ort.set_default_logger_severity(3)
        _OCR_SESSION = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
        _OCR_CHARSET = json.loads(charset_path.read_text(encoding="utf-8"))
    return _OCR_SESSION, _OCR_CHARSET


def recognize_captcha(img_bytes: bytes) -> str:
    sess, charset = _get_ocr()
    im = Image.open(io.BytesIO(img_bytes))
    target_w = max(1, int(im.size[0] * (64.0 / im.size[1])))
    im = im.resize((target_w, 64), Image.Resampling.BILINEAR).convert("L")
    arr = (np.array(im).astype(np.float32) / 255.0)[None, None, :, :]
    out = sess.run(None, {sess.get_inputs()[0].name: arr})[0]
    preds = np.argmax(out[:, 0, :], axis=1) if out.shape[1] == 1 else np.argmax(out[0, :, :], axis=1)
    chars, prev = [], None
    for idx in preds:
        idx = int(idx)
        if idx != prev and idx != 0 and 0 <= idx < len(charset):
            chars.append(charset[idx])
        prev = idx
    return "".join(chars)


# --- 纯 HTTP 自动登录获取 WebVPN Cookie ---


async def _fetch_webvpn_cookie_async(
    username: str,
    password: str,
    max_attempts: int,
    log: Callable[[str], None],
) -> str:
    webvpn_ip = await asyncio.to_thread(resolve_webvpn_ip)
    ssl_ctx = ssl.create_default_context(cafile=certifi.where())
    connector = aiohttp.TCPConnector(ssl=ssl_ctx, force_close=True, resolver=DirectWebVPNResolver(webvpn_ip))
    timeout = aiohttp.ClientTimeout(total=35, connect=10)
    ua_headers = {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    }

    async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=ua_headers) as session:
        try:
            async with session.get(SERVICE_URL, allow_redirects=False):
                pass
        except (asyncio.TimeoutError, aiohttp.ClientError) as e:
            raise RuntimeError(f"连接 WebVPN 网关失败: {e or type(e).__name__}")

        for attempt in range(1, max_attempts + 1):
            log(f"正在连接合工大统一身份认证 (第 {attempt} 次尝试)...")
            loc = ""
            try:
                async with session.get(CAS_DIRECT_LOGIN, allow_redirects=False) as r1:
                    if r1.status in (301, 302, 303) and "ticket=" in (r1.headers.get("Location") or ""):
                        loc = r1.headers["Location"]
                    else:
                        html = await r1.text()
                        m_exec = re.search(r'name=["\']execution["\'][^>]*value=["\']([^"\']+)["\']', html, re.I)
                        if not m_exec:
                            m_exec = re.search(r'value=["\']([^"\']+)["\'][^>]*name=["\']execution["\']', html, re.I)
                        if not m_exec:
                            raise RuntimeError("未能获取 CAS 登录参数 execution，请稍后重试。")
                        execution = m_exec.group(1)
                        sess_cookie = "; ".join(f"{k}={v.value}" for k, v in r1.cookies.items() if k == "SESSION")

                if not loc:
                    async with session.get(CAS_DIRECT_INIT, allow_redirects=False) as r2:
                        init_json = await r2.json(content_type=None)
                        need_captcha = bool(init_json.get("vercode", False))
                        jsess_cookie = r2.cookies.get("JSESSIONID")
                        flav_cookie = r2.cookies.get("LOGIN_FLAVORING")
                        if not jsess_cookie or not flav_cookie:
                            raise RuntimeError("未获取到 CAS 会话密钥 (JSESSIONID / LOGIN_FLAVORING)。")
                        jsess = f"JSESSIONID={jsess_cookie.value}"
                        flavoring = flav_cookie.value

                    code = ""
                    if need_captcha:
                        ts = int(time.time() * 1000)
                        async with session.get(f"{CAS_DIRECT_VERCODE}?timestamp={ts}", headers={"Cookie": jsess}) as r3:
                            img_bytes = await r3.read()
                        code = recognize_captcha(img_bytes).strip()
                        log(f"第 {attempt} 次识别图形验证码: {code}")

                    enc_pwd = aes_ecb_encrypt(password, flavoring)
                    form = {
                        "username": username.strip(),
                        "password": enc_pwd,
                        "execution": execution,
                        "_eventId": "submit",
                        "capcha": code,
                    }
                    cookie_hdr = "; ".join(p for p in (sess_cookie, jsess, f"LOGIN_FLAVORING={flavoring}") if p)
                    async with session.post(
                        CAS_DIRECT_LOGIN,
                        data=form,
                        headers={"Cookie": cookie_hdr},
                        allow_redirects=False,
                    ) as r4:
                        loc = r4.headers.get("Location", "")
                        if r4.status in (401, 200) and "ticket=" not in loc:
                            resp_text = await r4.text()
                            if "密码" in resp_text or "账号" in resp_text or "锁定" in resp_text:
                                if "验证码" not in resp_text:
                                    raise RuntimeError("学号或密码错误（或账号被锁定），请核对后重试。")
                        if "ticket=" not in loc:
                            if attempt == max_attempts:
                                raise RuntimeError("多次识别验证码登录未成功，请确认学号密码或点击「手动粘贴 Cookie」。")
                            log(f"第 {attempt} 次验证码未通过，准备重试...")
                            continue
            except (asyncio.TimeoutError, aiohttp.ClientError) as e:
                if attempt == max_attempts:
                    raise RuntimeError(f"连接统一身份认证超时/异常: {e or type(e).__name__}")
                log(f"第 {attempt} 次连接 CAS 超时（{e or type(e).__name__}），正在重试...")
                continue

            log("CAS 认证通过，正在向 WebVPN 换取会话...")
            try:
                async with session.get(
                    loc,
                    allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=12, connect=8),
                ) as r5:
                    r5_url = str(r5.url)
                    r5_html = await r5.text()
                    if "/wengine-vpn/failed" in r5_url:
                        raise RuntimeError("学校 WebVPN 网关连接 CAS 后端失败，请稍后再试或手动粘贴 Cookie。")
                    if 'id="cas-login"' in r5_html and "合肥工业大学WEBVPN系统" in r5_html:
                        raise RuntimeError("学校 WebVPN 换票未激活会话，请稍后再试或手动粘贴 Cookie。")
            except (asyncio.TimeoutError, aiohttp.ClientError):
                raise RuntimeError("学校 WebVPN 换票响应超时，请稍后再试或手动粘贴 Cookie。")

            ck = session.cookie_jar.filter_cookies(URL(WEBVPN_ORIGIN)).get(COOKIE_NAME)
            if not ck or not ck.value:
                raise RuntimeError(f"换票后未找到 WebVPN Cookie: {COOKIE_NAME}")

            cookie_header = f"{COOKIE_NAME}={ck.value}"
            try:
                async with session.get(
                    WEBVPN_VERIFY_URL,
                    headers={"Cookie": cookie_header},
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=12),
                ) as r_check:
                    if 300 <= r_check.status < 400 and "/login" in (r_check.headers.get("Location") or ""):
                        raise RuntimeError("WebVPN 会话校验未激活，请稍后再试。")
            except (asyncio.TimeoutError, aiohttp.ClientError) as e:
                log(f"换票后门户探活较慢（{e or type(e).__name__}），直接保留新 Cookie。")

            return cookie_header

    raise RuntimeError("登录重试次数已耗尽。")


def fetch_webvpn_cookie(
    username: str,
    password: str,
    headed: bool = False,
    max_attempts: int = 5,
    log_cb: Optional[Callable[[str], None]] = None,
) -> str:
    log = log_cb or (lambda msg: print(msg, flush=True))
    if headed:
        import webbrowser

        webbrowser.open(SERVICE_URL)
        raise RuntimeError("已为你打开浏览器登录页面，登录后可从开发者工具复制 wengine_vpn_ticketwebvpn_hfut_edu_cn。")
    return asyncio.run(_fetch_webvpn_cookie_async(username, password, max_attempts, log))
