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
import http.client
import io
import ipaddress
import json
import os
import plistlib
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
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
    override = os.environ.get("HFUT_DATA_DIR", "").strip()
    if override:
        data_dir = Path(override).expanduser()
        data_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            try:
                os.chmod(data_dir, 0o700)
            except Exception:
                pass
        return data_dir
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


_LAN_IP_LOCK = threading.Lock()
_LAN_IP_CACHE: tuple[float, str] = (0.0, "127.0.0.1")


def get_lan_ip(force_refresh: bool = False) -> str:
    """获取本机真实局域网 IP（带 10 秒线程安全缓存，自动跳过 Clash TUN 虚拟网卡 198.18.x.x）。"""
    global _LAN_IP_CACHE
    now = time.monotonic()
    with _LAN_IP_LOCK:
        if not force_refresh and _LAN_IP_CACHE[0] > 0.0 and (now - _LAN_IP_CACHE[0]) < 10.0:
            return _LAN_IP_CACHE[1]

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

    detected = ""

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
                    detected = ip
                    break
            except Exception:
                pass
        if not detected:
            try:
                out = subprocess.check_output(["ifconfig"], text=True, timeout=2, stderr=subprocess.DEVNULL)
                cur_iface = ""
                for line in out.splitlines():
                    if line and not line.startswith(("\t", " ")) and ":" in line:
                        cur_iface = line.split(":", 1)[0]
                    elif "\tinet " in line and not cur_iface.startswith(("lo", "utun", "awdl", "llw", "bridge")):
                        ip = line.strip().split()[1]
                        if _is_usable_lan(ip):
                            detected = ip
                            break
            except Exception:
                pass
    elif sys.platform.startswith("linux"):
        try:
            out = subprocess.check_output(
                ["ip", "-o", "-4", "addr", "show", "up", "scope", "global"],
                text=True,
                timeout=1.5,
                stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and not parts[1].lower().startswith(_VIRTUAL_IF_PREFIXES):
                    ip = parts[3].split("/", 1)[0]
                    if _is_usable_lan(ip):
                        detected = ip
                        break
        except Exception:
            pass

    elif sys.platform == "win32":
        # Windows 下优先用默认路由探测真实出口 IPv4，避免 gethostname() 返回 VMware/WSL/Hyper-V 虚拟网卡 IP。
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("223.5.5.5", 80))
            ip = s.getsockname()[0]
            s.close()
            if _is_usable_lan(ip):
                detected = ip
        except Exception:
            pass
        if not detected:
            try:
                best_ip = _win32_best_ipv4_for_dest(WEBVPN_DEFAULT_IP)
                if best_ip and _is_usable_lan(best_ip):
                    detected = best_ip
            except Exception:
                pass

    if not detected:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if _is_usable_lan(ip):
                    detected = ip
                    break
        except Exception:
            pass

    if not detected:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("223.5.5.5", 80))
            ip = s.getsockname()[0]
            s.close()
            if _is_usable_lan(ip):
                detected = ip
        except Exception:
            pass

    result = detected or "127.0.0.1"
    with _LAN_IP_LOCK:
        _LAN_IP_CACHE = (time.monotonic(), result)
    return result


_PHYS_IF_LOCK = threading.Lock()
_PHYS_IF_CACHE: tuple[float, tuple[str, int, str]] = (0.0, ("", 0, "127.0.0.1"))
_VIRTUAL_IF_PREFIXES = (
    "lo",
    "utun",
    "tun",
    "tap",
    "wg",
    "ppp",
    "awdl",
    "llw",
    "bridge",
    "gif",
    "stf",
    "anpi",
    "clash",
    "mihomo",
    "tailscale",
    "veth",
    "docker",
    "br-",
)


def _is_loopback_target(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]").split("%", 1)[0]
    if not h or h == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
        return ip_obj.is_loopback or ip_obj.is_unspecified
    except ValueError:
        return False


def _win32_ipv4_for_ifindex(target_if_index: int) -> str:
    """在 Windows 上通过 iphlpapi.GetIpAddrTable 精确查找指定网卡序号对应的可用 IPv4 地址。"""
    if sys.platform != "win32" or target_if_index <= 0:
        return ""
    try:
        iphlpapi = ctypes.windll.iphlpapi
        size = ctypes.wintypes.ULONG(0)
        iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
        if size.value < 4 or size.value > 1024 * 1024:
            return ""
        buf = ctypes.create_string_buffer(size.value)
        if iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) != 0:
            return ""
        raw = buf.raw[: size.value]
        num_entries = struct.unpack_from("<I", raw, 0)[0]
        # MIB_IPADDRROW 固定 24 字节: dwAddr(4), dwIndex(4), dwMask(4), dwBCast(4), dwReasm(4), unused1(2), wType(2)
        for i in range(num_entries):
            off = 4 + i * 24
            if off + 24 > len(raw):
                break
            addr_bytes = raw[off : off + 4]
            row_idx = struct.unpack_from("<I", raw, off + 4)[0]
            w_type = struct.unpack_from("<H", raw, off + 22)[0]
            if row_idx != target_if_index:
                continue
            # 跳过已删除 (0x40) / 已断开 (0x08) / 临时 (0x80) 地址
            if w_type & (0x0040 | 0x0008 | 0x0080):
                continue
            ip_str = socket.inet_ntoa(addr_bytes)
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if (
                    ip_obj.version == 4
                    and not ip_obj.is_loopback
                    and not ip_obj.is_link_local
                    and not ip_obj.is_unspecified
                    and ip_obj not in ipaddress.ip_network("198.18.0.0/15")
                ):
                    return ip_str
            except ValueError:
                continue
    except Exception:
        pass
    return ""


def _win32_best_ipv4_for_dest(dest_ip: str) -> str:
    if sys.platform != "win32":
        return ""
    try:
        dest_u32 = struct.unpack("<I", socket.inet_aton(dest_ip))[0]
        best_idx = ctypes.wintypes.DWORD(0)
        if ctypes.windll.iphlpapi.GetBestInterface(dest_u32, ctypes.byref(best_idx)) == 0:
            return _win32_ipv4_for_ifindex(int(best_idx.value))
    except Exception:
        pass
    return ""


def get_physical_if_info(force_refresh: bool = False) -> tuple[str, int, str]:
    """获取当前真实物理默认出口网卡 (iface_name, if_index, local_ip)，用于底层绕过 FlClash TUN 回环。"""
    global _PHYS_IF_CACHE
    now = time.monotonic()
    with _PHYS_IF_LOCK:
        if not force_refresh and (now - _PHYS_IF_CACHE[0]) < 8.0 and (_PHYS_IF_CACHE[1][1] > 0 or _PHYS_IF_CACHE[1][2] != "127.0.0.1"):
            return _PHYS_IF_CACHE[1]

    iface = ""
    if_index = 0
    local_ip = get_lan_ip()

    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(["route", "-n", "get", "default"], text=True, timeout=1.5, stderr=subprocess.DEVNULL)
            m = re.search(r"^\s*interface:\s*(\S+)", out, re.M)
            if m:
                cand = m.group(1).strip()
                if not cand.lower().startswith(_VIRTUAL_IF_PREFIXES):
                    iface = cand
        except Exception:
            pass

        if not iface:
            for cand in ("en0", "en1", "en2", "en3", "en4", "en5", "en6", "en7", "en8"):
                try:
                    ip = subprocess.check_output(["ipconfig", "getifaddr", cand], text=True, timeout=1.0, stderr=subprocess.DEVNULL).strip()
                    if ip and not ip.startswith(("127.", "169.254.", "198.18.", "198.19.")):
                        iface = cand
                        local_ip = ip
                        break
                except Exception:
                    pass
        if iface:
            try:
                if_index = socket.if_nametoindex(iface)
            except Exception:
                if_index = 0
            try:
                ip = subprocess.check_output(["ipconfig", "getifaddr", iface], text=True, timeout=1.0, stderr=subprocess.DEVNULL).strip()
                if ip:
                    local_ip = ip
            except Exception:
                pass

    elif sys.platform.startswith("linux"):
        try:
            with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as f:
                for line in f.read().splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 2 and cols[1] == "00000000":
                        cand = cols[0]
                        if not cand.lower().startswith(_VIRTUAL_IF_PREFIXES):
                            iface = cand
                            break
        except Exception:
            pass
        if iface:
            try:
                if_index = socket.if_nametoindex(iface)
            except Exception:
                if_index = 0

    elif sys.platform == "win32":
        # 严格保持 if_index 与 local_ip 来自同一张网卡；若匹配不到可用物理 IPv4（如 TUN 接管），
        # 置空 local_ip 与 if_index，避免误绑错网卡导致 WinError 1231 (WSAENETUNREACH)。
        local_ip = ""
        try:
            dest_u32 = struct.unpack("<I", socket.inet_aton(WEBVPN_DEFAULT_IP))[0]
            best_idx = ctypes.wintypes.DWORD(0)
            if ctypes.windll.iphlpapi.GetBestInterface(dest_u32, ctypes.byref(best_idx)) == 0:
                cand_idx = int(best_idx.value)
                matched_ip = _win32_ipv4_for_ifindex(cand_idx)
                if matched_ip:
                    if_index = cand_idx
                    local_ip = matched_ip
        except Exception:
            pass

    res = (iface, if_index, local_ip)
    with _PHYS_IF_LOCK:
        _PHYS_IF_CACHE = (now, res)
    return res


def bind_socket_physical(sock: socket.socket, remote_host: str = "") -> None:
    """将出站 Socket 绑定到真实物理网卡，避免在 Clash/FlClash TUN 全局模式下回环死锁。"""
    if remote_host and _is_loopback_target(remote_host):
        return
    iface, if_index, local_ip = get_physical_if_info()
    try:
        if sys.platform == "darwin" and if_index > 0:
            if sock.family == socket.AF_INET:
                sock.setsockopt(socket.IPPROTO_IP, 25, struct.pack("I", if_index))  # IP_BOUND_IF
            elif sock.family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, 125, struct.pack("I", if_index))  # IPV6_BOUND_IF
        elif sys.platform.startswith("linux"):
            bound = False
            if iface:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, 25, iface.encode("utf-8") + b"\x00")  # SO_BINDTODEVICE
                    bound = True
                except OSError:
                    pass
            if not bound and sock.family == socket.AF_INET and local_ip and not _is_loopback_target(local_ip):
                sock.bind((local_ip, 0))
        elif sys.platform == "win32" and sock.family == socket.AF_INET:
            # 仅当 GetBestInterface 与 GetIpAddrTable 精确匹配到同一可用 IPv4 物理网卡时才绑定，
            # 否则交给 Windows 默认路由栈处理，避免 WinError 1231（不能访问网络位置）。
            if if_index > 0 and local_ip and not _is_loopback_target(local_ip):
                try:
                    sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", if_index))  # IP_UNICAST_IF
                    sock.bind((local_ip, 0))
                except OSError:
                    pass
    except OSError:
        pass


def make_physical_socket_factory():
    """返回供 aiohttp.TCPConnector 使用的物理出口 socket_factory。"""

    def _factory(addr_info):
        family, socktype, proto, _, sockaddr = addr_info
        sock = socket.socket(family=family, type=socktype, proto=proto)
        remote_ip = str(sockaddr[0]) if isinstance(sockaddr, tuple) and sockaddr else ""
        bind_socket_physical(sock, remote_ip)
        return sock

    return _factory


async def open_physical_connection(
    host: str,
    port: int,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    server_hostname: Optional[str] = None,
    timeout: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """绕过系统 TUN 路由，从真实物理出口建立异步 TCP/TLS 连接。"""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"无法解析地址: {host}:{port}")

    last_exc: Optional[BaseException] = None
    for try_physical in (True, False):
        for family, socktype, proto, _, sockaddr in infos:
            sock = socket.socket(family=family, type=socktype, proto=proto)
            try:
                sock.setblocking(False)
                if try_physical:
                    bind_socket_physical(sock, str(sockaddr[0]))
                await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=timeout)
                return await asyncio.open_connection(
                    sock=sock,
                    ssl=ssl_ctx,
                    server_hostname=server_hostname if ssl_ctx is not None else None,
                )
            except BaseException as exc:
                last_exc = exc
                try:
                    sock.close()
                except OSError:
                    pass
        if not try_physical:
            break
    if last_exc:
        raise last_exc
    raise OSError(f"连接失败: {host}:{port}")


def _doh_alidns_resolve(host: str, timeout: float = 4.0) -> Optional[str]:
    """通过物理网卡直连阿里 DoH 公网 IP (223.5.5.5) 解析 A 记录，彻底免疫系统代理与 Clash FakeIP。"""
    ctx = ssl.create_default_context(cafile=certifi.where())
    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        bind_socket_physical(raw_sock, "223.5.5.5")
        raw_sock.connect(("223.5.5.5", 443))
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname="dns.alidns.com")
        req = (
            f"GET /resolve?name={urllib.parse.quote(host)}&type=A HTTP/1.1\r\n"
            f"Host: dns.alidns.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(req)
        chunks = []
        while True:
            b = tls_sock.recv(8192)
            if not b:
                break
            chunks.append(b)
        raw_resp = b"".join(chunks)
        body = raw_resp.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw_resp else raw_resp
        data = json.loads(body.decode("utf-8", errors="ignore"))
        for ans in data.get("Answer") or []:
            if ans.get("type") == 1 and ans.get("data"):
                return str(ans["data"])
    except Exception:
        pass
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    return None


def resolve_real_ip(host: str, fallback: str = "") -> str:
    """优先走真实 DNS，若命中 Clash FakeIP (198.18.0.0/15) 则直接物理直连阿里 DoH 解析真实公网 IP。"""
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

    doh_ip = _doh_alidns_resolve(host)
    if doh_ip:
        return doh_ip
    return fallback or host


def resolve_webvpn_ip() -> str:
    """通过物理直连阿里 DoH 查询 webvpn.hfut.edu.cn 真实公网 IP，避免被本地代理 FakeIP 劫持。"""
    doh_ip = _doh_alidns_resolve(WEBVPN_HOST)
    if doh_ip:
        return doh_ip
    return resolve_real_ip(WEBVPN_HOST, fallback=WEBVPN_DEFAULT_IP)


class DirectWebVPNResolver(aiohttp.abc.AbstractResolver):
    """绕过本机 Clash/TUN FakeIP，直连 webvpn.hfut.edu.cn 及 CAS 等真实公网 IP。"""

    def __init__(self, target_ip: str = WEBVPN_DEFAULT_IP) -> None:
        self.target_ip = target_ip

    async def resolve(self, host: str, port: int = 0, family: int = 0):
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

        real_ip = await asyncio.to_thread(resolve_real_ip, host, "")
        if real_ip and real_ip != host:
            try:
                ip_obj = ipaddress.ip_address(real_ip.strip("[]"))
                if ip_obj not in ipaddress.ip_network("198.18.0.0/15"):
                    fam = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
                    if family in (0, fam):
                        return [
                            {
                                "hostname": host,
                                "host": str(ip_obj),
                                "port": port,
                                "family": fam,
                                "proto": 0,
                                "flags": socket.AI_NUMERICHOST,
                            }
                        ]
            except ValueError:
                pass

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
    ua_headers = {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
    try:
        return await _fetch_webvpn_cookie_with_mode(
            username=username,
            password=password,
            max_attempts=max_attempts,
            log=log,
            webvpn_ip=webvpn_ip,
            ssl_ctx=ssl_ctx,
            ua_headers=ua_headers,
            use_physical_bind=True,
        )
    except RuntimeError as e:
        msg = str(e)
        if "连接 WebVPN 网关失败" in msg:
            log("物理网卡绑定直连 WebVPN 失败，正在自动回退系统默认路由重试...")
            try:
                return await _fetch_webvpn_cookie_with_mode(
                    username=username,
                    password=password,
                    max_attempts=max_attempts,
                    log=log,
                    webvpn_ip=webvpn_ip,
                    ssl_ctx=ssl_ctx,
                    ua_headers=ua_headers,
                    use_physical_bind=False,
                )
            except RuntimeError as e2:
                raise RuntimeError(
                    f"{e2}\n提示：请检查当前网络是否正常（或关闭异常代理/虚拟网卡后重试），也可改用「手动粘贴 Cookie」。"
                ) from e2
        raise


async def _fetch_webvpn_cookie_with_mode(
    username: str,
    password: str,
    max_attempts: int,
    log: Callable[[str], None],
    webvpn_ip: str,
    ssl_ctx: ssl.SSLContext,
    ua_headers: dict[str, str],
    use_physical_bind: bool = True,
) -> str:
    connector_kwargs: dict = {
        "ssl": ssl_ctx,
        "force_close": False,
        "resolver": DirectWebVPNResolver(webvpn_ip),
    }
    if use_physical_bind:
        connector_kwargs["socket_factory"] = make_physical_socket_factory()
    connector = aiohttp.TCPConnector(**connector_kwargs)
    timeout = aiohttp.ClientTimeout(total=35, connect=10)

    async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=ua_headers, trust_env=False) as session:
        # 必须通过 WebVPN 自身引导并代理 /http/<cas>/cas/login 流程（直接直连 cas.hfut.edu.cn 换票会导致部分校内网段/端口超时）
        cas_url = ""
        try:
            async with session.get(f"{WEBVPN_ORIGIN}/login", allow_redirects=True):
                pass
            async with session.get(SERVICE_URL, allow_redirects=False) as r0b:
                loc0 = r0b.headers.get("Location") or ""
                if "/cas/login" in loc0:
                    cas_url = urllib.parse.urljoin(WEBVPN_ORIGIN, loc0)
        except (asyncio.TimeoutError, aiohttp.ClientError) as e:
            raise RuntimeError(f"连接 WebVPN 网关失败: {e or type(e).__name__}")

        via_webvpn_cas = bool(cas_url.startswith(WEBVPN_ORIGIN) and "/cas/login" in cas_url)
        if not via_webvpn_cas:
            cas_url = CAS_DIRECT_LOGIN
        cas_base = cas_url.split("/cas/login")[0]

        for attempt in range(1, max_attempts + 1):
            log(f"正在连接合工大统一身份认证 (第 {attempt} 次尝试)...")
            loc = ""
            try:
                async with session.get(cas_url, allow_redirects=False) as r1:
                    if r1.status in (301, 302, 303) and "ticket=" in (r1.headers.get("Location") or ""):
                        loc = urllib.parse.urljoin(WEBVPN_ORIGIN, r1.headers["Location"])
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
                    init_hdrs = {"Referer": cas_url, "X-Requested-With": "XMLHttpRequest"} if via_webvpn_cas else {}
                    async with session.get(f"{cas_base}/cas/checkInitParams", headers=init_hdrs, allow_redirects=False) as r2:
                        init_json = await r2.json(content_type=None)
                        need_captcha = bool(init_json.get("vercode", False))
                        jsess = ""
                        flavoring = ""
                        if via_webvpn_cas:
                            ts_ck = int(time.time() * 1000)
                            for cep in ("/wengine-vpn/cookie", "/cookie"):
                                async with session.get(
                                    f"{WEBVPN_ORIGIN}{cep}?method=get&host=cas.hfut.edu.cn&scheme=https&path=/cas/login&vpn_timestamp={ts_ck}"
                                ) as r_ck:
                                    ck_txt = await r_ck.text()
                                    m_flav = re.search(r"LOGIN_FLAVORING=([^;\s]+)", ck_txt)
                                    if m_flav:
                                        flavoring = m_flav.group(1)
                                        break
                            if not flavoring:
                                # 回退直连 CAS（极少数兼容场景）
                                via_webvpn_cas = False
                                cas_url = CAS_DIRECT_LOGIN
                                cas_base = cas_url.split("/cas/login")[0]
                                raise RuntimeError("WebVPN CAS 密钥获取失败，回退重连。")
                        else:
                            jsess_cookie = r2.cookies.get("JSESSIONID")
                            flav_cookie = r2.cookies.get("LOGIN_FLAVORING")
                            if not jsess_cookie or not flav_cookie:
                                raise RuntimeError("未获取到 CAS 会话密钥 (JSESSIONID / LOGIN_FLAVORING)。")
                            jsess = f"JSESSIONID={jsess_cookie.value}"
                            flavoring = flav_cookie.value

                    code = ""
                    if need_captcha:
                        ts = int(time.time() * 1000)
                        vc_hdrs = {"Referer": cas_url} if via_webvpn_cas else {"Cookie": jsess}
                        async with session.get(f"{cas_base}/cas/vercode?timestamp={ts}", headers=vc_hdrs) as r3:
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
                    post_hdrs = (
                        {"Referer": cas_url, "Origin": WEBVPN_ORIGIN}
                        if via_webvpn_cas
                        else {"Cookie": "; ".join(p for p in (sess_cookie, jsess, f"LOGIN_FLAVORING={flavoring}") if p)}
                    )
                    async with session.post(cas_url, data=form, headers=post_hdrs, allow_redirects=False) as r4:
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
                        loc = urllib.parse.urljoin(WEBVPN_ORIGIN, loc)
            except (asyncio.TimeoutError, aiohttp.ClientError, RuntimeError) as e:
                if "学号或密码错误" in str(e) or "未能获取 CAS 登录参数" in str(e):
                    raise
                if attempt == max_attempts:
                    raise RuntimeError(f"连接统一身份认证超时/异常: {e or type(e).__name__}")
                log(f"第 {attempt} 次连接 CAS 异常（{e or type(e).__name__}），正在重试...")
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
