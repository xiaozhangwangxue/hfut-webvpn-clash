"""
纯 Python AES-128 加解密与 WRD WebVPN URL/响应反向重写引擎：
- aes_ecb_encrypt: 用于合工大 CAS 统一身份认证密码加密
- wrd_encrypt_host / wrd_decrypt_host: WRD WebVPN AES-128-CFB-128 主机名加解密
- build_webvpn_url / unwrap_webvpn_url: 校园内网原始 URL 与 WebVPN URL 双向转换
- rewrite_set_cookie / rewrite_html_body: 剥离 WebVPN 注入脚本并还原真实校园域 Cookie 与跳转链接
"""

import base64
import re
from typing import Optional
from urllib.parse import urlsplit

WEBVPN_ORIGIN = "https://webvpn.hfut.edu.cn"
WEBVPN_HOST = "webvpn.hfut.edu.cn"
WEBVPN_DEFAULT_IP = "120.209.180.217"
WRD_KEY = b"wrdvpnisthebest!"
WRD_IV = b"wrdvpnisthebest!"
WRD_PREFIX_HEX = WRD_KEY.hex()

_AES_SBOX = (
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)

_WEBVPN_ABS_RE = re.compile(
    r"https?://webvpn\.hfut\.edu\.cn/(http|https)(?:-(\d+))?/(" + WRD_PREFIX_HEX + r"[0-9a-fA-F]+)",
    re.IGNORECASE,
)
_WEBVPN_REL_RE = re.compile(
    r"(?<![A-Za-z0-9_.:-])/(http|https)(?:-(\d+))?/(" + WRD_PREFIX_HEX + r"[0-9a-fA-F]+)",
    re.IGNORECASE,
)
_VPN_SCRIPT_BLOCK_RE = re.compile(
    r"<script[^>]*>\s*var\s+__vpn_hostname_data[\s\S]*?</script>",
    re.IGNORECASE,
)
_VPN_MAIN_JS_RE = re.compile(
    r'<script[^>]*src=["\'][^"\']*?/wengine-vpn/js/main\.js[^"\']*["\'][^>]*>\s*</script>',
    re.IGNORECASE,
)
_VPN_INJECT_WIN_RE = re.compile(
    r"this\.top\.vpn_inject_scripts_window\s*\(\s*this\s*\)\s*;?",
)
_VPN_EVAL_RE = re.compile(
    r'vpn_eval\s*\(\s*\(\s*function\s*\(\)\s*\{\s*\n?([\s\S]*?)\n?\s*\}\s*\)\.toString\(\)\.slice\(\s*\d+\s*,\s*-?\d+\s*\)(?:\s*,\s*(?:""|\'\'|\d+))?\s*\)\s*;?'
)
_VPN_REWRITE_JS_RE = re.compile(
    r"(?:var\s+vpn_return\s*;\s*)?eval\s*\(\s*vpn_rewrite_js\s*\(\s*\(\s*function\s*\(\)\s*\{\s*([\s\S]*?)\s*\}\s*\)\.toString\(\)\.slice\(\s*\d+\s*,\s*-?\d+\s*\)(?:\s*,\s*\d+)?\s*\)\s*\)\s*;?(?:\s*return\s+vpn_return\s*;)?"
)
_VPN_QS_HEAD_RE = re.compile(r"\?vpn-\d+(?:-[a-z0-9]+)?(?:&amp;|&)")
_VPN_QS_MID_RE = re.compile(r"(?:&amp;|&)vpn-\d+(?:-[a-z0-9]+)?\b")
_VPN_QS_SOLO_RE = re.compile(r"\?vpn-\d+(?:-[a-z0-9]+)?(?=(?:[\"'#\s<>)\],]|$))")
_VPN_PATH_PREFIX_RE = re.compile(
    r"^/(?:http|https)(?:-\d+)?/" + WRD_PREFIX_HEX + r"[0-9a-fA-F]+",
    re.IGNORECASE,
)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _expand_aes128_key(key: bytes) -> list[list[int]]:
    if len(key) != 16:
        raise RuntimeError(f"AES-128 密钥长度必须为 16 字节，当前: {len(key)}")
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [_AES_SBOX[t[(j + 1) % 4]] for j in range(4)]
            t[0] ^= _AES_RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _aes128_encrypt_block(block: bytes, w: list[list[int]]) -> bytes:
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[c][r]
    for rnd in range(1, 11):
        s = [[_AES_SBOX[s[r][c]] for c in range(4)] for r in range(4)]
        s[1] = s[1][1:] + s[1][:1]
        s[2] = s[2][2:] + s[2][:2]
        s[3] = s[3][3:] + s[3][:3]
        if rnd < 10:
            for c in range(4):
                a, b, c2, d = s[0][c], s[1][c], s[2][c], s[3][c]
                t = a ^ b ^ c2 ^ d
                s[0][c] ^= t ^ _xtime(a ^ b)
                s[1][c] ^= t ^ _xtime(b ^ c2)
                s[2][c] ^= t ^ _xtime(c2 ^ d)
                s[3][c] ^= t ^ _xtime(d ^ a)
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[4 * rnd + c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))


_WRD_ROUND_KEYS = _expand_aes128_key(WRD_KEY)


def aes_ecb_encrypt(plaintext: str, key_str: str) -> str:
    """使用 AES-128-ECB + PKCS7 加密 CAS 密码并输出 Base64。"""
    w = _expand_aes128_key(key_str.encode("utf-8"))
    raw = plaintext.encode("utf-8")
    pad = 16 - (len(raw) % 16)
    raw += bytes([pad] * pad)
    out = bytearray()
    for off in range(0, len(raw), 16):
        out.extend(_aes128_encrypt_block(raw[off : off + 16], w))
    return base64.b64encode(bytes(out)).decode("ascii")


def wrd_encrypt_host(host: str) -> str:
    """使用 WRD WebVPN AES-128-CFB-128 加密主机名，返回带前缀的十六进制串。"""
    raw = host.encode("utf-8")
    shift_reg = WRD_IV
    out = bytearray()
    for off in range(0, len(raw), 16):
        chunk = raw[off : off + 16]
        ks = _aes128_encrypt_block(shift_reg, _WRD_ROUND_KEYS)
        cipher_chunk = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(cipher_chunk)
        shift_reg = cipher_chunk
    return WRD_PREFIX_HEX + out.hex()


def wrd_decrypt_host(enc_hex: str) -> Optional[str]:
    """解密 WRD WebVPN 十六进制主机名；格式无效时返回 None。"""
    h = enc_hex.strip().lower()
    if h.startswith(WRD_PREFIX_HEX):
        h = h[len(WRD_PREFIX_HEX) :]
    if not h or len(h) % 2 != 0:
        return None
    try:
        cipher = bytes.fromhex(h)
    except ValueError:
        return None
    shift_reg = WRD_IV
    out = bytearray()
    for off in range(0, len(cipher), 16):
        chunk = cipher[off : off + 16]
        ks = _aes128_encrypt_block(shift_reg, _WRD_ROUND_KEYS)
        plain_chunk = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(plain_chunk)
        shift_reg = chunk
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_target_authority(authority: str, default_scheme: str = "http") -> tuple[str, int]:
    """解析 host[:port] 或 [ipv6]:port。"""
    default_port = 443 if default_scheme == "https" else 80
    text = authority.strip()
    if text.startswith("["):
        end = text.find("]")
        if end != -1:
            host = text[1:end]
            rest = text[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
    if ":" in text and text.count(":") == 1:
        host, port_str = text.split(":", 1)
        if port_str.isdigit():
            return host, int(port_str)
    return text, default_port


def build_webvpn_url(scheme: str, host: str, port: Optional[int], path_qs: str) -> str:
    """将原始校内 HTTP/HTTPS 请求目标映射为 WebVPN 网关完整 URL。"""
    norm_scheme = scheme.lower()
    norm_path = path_qs if path_qs.startswith("/") else f"/{path_qs}"
    if host.lower() == WEBVPN_HOST:
        return f"{WEBVPN_ORIGIN}{norm_path}"
    if port is None:
        port = 443 if norm_scheme == "https" else 80
    is_default = (norm_scheme == "http" and port == 80) or (norm_scheme == "https" and port == 443)
    prefix = f"/{norm_scheme}" if is_default else f"/{norm_scheme}-{port}"
    return f"{WEBVPN_ORIGIN}{prefix}/{wrd_encrypt_host(host)}{norm_path}"


def _format_origin(scheme: str, port_str: Optional[str], enc_hex: str) -> Optional[str]:
    host = wrd_decrypt_host(enc_hex)
    if not host:
        return None
    norm_scheme = scheme.lower()
    if ":" in host and not host.startswith("["):
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    if port_str:
        port = int(port_str)
        if (norm_scheme == "http" and port != 80) or (norm_scheme == "https" and port != 443):
            return f"{norm_scheme}://{host_fmt}:{port}"
    return f"{norm_scheme}://{host_fmt}"


def unwrap_webvpn_url(url: str) -> str:
    """将 WebVPN Location / URL 还原为原始校内地址。"""
    if not url:
        return url

    def _repl(match: re.Match[str]) -> str:
        origin = _format_origin(match.group(1), match.group(2), match.group(3))
        return origin if origin else match.group(0)

    out = _WEBVPN_ABS_RE.sub(_repl, url)
    if out.startswith("/http/") or out.startswith("/http-") or out.startswith("/https/") or out.startswith("/https-"):
        out = _WEBVPN_REL_RE.sub(_repl, out, count=1)
    elif out.startswith("/"):
        # 若只是相对路径本身（例如 /login），不做额外替换
        pass
    return out


def is_webvpn_login_redirect(status: int, location: str) -> bool:
    if not (300 <= status < 400) or not location:
        return False
    parts = urlsplit(location)
    if parts.netloc and parts.netloc.lower() != WEBVPN_HOST:
        return False
    return parts.path.startswith("/login") or "/wengine-vpn/login" in parts.path


def rewrite_set_cookie(cookie_hdr: str, target_host: str, target_scheme: str) -> Optional[str]:
    """重写 WebVPN 返回的 Set-Cookie，避免票据泄露并确保校内 HTTP 站点可持久化 Cookie。"""
    if not cookie_hdr:
        return None
    segments = [seg.strip() for seg in cookie_hdr.split(";")]
    if not segments or "=" not in segments[0]:
        return None
    name_val = segments[0]
    cookie_name = name_val.split("=", 1)[0].strip()
    if cookie_name == "wengine_vpn_ticketwebvpn_hfut_edu_cn":
        return None

    new_attrs: list[str] = [name_val]
    for attr in segments[1:]:
        if not attr:
            continue
        low = attr.lower()
        if low.startswith("domain="):
            dom = attr.split("=", 1)[1].strip().lstrip(".")
            if dom == WEBVPN_HOST:
                # 剥离 WebVPN 域限制，按 host-only 绑定到当前目标主机
                continue
            new_attrs.append(attr)
        elif low.startswith("path="):
            p_val = attr.split("=", 1)[1].strip()
            cleaned = _VPN_PATH_PREFIX_RE.sub("", p_val)
            if not cleaned.startswith("/"):
                cleaned = "/" + cleaned
            new_attrs.append(f"Path={cleaned}")
        elif low == "secure" and target_scheme.lower() == "http":
            continue
        else:
            new_attrs.append(attr)
    return "; ".join(new_attrs)


def _unwrap_vpn_text(text: str, is_html: bool = False) -> str:
    if is_html:
        text = _VPN_SCRIPT_BLOCK_RE.sub("", text)
        text = _VPN_MAIN_JS_RE.sub("", text)
        text = _VPN_INJECT_WIN_RE.sub("", text)
        text = _VPN_REWRITE_JS_RE.sub(lambda m: m.group(1), text)

    text = _VPN_EVAL_RE.sub(lambda m: m.group(1), text)

    def _repl(match: re.Match[str]) -> str:
        origin = _format_origin(match.group(1), match.group(2), match.group(3))
        return origin if origin else match.group(0)

    text = _WEBVPN_ABS_RE.sub(_repl, text)
    text = _WEBVPN_REL_RE.sub(_repl, text)
    text = _VPN_QS_HEAD_RE.sub("?", text)
    text = _VPN_QS_MID_RE.sub("", text)
    text = _VPN_QS_SOLO_RE.sub("", text)
    return text


def rewrite_html_body(html_bytes: bytes, charset: str = "utf-8") -> bytes:
    """剥离 WebVPN 注入脚本/vpn_eval 封装并还原页面内嵌的 /http/<hex> 链接（按字节保真兼容 UTF-8 与 GBK）。"""
    text = html_bytes.decode("latin-1")
    return _unwrap_vpn_text(text, is_html=True).encode("latin-1")


def rewrite_asset_body(body_bytes: bytes, content_type: str = "") -> bytes:
    """剥离 WebVPN 对 JS/CSS 资源注入的 vpn_eval 包装与 /http/<hex> 地址重写。"""
    low = content_type.lower()
    if "html" in low:
        return rewrite_html_body(body_bytes)
    text = body_bytes.decode("latin-1")
    return _unwrap_vpn_text(text, is_html=False).encode("latin-1")
