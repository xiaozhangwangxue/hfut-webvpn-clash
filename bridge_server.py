"""
统一异步本地网关与订阅内核（单端口同时承载 HTTP / HTTPS-CONNECT-MITM / SOCKS5 / WebSocket / Web 控制台）：
- 探测首字节自动分流 SOCKS5 (0x05)、HTTP CONNECT（自动识别内部 TLS 0x16 或明文 HTTP，兼容 FlClash TUN 模式）、普通 HTTP 代理与本地控制台/订阅接口
- 将所有校内 HTTP/HTTPS 请求透明加密映射为 WebVPN 请求，自动附带 Cookie 并在 302 过期时单飞无感续期
- 自动反向重写 Location 重定向、Set-Cookie 域属性与 HTML 内嵌链接，使 Chrome / FlClash / curl 透明直连校园内网
"""

import asyncio
import base64
import json
import secrets
import socket
import ssl
import struct
import time
from collections import deque
from pathlib import Path
from typing import Awaitable, Callable, Optional
from urllib.parse import parse_qs, urlsplit

from aiohttp import ClientError, ClientSession, ClientTimeout, TCPConnector

from auth_helper import DirectWebVPNResolver, resolve_real_ip
from cert_manager import CertManager
from clash_profiles import (
    build_clash_yaml,
    build_flclash_override_js,
    build_import_links,
    build_pac_js,
    build_provider_yaml,
    is_campus_host,
)
from wrdvpn_cipher import (
    WEBVPN_DEFAULT_IP,
    WEBVPN_HOST,
    WEBVPN_ORIGIN,
    build_webvpn_url,
    is_webvpn_login_redirect,
    parse_target_authority,
    rewrite_html_body,
    rewrite_set_cookie,
    unwrap_webvpn_url,
)

HOP_BY_HOP_REQ = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "accept-encoding",
}

HOP_BY_HOP_RESP = {
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
}

HTTP_METHODS_PREFIXES = (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC")


class AsyncStreamAdapter:
    """统一封装明文 StreamReader/Writer 与 MemoryBIO TLS 流，提供一致的按行/定长/块读写接口。"""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        initial_buf: bytes = b"",
        ssl_ctx: Optional[ssl.SSLContext] = None,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._plain_buf = bytearray(initial_buf)
        self._ssl_obj: Optional[ssl.SSLObject] = None
        self._in_bio: Optional[ssl.MemoryBIO] = None
        self._out_bio: Optional[ssl.MemoryBIO] = None
        self._ssl_ctx = ssl_ctx
        self._eof = False

    async def handshake_if_tls(self) -> None:
        if not self._ssl_ctx:
            return
        self._in_bio = ssl.MemoryBIO()
        self._out_bio = ssl.MemoryBIO()
        if self._plain_buf:
            self._in_bio.write(bytes(self._plain_buf))
            self._plain_buf.clear()
        self._ssl_obj = self._ssl_ctx.wrap_bio(self._in_bio, self._out_bio, server_side=True)

        while True:
            try:
                self._ssl_obj.do_handshake()
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()
                return
            except ssl.SSLWantReadError:
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()
                chunk = await asyncio.wait_for(self._reader.read(16384), timeout=15.0)
                if not chunk:
                    raise EOFError("TLS handshake EOF")
                self._in_bio.write(chunk)
            except ssl.SSLWantWriteError:
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()

    async def _recv_decrypted(self, timeout: float = 120.0) -> bytes:
        if self._eof:
            return b""
        if self._ssl_obj is None:
            chunk = await asyncio.wait_for(self._reader.read(32768), timeout=timeout)
            if not chunk:
                self._eof = True
            return chunk

        assert self._in_bio is not None and self._out_bio is not None
        while True:
            try:
                data = self._ssl_obj.read(32768)
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()
                if not data:
                    self._eof = True
                return data
            except ssl.SSLWantReadError:
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()
                raw = await asyncio.wait_for(self._reader.read(32768), timeout=timeout)
                if not raw:
                    self._in_bio.write_eof()
                    self._eof = True
                    return b""
                self._in_bio.write(raw)
            except ssl.SSLZeroReturnError:
                self._eof = True
                return b""

    async def read_more(self, timeout: float = 120.0) -> bytes:
        if self._plain_buf:
            data = bytes(self._plain_buf)
            self._plain_buf.clear()
            return data
        return await self._recv_decrypted(timeout=timeout)

    async def read_until(self, delimiter: bytes, max_bytes: int = 131072) -> bytes:
        while True:
            idx = self._plain_buf.find(delimiter)
            if idx != -1:
                end = idx + len(delimiter)
                res = bytes(self._plain_buf[:end])
                del self._plain_buf[:end]
                return res
            if len(self._plain_buf) > max_bytes:
                raise ValueError("HTTP header too large")
            chunk = await self._recv_decrypted()
            if not chunk:
                if self._plain_buf:
                    res = bytes(self._plain_buf)
                    self._plain_buf.clear()
                    return res
                return b""
            self._plain_buf.extend(chunk)

    async def read_exact(self, n: int) -> bytes:
        while len(self._plain_buf) < n:
            chunk = await self._recv_decrypted()
            if not chunk:
                res = bytes(self._plain_buf)
                self._plain_buf.clear()
                return res
            self._plain_buf.extend(chunk)
        res = bytes(self._plain_buf[:n])
        del self._plain_buf[:n]
        return res

    async def read_line(self) -> bytes:
        return await self.read_until(b"\r\n")

    async def write(self, data: bytes) -> None:
        if not data:
            return
        if self._ssl_obj is None:
            self._writer.write(data)
            return
        assert self._out_bio is not None and self._in_bio is not None
        view = memoryview(data)
        sent = 0
        while sent < len(view):
            try:
                n = self._ssl_obj.write(view[sent:])
                sent += n
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
            except ssl.SSLWantWriteError:
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()
            except ssl.SSLWantReadError:
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
                    await self._writer.drain()
                raw = await asyncio.wait_for(self._reader.read(16384), timeout=30.0)
                if not raw:
                    raise EOFError("TLS write EOF")
                self._in_bio.write(raw)

    async def drain(self) -> None:
        if self._ssl_obj is not None and self._out_bio is not None:
            out = self._out_bio.read()
            if out:
                self._writer.write(out)
        await self._writer.drain()

    async def close(self) -> None:
        try:
            if self._ssl_obj is not None and self._out_bio is not None:
                try:
                    self._ssl_obj.unwrap()
                except Exception:
                    pass
                out = self._out_bio.read()
                if out:
                    self._writer.write(out)
        except Exception:
            pass
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass


def _parse_http_head(raw_head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    text = raw_head.decode("latin-1")
    lines = text.split("\r\n")
    req_line = lines[0].strip()
    parts = req_line.split(" ", 2)
    if len(parts) < 3:
        raise ValueError(f"Invalid HTTP request line: {req_line!r}")
    method, target, version = parts[0].upper(), parts[1], parts[2]
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return method, target, version, headers


async def _read_http_body(stream: AsyncStreamAdapter, headers: list[tuple[str, str]]) -> bytes:
    hmap = {k.lower(): v for k, v in headers}
    if "chunked" in hmap.get("transfer-encoding", "").lower():
        chunks = bytearray()
        while True:
            size_line = await stream.read_line()
            if not size_line:
                break
            size_hex = size_line.split(b";", 1)[0].strip()
            size = int(size_hex, 16)
            if size == 0:
                while True:
                    trailer = await stream.read_line()
                    if not trailer or trailer == b"\r\n":
                        break
                break
            chunks.extend(await stream.read_exact(size))
            await stream.read_exact(2)
        return bytes(chunks)

    cl_str = hmap.get("content-length")
    if cl_str and cl_str.isdigit():
        cl = int(cl_str)
        if cl > 0:
            return await stream.read_exact(cl)
    return b""


def _extract_charset(content_type: str) -> str:
    low = content_type.lower()
    if "charset=" in low:
        val = low.split("charset=", 1)[1].split(";", 1)[0].strip().strip("\"'")
        if val:
            return val
    return "utf-8"


def _is_loopback_ip(peer_ip: str) -> bool:
    return peer_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")


class BridgeServer:
    def __init__(
        self,
        get_cookie: Callable[[], str],
        cert_manager: CertManager,
        refresh_cookie_cb: Optional[Callable[[], Awaitable[Optional[str]]]] = None,
        console_html_path: Optional[Path] = None,
        log_cb: Optional[Callable[[str], None]] = None,
        webvpn_ip: str = WEBVPN_DEFAULT_IP,
        include_academic: bool = True,
        allow_lan: bool = False,
        auth_token: str = "",
        get_status_cb: Optional[Callable[[], dict]] = None,
        lan_ip_cb: Optional[Callable[[], str]] = None,
    ) -> None:
        self.get_cookie = get_cookie
        self.cert_manager = cert_manager
        self.refresh_cookie_cb = refresh_cookie_cb
        self.console_html_path = console_html_path
        self.log_cb = log_cb or (lambda msg: print(msg, flush=True))
        self.webvpn_ip = webvpn_ip
        self.include_academic = include_academic
        self.allow_lan = allow_lan
        self.auth_token = auth_token
        self.get_status_cb = get_status_cb
        self.lan_ip_cb = lan_ip_cb

        self.host = "127.0.0.1"
        self.port = 8790
        self._server: Optional[asyncio.AbstractServer] = None
        self._session: Optional[ClientSession] = None
        self._refresh_lock = asyncio.Lock()
        self._last_refresh_fail_ts = 0.0

        self.total_requests = 0
        self.ok_requests = 0
        self.bytes_proxied = 0
        self.recent_traffic: deque[dict] = deque(maxlen=60)
        self._tls_warn_ts: dict[str, float] = {}

    def _log(self, msg: str) -> None:
        try:
            self.log_cb(msg)
        except Exception:
            pass

    def _record_traffic(self, method: str, url: str, status: int, ms: int, size: int) -> None:
        self.total_requests += 1
        if 100 <= status < 400:
            self.ok_requests += 1
        self.bytes_proxied += size
        self.recent_traffic.appendleft(
            {
                "time": time.strftime("%H:%M:%S"),
                "method": method,
                "url": url,
                "status": status,
                "ms": ms,
                "bytes": size,
            }
        )

    def _effective_host(self, req_host_hdr: str = "") -> str:
        if req_host_hdr:
            h, _ = parse_target_authority(req_host_hdr, "http")
            if h:
                return h
        if self.allow_lan and self.lan_ip_cb:
            return self.lan_ip_cb()
        return "127.0.0.1"

    def _current_links(self, host: str = "127.0.0.1", include_academic: Optional[bool] = None) -> dict[str, str]:
        acad = self.include_academic if include_academic is None else include_academic
        lan_ip = (self.lan_ip_cb() if self.lan_ip_cb else "") if self.allow_lan else ""
        return build_import_links(
            host=host,
            port=self.port,
            include_academic=acad,
            token=self.auth_token,
            lan_host=lan_ip,
        )

    async def _try_refresh_cookie(self, stale_cookie: str = "") -> Optional[str]:
        if not self.refresh_cookie_cb:
            return None
        async with self._refresh_lock:
            latest = self.get_cookie()
            if latest and stale_cookie and latest != stale_cookie:
                return latest
            if (time.monotonic() - self._last_refresh_fail_ts) < 20.0:
                return None
            self._log("检测到 WebVPN 登录态过期，正在自动重新登录刷新 Cookie...")
            new_ck = await self.refresh_cookie_cb()
            if not new_ck:
                self._last_refresh_fail_ts = time.monotonic()
            else:
                self._last_refresh_fail_ts = 0.0
            return new_ck

    async def _ensure_cookie(self) -> str:
        ck = self.get_cookie()
        if ck:
            return ck
        return (await self._try_refresh_cookie("")) or ""

    def _check_proxy_auth(self, peer_ip: str, headers: list[tuple[str, str]]) -> bool:
        if not self.auth_token or _is_loopback_ip(peer_ip):
            return True
        for k, v in headers:
            if k.lower() == "proxy-authorization" and v.lower().startswith("basic "):
                try:
                    raw = base64.b64decode(v.split(" ", 1)[1].strip()).decode("utf-8")
                    _, pwd = raw.split(":", 1)
                    return secrets.compare_digest(pwd, self.auth_token)
                except Exception:
                    return False
        return False

    def _check_query_token(self, peer_ip: str, query_str: str) -> bool:
        if not self.auth_token or _is_loopback_ip(peer_ip):
            return True
        qs = parse_qs(query_str)
        tok = (qs.get("token") or [""])[0]
        return bool(tok and secrets.compare_digest(tok, self.auth_token))

    async def _send_http_error(
        self, stream: AsyncStreamAdapter, status: int, reason: str, message: str
    ) -> None:
        body = json.dumps({"error": message, "code": status}, ensure_ascii=False).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin-1")
        await stream.write(head + body)
        await stream.drain()

    async def _send_simple_http(
        self,
        stream: AsyncStreamAdapter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: Optional[list[tuple[str, str]]] = None,
    ) -> None:
        hdrs = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            ("Access-Control-Allow-Origin", "*"),
            ("Cache-Control", "no-store"),
            ("Connection", "close"),
        ]
        if extra_headers:
            hdrs.extend(extra_headers)
        lines = [f"HTTP/1.1 {status} {reason}"] + [f"{k}: {v}" for k, v in hdrs]
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        await stream.write(head + body)
        await stream.drain()

    async def _splice_direct_tcp(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: str,
        port: int,
        initial_bytes: bytes = b"",
    ) -> None:
        """对非校内公网域名（如 FlClash 测速 www.gstatic.com）或 webvpn/cas 自身做零 MITM 原生 TCP 透传。"""
        if host.lower() == WEBVPN_HOST and self.webvpn_ip:
            remote_host = self.webvpn_ip
        else:
            remote_host = await asyncio.to_thread(resolve_real_ip, host, host)
        rem_r, rem_w = await asyncio.wait_for(asyncio.open_connection(remote_host, port), timeout=10.0)
        if initial_bytes:
            rem_w.write(initial_bytes)
            await rem_w.drain()

        async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await src.read(32768)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        await asyncio.gather(_pipe(reader, rem_w), _pipe(rem_r, writer), return_exceptions=True)

    async def _handle_websocket_upgrade(
        self,
        stream: AsyncStreamAdapter,
        scheme: str,
        host: str,
        port: int,
        path_qs: str,
        headers: list[tuple[str, str]],
        cookie: str,
    ) -> None:
        """通过原生 TLS 隧道向 WebVPN 发起 HTTP/1.1 WebSocket 握手并双向透传帧。"""
        webvpn_url = build_webvpn_url(scheme, host, port, path_qs)
        parts = urlsplit(webvpn_url)
        vpn_path = parts.path + (f"?{parts.query}" if parts.query else "")

        ssl_ctx = ssl.create_default_context()
        try:
            import certifi

            ssl_ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            pass

        rem_r, rem_w = await asyncio.wait_for(
            asyncio.open_connection(self.webvpn_ip or WEBVPN_HOST, 443, ssl=ssl_ctx, server_hostname=WEBVPN_HOST),
            timeout=10.0,
        )
        req_lines = [f"GET {vpn_path} HTTP/1.1", f"Host: {WEBVPN_HOST}", f"Origin: {WEBVPN_ORIGIN}"]
        existing_ck = ""
        for k, v in headers:
            lk = k.lower()
            if lk in ("host", "origin"):
                continue
            if lk == "cookie":
                existing_ck = v
                continue
            req_lines.append(f"{k}: {v}")
        merged_ck = f"{cookie}; {existing_ck}" if existing_ck else cookie
        req_lines.append(f"Cookie: {merged_ck}")
        rem_w.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1"))
        await rem_w.drain()

        async def _c2u() -> None:
            try:
                while True:
                    data = await stream.read_more(timeout=300.0)
                    if not data:
                        break
                    rem_w.write(data)
                    await rem_w.drain()
            except Exception:
                pass
            finally:
                try:
                    rem_w.close()
                except Exception:
                    pass

        async def _u2c() -> None:
            try:
                while True:
                    data = await asyncio.wait_for(rem_r.read(32768), timeout=300.0)
                    if not data:
                        break
                    await stream.write(data)
                    await stream.drain()
            except Exception:
                pass

        await asyncio.gather(_c2u(), _u2c(), return_exceptions=True)

    async def _forward_http_exchange(
        self,
        stream: AsyncStreamAdapter,
        scheme: str,
        host: str,
        port: int,
        method: str,
        path_qs: str,
        headers: list[tuple[str, str]],
        body: bytes,
    ) -> bool:
        """执行单次 HTTP/HTTPS 请求转发（校内走 WebVPN 透明重写，非校内公网直连透传）；返回是否保持 keep-alive。"""
        assert self._session is not None
        t0 = time.monotonic()

        via_webvpn = is_campus_host(host, include_academic=self.include_academic)
        hmap_low = {k.lower(): v for k, v in headers}
        client_close = "close" in hmap_low.get("connection", "").lower()
        req_headers: dict[str, str] = {}
        client_cookie = ""

        if via_webvpn:
            cookie = await self._ensure_cookie()
            if not cookie:
                await self._send_http_error(stream, 503, "Service Unavailable", "尚未登录 WebVPN，请先在桌面端登录获取 Cookie。")
                return False

            if path_qs.startswith("/wengine-vpn/"):
                target_url = f"{WEBVPN_ORIGIN}{path_qs}"
            else:
                target_url = build_webvpn_url(scheme, host, port, path_qs)

            if "websocket" in hmap_low.get("upgrade", "").lower():
                await self._handle_websocket_upgrade(stream, scheme, host, port, path_qs, headers, cookie)
                self._record_traffic("WS", f"{scheme}://{host}:{port}{path_qs}", 101, int((time.monotonic() - t0) * 1000), 0)
                return False

            for k, v in headers:
                lk = k.lower()
                if lk in HOP_BY_HOP_REQ:
                    continue
                if lk == "cookie":
                    client_cookie = v
                    continue
                if lk == "origin":
                    req_headers["Origin"] = WEBVPN_ORIGIN
                    continue
                if lk == "referer":
                    ref = urlsplit(v)
                    if ref.scheme in ("http", "https") and ref.netloc:
                        rh, rp = parse_target_authority(ref.netloc, ref.scheme)
                        rpath = ref.path + (f"?{ref.query}" if ref.query else "")
                        req_headers["Referer"] = build_webvpn_url(ref.scheme, rh, rp, rpath or "/")
                    continue
                req_headers[k] = v

            req_headers["Cookie"] = f"{cookie}; {client_cookie}" if client_cookie else cookie
        else:
            cookie = ""
            real_ip = await asyncio.to_thread(resolve_real_ip, host, host)
            is_def = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            host_hdr = host if is_def else f"{host}:{port}"
            ip_fmt = f"[{real_ip}]" if ":" in real_ip and not real_ip.startswith("[") else real_ip
            target_url = f"{scheme}://{ip_fmt}:{port}{path_qs}"
            for k, v in headers:
                if k.lower() not in HOP_BY_HOP_REQ:
                    req_headers[k] = v
            req_headers["Host"] = host_hdr

        # 统一禁用上游压缩，既便于流式透传字节一致，也避免压缩正文损坏或分块重算复杂化
        req_headers["Accept-Encoding"] = "identity"

        display_url = f"{scheme}://{host}" + (
            f":{port}" if not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)) else ""
        ) + path_qs

        for attempt in range(2):
            try:
                async with self._session.request(
                    method=method,
                    url=target_url,
                    headers=req_headers,
                    data=body if body else None,
                    allow_redirects=False,
                ) as upstream:
                    loc = upstream.headers.get("Location") or ""
                    if via_webvpn and is_webvpn_login_redirect(upstream.status, loc):
                        if attempt == 0:
                            new_ck = await self._try_refresh_cookie(cookie)
                            if new_ck:
                                cookie = new_ck
                                req_headers["Cookie"] = f"{cookie}; {client_cookie}" if client_cookie else cookie
                                continue
                        await self._send_http_error(
                            stream, 401, "Unauthorized", "WebVPN 登录态已过期，请刷新或重新登录。"
                        )
                        self._record_traffic(method, display_url, 401, int((time.monotonic() - t0) * 1000), 0)
                        return False

                    resp_hdrs: list[tuple[str, str]] = []
                    for k, v in upstream.headers.items():
                        lk = k.lower()
                        if lk in HOP_BY_HOP_RESP or lk == "set-cookie":
                            continue
                        if lk == "location" and via_webvpn:
                            resp_hdrs.append((k, unwrap_webvpn_url(v)))
                            continue
                        resp_hdrs.append((k, v))

                    for raw_sc in upstream.headers.getall("Set-Cookie", []):
                        rewritten_sc = rewrite_set_cookie(raw_sc, host, scheme) if via_webvpn else raw_sc
                        if rewritten_sc:
                            resp_hdrs.append(("Set-Cookie", rewritten_sc))

                    ctype = upstream.headers.get("Content-Type") or ""
                    is_html = via_webvpn and "text/html" in ctype.lower()
                    orig_cl = upstream.headers.get("Content-Length")

                    if is_html and method != "HEAD" and (orig_cl is None or (orig_cl.isdigit() and int(orig_cl) <= 4 * 1024 * 1024)):
                        raw_body = await upstream.read()
                        if len(raw_body) <= 4 * 1024 * 1024:
                            raw_body = rewrite_html_body(raw_body, _extract_charset(ctype))
                        resp_hdrs.append(("Content-Length", str(len(raw_body))))
                        resp_hdrs.append(("Connection", "close" if client_close else "keep-alive"))
                        head_bytes = (
                            f"HTTP/1.1 {upstream.status} {upstream.reason or 'OK'}\r\n"
                            + "\r\n".join(f"{k}: {v}" for k, v in resp_hdrs)
                            + "\r\n\r\n"
                        ).encode("latin-1")
                        await stream.write(head_bytes + raw_body)
                        await stream.drain()
                        ms = int((time.monotonic() - t0) * 1000)
                        self._record_traffic(method, display_url, upstream.status, ms, len(raw_body))
                        return not client_close

                    # 流式响应：若已知精确长度则保留 Content-Length，否则采用 HTTP/1.1 chunked
                    use_chunked = False
                    if method != "HEAD":
                        if orig_cl and orig_cl.isdigit():
                            resp_hdrs.append(("Content-Length", orig_cl))
                        else:
                            use_chunked = True
                            resp_hdrs.append(("Transfer-Encoding", "chunked"))
                    else:
                        resp_hdrs.append(("Content-Length", "0"))
                    resp_hdrs.append(("Connection", "close" if client_close else "keep-alive"))

                    head_bytes = (
                        f"HTTP/1.1 {upstream.status} {upstream.reason or 'OK'}\r\n"
                        + "\r\n".join(f"{k}: {v}" for k, v in resp_hdrs)
                        + "\r\n\r\n"
                    ).encode("latin-1")
                    await stream.write(head_bytes)
                    await stream.drain()

                    sent_bytes = 0
                    if method != "HEAD":
                        async for chunk in upstream.content.iter_any():
                            if not chunk:
                                continue
                            sent_bytes += len(chunk)
                            if use_chunked:
                                await stream.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                            else:
                                await stream.write(chunk)
                            await stream.drain()
                        if use_chunked:
                            await stream.write(b"0\r\n\r\n")
                            await stream.drain()

                    ms = int((time.monotonic() - t0) * 1000)
                    self._record_traffic(method, display_url, upstream.status, ms, sent_bytes)
                    return not client_close
            except (ClientError, asyncio.TimeoutError) as e:
                if attempt == 0:
                    await asyncio.sleep(0.25)
                    continue
                err = str(e or type(e).__name__)
                await self._send_http_error(stream, 502, "Bad Gateway", f"WebVPN 上游请求失败: {err}")
                self._record_traffic(method, display_url, 502, int((time.monotonic() - t0) * 1000), 0)
                return False

        return False

    async def _serve_http_over_tunnel(
        self, stream: AsyncStreamAdapter, scheme: str, host: str, port: int
    ) -> None:
        while True:
            try:
                raw_head = await stream.read_until(b"\r\n\r\n")
            except Exception:
                break
            if not raw_head:
                break
            try:
                method, target, _, headers = _parse_http_head(raw_head)
                body = await _read_http_body(stream, headers)
            except Exception:
                break

            path_qs = target if target.startswith("/") else (urlsplit(target).path + (f"?{urlsplit(target).query}" if urlsplit(target).query else "") or "/")
            keep = await self._forward_http_exchange(stream, scheme, host, port, method, path_qs, headers, body)
            if not keep:
                break

    async def _tunnel_after_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        host: str,
        port: int,
        initial_buf: bytes = b"",
    ) -> None:
        if initial_buf:
            peek = initial_buf
        else:
            try:
                peek = await asyncio.wait_for(reader.read(4096), timeout=4.0)
            except Exception:
                writer.close()
                return
        if not peek:
            writer.close()
            return

        # 非校内目标（如 FlClash 测速 www.gstatic.com:443、日常公网网站）及 webvpn/cas 自身：直接原生透传，不做 MITM
        if not is_campus_host(host, include_academic=self.include_academic):
            await self._splice_direct_tcp(reader, writer, host, port, initial_bytes=peek)
            return

        # 0x16 = TLS ClientHello -> 按需签发主机叶证书执行本地 HTTPS MITM，再映射为 WebVPN /https/
        if peek[0] == 0x16:
            ssl_ctx = await asyncio.to_thread(self.cert_manager.get_server_ssl_context, host)
            stream = AsyncStreamAdapter(reader, writer, initial_buf=peek, ssl_ctx=ssl_ctx)
            try:
                await stream.handshake_if_tls()
                await self._serve_http_over_tunnel(stream, "https", host, port)
            except Exception as e:
                err_txt = str(e or type(e).__name__)
                if "BAD_CERTIFICATE" in err_txt or "CERTIFICATE_UNKNOWN" in err_txt:
                    now_ts = time.monotonic()
                    if now_ts - self._tls_warn_ts.get(host, 0.0) > 10.0:
                        self._tls_warn_ts[host] = now_ts
                        self._log(
                            f"提示：{host} 的 HTTPS 证书尚未被系统信任，请点击界面右下「一键信任根证书 (支持 HTTPS)」后重试。"
                        )
                else:
                    self._log(f"HTTPS 隧道关闭 ({host}:{port}): {err_txt}")
            finally:
                await stream.close()
            return

        # 隧道内明文 HTTP 请求（例如 FlClash TUN 模式截取 TCP 80 端口后发起 CONNECT ip:80）
        if any(peek.upper().startswith(p) for p in HTTP_METHODS_PREFIXES):
            stream = AsyncStreamAdapter(reader, writer, initial_buf=peek, ssl_ctx=None)
            try:
                await self._serve_http_over_tunnel(stream, "http", host, port)
            finally:
                await stream.close()
            return

        self._log(f"已忽略非 HTTP/HTTPS 协议请求: {host}:{port}（WebVPN 仅支持 HTTP/HTTPS/WebSocket）")
        writer.close()

    async def _handle_socks5(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer_ip: str
    ) -> None:
        try:
            nmethods_b = await asyncio.wait_for(reader.readexactly(1), timeout=5.0)
            nmethods = nmethods_b[0]
            methods = await asyncio.wait_for(reader.readexactly(nmethods), timeout=5.0)

            require_auth = bool(self.auth_token and not _is_loopback_ip(peer_ip))
            if require_auth:
                if 0x02 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    writer.close()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                ver = (await reader.readexactly(1))[0]
                ulen = (await reader.readexactly(1))[0]
                _ = await reader.readexactly(ulen)
                plen = (await reader.readexactly(1))[0]
                pwd = (await reader.readexactly(plen)).decode("utf-8", errors="ignore")
                if ver != 0x01 or not secrets.compare_digest(pwd, self.auth_token):
                    writer.write(b"\x01\x01")
                    await writer.drain()
                    writer.close()
                    return
                writer.write(b"\x01\x00")
                await writer.drain()
            else:
                writer.write(b"\x05\x00")
                await writer.drain()

            req_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=5.0)
            ver, cmd, _, atyp = req_hdr
            if ver != 0x05 or cmd != 0x01:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            if atyp == 0x01:
                dst_host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
            elif atyp == 0x03:
                dlen = (await reader.readexactly(1))[0]
                dst_host = (await reader.readexactly(dlen)).decode("utf-8", errors="ignore")
            elif atyp == 0x04:
                dst_host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            dst_port = struct.unpack("!H", await reader.readexactly(2))[0]
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
        except Exception:
            writer.close()
            return

        await self._tunnel_after_connect(reader, writer, dst_host, dst_port)

    async def _run_probe(self) -> dict:
        assert self._session is not None
        ck = await self._ensure_cookie()
        if not ck:
            return {"ok": False, "error": "尚未登录 WebVPN，请先登录获取 Cookie。"}
        t0 = time.monotonic()
        try:
            async with self._session.get(
                f"{WEBVPN_ORIGIN}/user/portal_groups",
                headers={"Cookie": ck},
                allow_redirects=False,
                timeout=ClientTimeout(total=10),
            ) as resp:
                ms = int((time.monotonic() - t0) * 1000)
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    groups = len(data.get("data") or [])
                    return {
                        "ok": True,
                        "status": resp.status,
                        "latency_ms": ms,
                        "portal_groups": groups,
                        "message": f"WebVPN 网关连通正常（{ms} ms，校内资源分组 {groups} 个）",
                    }
                return {"ok": False, "status": resp.status, "latency_ms": ms, "message": f"返回 HTTP {resp.status}"}
        except Exception as e:
            return {"ok": False, "error": str(e or type(e).__name__)}

    async def _handle_local_http(
        self,
        stream: AsyncStreamAdapter,
        peer_ip: str,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
    ) -> None:
        parts = urlsplit(target)
        path = parts.path
        qs = parse_qs(parts.query)
        hmap = {k.lower(): v for k, v in headers}
        eff_host = self._effective_host(hmap.get("host", ""))
        acad = self.include_academic if qs.get("academic", [""])[0] != "0" else False

        if method == "OPTIONS":
            await self._send_simple_http(
                stream,
                204,
                "No Content",
                b"",
                extra_headers=[
                    ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
                    ("Access-Control-Allow-Headers", "*"),
                ],
            )
            return

        if path == "/health":
            ca_trusted = await asyncio.to_thread(self.cert_manager.is_ca_trusted)
            payload = {
                "ok": True,
                "has_cookie": bool(self.get_cookie()),
                "ca_trusted": ca_trusted,
                "webvpn_ip": self.webvpn_ip,
                "port": self.port,
                "requests_total": self.total_requests,
                "requests_ok": self.ok_requests,
            }
            await self._send_simple_http(
                stream, 200, "OK", json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"
            )
            return

        if path == "/ca.crt":
            ca_bytes = self.cert_manager.ca_cert_path.read_bytes()
            await self._send_simple_http(
                stream,
                200,
                "OK",
                ca_bytes,
                "application/x-x509-ca-cert",
                extra_headers=[("Content-Disposition", 'attachment; filename="hfut-webvpn-ca.crt"')],
            )
            return

        if path == "/api/qr":
            import io
            import qrcode

            links_now = self._current_links(host=eff_host, include_academic=acad)
            text = (qs.get("text") or [links_now.get("lan_sub_url") or links_now["sub_url"]])[0]
            qr = qrcode.QRCode(border=2, box_size=8)
            qr.add_data(text)
            qr.make(fit=True)
            img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            await self._send_simple_http(stream, 200, "OK", buf.getvalue(), "image/png")
            return

        if path in ("/assets/app.png", "/favicon.png") and self.console_html_path:
            icon = self.console_html_path.parent / "assets" / "app.png"
            if icon.exists():
                await self._send_simple_http(stream, 200, "OK", icon.read_bytes(), "image/png")
                return

        # 订阅与配置链接校验远程 Token（本机 loopback 免校验）
        if path.startswith("/sub/") or path == "/proxy.pac" or path.startswith("/api/"):
            if not self._check_query_token(peer_ip, parts.query):
                await self._send_http_error(stream, 403, "Forbidden", "缺少或无效的访问令牌 (token)。")
                return

        if path == "/sub/clash.yaml":
            yaml_tok = self.auth_token if (self.auth_token and not _is_loopback_ip(eff_host) and eff_host != "localhost") else ""
            yaml_txt = build_clash_yaml(eff_host, self.port, include_academic=acad, auth_token=yaml_tok)
            await self._send_simple_http(
                stream,
                200,
                "OK",
                yaml_txt.encode("utf-8"),
                "text/yaml; charset=utf-8",
                extra_headers=[
                    ("Content-Disposition", 'inline; filename="hfut-campus-clash.yaml"'),
                    ("profile-update-interval", "24"),
                    ("subscription-userinfo", "upload=0; download=0; total=1099511627776; expire=4102415999"),
                ],
            )
            return

        if path == "/sub/provider.yaml":
            yaml_tok = self.auth_token if (self.auth_token and not _is_loopback_ip(eff_host) and eff_host != "localhost") else ""
            yaml_txt = build_provider_yaml(eff_host, self.port, auth_token=yaml_tok)
            await self._send_simple_http(stream, 200, "OK", yaml_txt.encode("utf-8"), "text/yaml; charset=utf-8")
            return

        if path == "/sub/flclash-override.js":
            js_tok = self.auth_token if (self.auth_token and not _is_loopback_ip(eff_host) and eff_host != "localhost") else ""
            js_txt = build_flclash_override_js(eff_host, self.port, include_academic=acad, auth_token=js_tok)
            await self._send_simple_http(
                stream, 200, "OK", js_txt.encode("utf-8"), "application/javascript; charset=utf-8"
            )
            return

        if path == "/proxy.pac":
            pac_txt = build_pac_js(eff_host, self.port, include_academic=acad)
            await self._send_simple_http(
                stream, 200, "OK", pac_txt.encode("utf-8"), "application/x-ns-proxy-autoconfig; charset=utf-8"
            )
            return

        if path == "/api/status":
            extra = self.get_status_cb() if self.get_status_cb else {}
            links = self._current_links(host=eff_host, include_academic=acad)
            js_tok = self.auth_token if (self.auth_token and not _is_loopback_ip(eff_host) and eff_host != "localhost") else ""
            ca_trusted = await asyncio.to_thread(self.cert_manager.is_ca_trusted)
            payload = {
                "ok": True,
                "has_cookie": bool(self.get_cookie()),
                "ca_trusted": ca_trusted,
                "ca_cmd": self.cert_manager.install_command_hint(),
                "webvpn_ip": self.webvpn_ip,
                "port": self.port,
                "allow_lan": self.allow_lan,
                "include_academic": acad,
                "links": links,
                "override_js": build_flclash_override_js(eff_host, self.port, include_academic=acad, auth_token=js_tok),
                "stats": {
                    "total_requests": self.total_requests,
                    "ok_requests": self.ok_requests,
                    "bytes_proxied": self.bytes_proxied,
                },
                "recent": list(self.recent_traffic),
                **extra,
            }
            await self._send_simple_http(
                stream, 200, "OK", json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"
            )
            return

        if path == "/api/probe" and method == "POST":
            res = await self._run_probe()
            await self._send_simple_http(
                stream, 200, "OK", json.dumps(res, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"
            )
            return

        if path in ("/", "/console", "/tutorial") and self.console_html_path and self.console_html_path.exists():
            html = self.console_html_path.read_text(encoding="utf-8")
            links = self._current_links(host=eff_host, include_academic=acad)
            html = html.replace("__LINKS_JSON__", json.dumps(links, ensure_ascii=False))
            await self._send_simple_http(stream, 200, "OK", html.encode("utf-8"), "text/html; charset=utf-8")
            return

        await self._send_http_error(stream, 404, "Not Found", f"未知路径: {path}")

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if isinstance(peer, tuple) and peer else "127.0.0.1"
        try:
            b0 = await asyncio.wait_for(reader.read(1), timeout=10.0)
        except Exception:
            writer.close()
            return
        if not b0:
            writer.close()
            return

        # 1) SOCKS5 协议入口
        if b0[0] == 0x05:
            await self._handle_socks5(reader, writer, peer_ip)
            return

        # 2) HTTP / CONNECT 协议入口
        stream = AsyncStreamAdapter(reader, writer, initial_buf=b0, ssl_ctx=None)
        try:
            while True:
                raw_head = await stream.read_until(b"\r\n\r\n")
                if not raw_head:
                    break
                method, target, _, headers = _parse_http_head(raw_head)

                if method == "CONNECT":
                    if not self._check_proxy_auth(peer_ip, headers):
                        await stream.write(
                            b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="HFUT"\r\nContent-Length: 0\r\n\r\n'
                        )
                        await stream.drain()
                        break
                    host, port = parse_target_authority(target, "https")
                    await stream.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await stream.drain()
                    leftover = bytes(stream._plain_buf)
                    stream._plain_buf.clear()
                    await self._tunnel_after_connect(reader, writer, host, port, initial_buf=leftover)
                    return

                if target.startswith(("http://", "https://")):
                    if not self._check_proxy_auth(peer_ip, headers):
                        await stream.write(
                            b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="HFUT"\r\nContent-Length: 0\r\n\r\n'
                        )
                        await stream.drain()
                        break
                    body = await _read_http_body(stream, headers)
                    parts = urlsplit(target)
                    host, port = parse_target_authority(parts.netloc, parts.scheme)
                    path_qs = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                    keep = await self._forward_http_exchange(
                        stream, parts.scheme, host, port, method, path_qs, headers, body
                    )
                    if not keep:
                        break
                    continue

                # 相对路径 -> 本地控制台 / 订阅服务 / CA 下载
                await _read_http_body(stream, headers)
                await self._handle_local_http(stream, peer_ip, method, target, headers)
                break
        except Exception:
            pass
        finally:
            await stream.close()

    async def start(self, host: str = "127.0.0.1", port: int = 8790) -> None:
        self.host = host
        self.port = port
        ssl_ctx = ssl.create_default_context()
        try:
            import certifi

            ssl_ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            pass
        connector = TCPConnector(
            limit=64,
            force_close=True,
            ssl=ssl_ctx,
            resolver=DirectWebVPNResolver(self.webvpn_ip),
        )
        timeout = ClientTimeout(total=None, connect=10, sock_read=120)
        self._session = ClientSession(connector=connector, timeout=timeout)
        self._server = await asyncio.start_server(self._handle_client, host, port)
        self._log(f"校园网本地网关已启动 (HTTP/HTTPS/SOCKS5 + Clash 订阅): http://{host}:{port}")

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._session:
            await self._session.close()
            self._session = None
