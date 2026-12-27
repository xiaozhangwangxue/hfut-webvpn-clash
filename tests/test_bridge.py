import asyncio
import json
import socket
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener, urlopen

from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import auth_helper  # noqa: E402
import bridge_server  # noqa: E402
import cert_manager  # noqa: E402
import clash_profiles  # noqa: E402
import cli  # noqa: E402
import wrdvpn_cipher  # noqa: E402


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class TestCampusBridge(unittest.TestCase):
    def test_wrd_cipher_roundtrip_and_known_vectors(self):
        # 校验与学校 WebVPN 门户真实接口一致的多段长度加密结果
        self.assertEqual(
            wrdvpn_cipher.wrd_encrypt_host("172.31.241.222"),
            "77726476706e69737468656265737421a1a013d2746126022a59c7feca07",
        )
        self.assertEqual(
            wrdvpn_cipher.wrd_encrypt_host("yjszs.hfut.edu.cn"),
            "77726476706e69737468656265737421e9fd5286347e60566b1cc7a99c406d3678",
        )
        self.assertEqual(
            wrdvpn_cipher.wrd_encrypt_host("ehall.hfut.edu.cn"),
            "77726476706e69737468656265737421f5ff40902b7e60566b1cc7a99c406d367f",
        )
        for sample in ("one.hfut.edu.cn", "jxglstu.hfut.edu.cn", "172.31.243.207", "210.45.242.16"):
            enc = wrdvpn_cipher.wrd_encrypt_host(sample)
            self.assertEqual(wrdvpn_cipher.wrd_decrypt_host(enc), sample)

    def test_url_mapping_and_html_unwrap(self):
        u_http = wrdvpn_cipher.build_webvpn_url("http", "172.31.243.207", 80, "/v1/models")
        self.assertEqual(
            u_http,
            "https://webvpn.hfut.edu.cn/http/77726476706e69737468656265737421a1a013d2746126022a5bc7fec802/v1/models",
        )
        u_custom = wrdvpn_cipher.build_webvpn_url("https", "ehall.hfut.edu.cn", 8081, "/paperclaim/apply")
        self.assertEqual(
            u_custom,
            "https://webvpn.hfut.edu.cn/https-8081/77726476706e69737468656265737421f5ff40902b7e60566b1cc7a99c406d367f/paperclaim/apply",
        )
        self.assertEqual(wrdvpn_cipher.unwrap_webvpn_url(u_custom), "https://ehall.hfut.edu.cn:8081/paperclaim/apply")

        # 验证剥离 __vpn_hostname_data 与 main.js 并还原内部链接
        enc_one = wrdvpn_cipher.wrd_encrypt_host("one.hfut.edu.cn")
        html = (
            f'<script>var __vpn_hostname_data = "webvpn.hfut.edu.cn";</script>'
            f'<script src="/wengine-vpn/js/main.js?ver=1"></script>'
            f'<script>vpn_eval((function(){{\ntop.location.href="/redirect/login";\n}}\n).toString().slice(12, -2),"");</script>'
            f'<link href="/http-8080/{wrdvpn_cipher.wrd_encrypt_host("222.195.7.248")}/assets/a.css?vpn-6&amp;v=1" rel="stylesheet">'
            f'<a href="javascript:this.top.vpn_inject_scripts_window(this);vpn_eval((function () {{ void(0); }}).toString().slice(14, -2))" '
            f'onclick="var vpn_return;eval(vpn_rewrite_js((function () {{ go() }}).toString().slice(14, -2), 2));return vpn_return;" '
            f'data-next="/https/{enc_one}/home">Portal</a>'
        ).encode("utf-8")
        cleaned = wrdvpn_cipher.rewrite_html_body(html).decode("utf-8")
        self.assertNotIn("__vpn_hostname_data", cleaned)
        self.assertNotIn("/wengine-vpn/js/main.js", cleaned)
        self.assertNotIn("vpn_eval", cleaned)
        self.assertNotIn("vpn_rewrite_js", cleaned)
        self.assertNotIn("vpn_inject_scripts_window", cleaned)
        self.assertNotIn("vpn-6", cleaned)
        self.assertIn('top.location.href="/redirect/login";', cleaned)
        self.assertIn("http://222.195.7.248:8080/assets/a.css?v=1", cleaned)
        self.assertIn("https://one.hfut.edu.cn/home", cleaned)

        js_wrapped = 'vpn_eval((function(){\nvar a=1;\n}\n).toString().slice(12, -2),"");'.encode("utf-8")
        self.assertEqual(wrdvpn_cipher.rewrite_asset_body(js_wrapped, "application/javascript").decode("utf-8"), "var a=1;")
        css_wrapped = f"body{{background:url(https://webvpn.hfut.edu.cn/http-8080/{wrdvpn_cipher.wrd_encrypt_host('222.195.7.248')}/bg.png?vpn-6)}}".encode("utf-8")
        self.assertEqual(
            wrdvpn_cipher.rewrite_asset_body(css_wrapped, "text/css").decode("utf-8"),
            "body{background:url(http://222.195.7.248:8080/bg.png)}",
        )

        # 验证 Set-Cookie 过滤票据并去除 http 站点的 Secure 标志
        self.assertIsNone(
            wrdvpn_cipher.rewrite_set_cookie("wengine_vpn_ticketwebvpn_hfut_edu_cn=abc; Path=/; HttpOnly", "jxglstu.hfut.edu.cn", "http")
        )
        sc = wrdvpn_cipher.rewrite_set_cookie(
            f"JSESSIONID=xyz; Domain=webvpn.hfut.edu.cn; Path=/http/{enc_one}/app; Secure; HttpOnly",
            "one.hfut.edu.cn",
            "http",
        )
        self.assertEqual(sc, "JSESSIONID=xyz; Path=/app; HttpOnly")

    def test_clash_profiles_and_links(self):
        yaml_txt = clash_profiles.build_clash_yaml("127.0.0.1", 8790, include_academic=True)
        self.assertIn("type: http", yaml_txt)
        self.assertIn("type: socks5", yaml_txt)
        self.assertIn('    - "webvpn.hfut.edu.cn"', yaml_txt)
        self.assertNotIn('    - "+.hfut.edu.cn"', yaml_txt)
        self.assertIn("DOMAIN-SUFFIX,webvpn.hfut.edu.cn,DIRECT", yaml_txt)
        self.assertIn("DOMAIN-SUFFIX,hfut.edu.cn,🏫 校园内网", yaml_txt)
        self.assertIn("IP-CIDR,172.31.0.0/16,🏫 校园内网,no-resolve", yaml_txt)
        self.assertIn("IP-CIDR,222.195.0.0/18,🏫 校园内网,no-resolve", yaml_txt)
        self.assertIn("DOMAIN-SUFFIX,cnki.net,📚 校内文献库", yaml_txt)

        js_txt = clash_profiles.build_flclash_override_js("127.0.0.1", 8790)
        self.assertIn("const main = (config) =>", js_txt)
        self.assertIn("DOMAIN-SUFFIX,webvpn.hfut.edu.cn,DIRECT", js_txt)
        self.assertIn("IP-CIDR,222.195.0.0/18", js_txt)

        upstream_airport = (
            "proxies:\n"
            "  - {name: 'HK-Node', type: ss, server: 1.2.3.4, port: 443}\n"
            "proxy-groups:\n"
            "  - {name: 'Proxies', type: select, proxies: ['HK-Node', 'DIRECT']}\n"
            "tun:\n"
            "  enable: true\n"
            "  route-exclude-address:\n"
            "    - '172.16.0.0/12'\n"
            "dns:\n"
            "  fake-ip-filter: ['*.lan']\n"
            "rules:\n"
            "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n"
            "  - MATCH,Proxies\n"
        )
        merged_yaml = clash_profiles.merge_clash_yaml_with_campus(upstream_airport, "127.0.0.1", 8790)
        self.assertIn("HK-Node", merged_yaml)
        self.assertIn("Proxies", merged_yaml)
        self.assertIn("🏫 校园内网", merged_yaml)
        self.assertLess(merged_yaml.index("172.31.0.0/16"), merged_yaml.index("172.16.0.0/12"))
        self.assertNotIn("route-exclude-address:\n    - 172.16.0.0/12", merged_yaml)
        self.assertIn("webvpn.hfut.edu.cn", merged_yaml)

        links = clash_profiles.build_import_links("127.0.0.1", 8790, lan_host="192.168.1.104", token="tok123")
        self.assertTrue(links["flclash_deeplink"].startswith("flclash://install-config?url="))
        self.assertIn(quote(links["sub_url"], safe=""), links["flclash_deeplink"])
        self.assertTrue(links["lan_sub_url"].startswith("http://192.168.1.104:8790/sub/clash.yaml"))
        self.assertIn("token=tok123", links["lan_sub_url"])
        self.assertEqual(links["ai_base_url"], "http://127.0.0.1:8790/v1")
        self.assertEqual(links["lan_ai_base_url"], "http://192.168.1.104:8790/v1?token=tok123")

        self.assertTrue(clash_profiles.is_campus_host("one.hfut.edu.cn"))
        self.assertTrue(clash_profiles.is_campus_host("172.31.243.207"))
        self.assertTrue(clash_profiles.is_campus_host("222.195.7.248"))
        self.assertFalse(clash_profiles.is_campus_host("222.195.80.1"))
        self.assertTrue(clash_profiles.is_campus_host("cnki.net", include_academic=True))
        self.assertFalse(clash_profiles.is_campus_host("cnki.net", include_academic=False))
        self.assertFalse(clash_profiles.is_campus_host("www.gstatic.com"))
        self.assertFalse(clash_profiles.is_campus_host("webvpn.hfut.edu.cn"))
        self.assertFalse(clash_profiles.is_campus_host("cas.hfut.edu.cn"))

    def test_cert_manager_and_ocr_and_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            cm = cert_manager.CertManager(Path(tmp))
            self.assertTrue(cm.ca_cert_path.exists())
            ctx_ip = cm.get_server_ssl_context("172.31.243.207")
            ctx_dom = cm.get_server_ssl_context("one.hfut.edu.cn")
            self.assertIsNotNone(ctx_ip)
            self.assertIsNotNone(ctx_dom)

        plain = "campus_secret_!@#"
        tok = auth_helper.protect_secret(plain)
        self.assertNotEqual(tok, plain)
        self.assertEqual(auth_helper.unprotect_secret(tok), plain)

        sess, charset = auth_helper._get_ocr()
        self.assertIsNotNone(sess)
        self.assertGreater(len(charset), 8000)

        lan_ip = auth_helper.get_lan_ip()
        self.assertFalse(lan_ip.startswith("198.18."))
        self.assertFalse(lan_ip.startswith("169.254."))

        iface, if_idx, phys_ip = auth_helper.get_physical_if_info()
        self.assertFalse(iface.lower().startswith(("utun", "tun", "lo")))
        self.assertFalse(phys_ip.startswith("198.18."))
        factory = auth_helper.make_physical_socket_factory()
        s_loop = factory((socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 80)))
        s_loop.close()
        if sys.platform == "darwin" and if_idx > 0:
            s_ext = factory((socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("120.209.180.217", 443)))
            bound = int.from_bytes(s_ext.getsockopt(socket.IPPROTO_IP, 25, 4), "little")
            s_ext.close()
            self.assertEqual(bound, if_idx)

    def test_end_to_end_http_connect_tls_and_socks5_bridge(self):
        """端到端真实验证：HTTP代理、CONNECT隧道(TLS MITM & TUN明文)、SOCKS5、Location还原与订阅接口。"""
        mock_port = _free_port()
        bridge_port = _free_port()

        async def run_e2e():
            # 1) 启动本地 HTTPS Mock WebVPN 服务端
            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp_path = Path(tmp_dir)
                mock_cm = cert_manager.CertManager(tmp_path / "mock_ca")
                mock_ssl = mock_cm.get_server_ssl_context("127.0.0.1")

                enc_intranet = wrdvpn_cipher.wrd_encrypt_host("172.31.243.207")
                enc_one = wrdvpn_cipher.wrd_encrypt_host("one.hfut.edu.cn")
                enc_cas = wrdvpn_cipher.wrd_encrypt_host("cas.hfut.edu.cn")

                async def mock_vpn_handler(request: web.Request) -> web.Response:
                    ck = request.headers.get("Cookie", "")
                    self.assertIn("wengine_vpn_ticketwebvpn_hfut_edu_cn=TEST_CK", ck)
                    p = request.path
                    if p == "/mock-airport.yaml":
                        return web.Response(
                            text=(
                                "proxies:\n"
                                "  - {name: 'Mock-JP', type: ss, server: 8.8.8.8, port: 443}\n"
                                "proxy-groups:\n"
                                "  - {name: 'Main', type: select, proxies: ['Mock-JP', 'DIRECT']}\n"
                                "rules:\n"
                                "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n"
                                "  - MATCH,Main\n"
                            ),
                            content_type="text/yaml",
                        )
                    if p == f"/http/{enc_intranet}/v1/models":
                        return web.json_response(
                            {"object": "list", "via": "http-proxy", "auth": request.headers.get("Authorization", "")}
                        )
                    if p == f"/https/{enc_one}/hello":
                        return web.Response(
                            text=f'<script>var __vpn_hostname_data="webvpn.hfut.edu.cn";</script><script>vpn_eval((function(){{\nwindow.ok=1;\n}}\n).toString().slice(12, -2),"");</script><a href="/https/{enc_cas}/cas/login">go</a>',
                            content_type="text/html",
                        )
                    if p == f"/https/{enc_one}/redir":
                        return web.Response(
                            status=302,
                            headers={
                                "Location": f"https://webvpn.hfut.edu.cn/https/{enc_cas}/cas/login?ok=1",
                                "Set-Cookie": f"JSESSIONID=999; Domain=webvpn.hfut.edu.cn; Path=/https/{enc_one}/",
                            },
                        )
                    if "/wengine-test-fail" in p:
                        return web.Response(status=302, headers={"Location": "/wengine-vpn/failed"})
                    return web.Response(status=404, text=f"unexpected:{p}")

                mock_app = web.Application()
                mock_app.router.add_route("*", "/{tail:.*}", mock_vpn_handler)
                mock_runner = web.AppRunner(mock_app)
                await mock_runner.setup()
                mock_site = web.TCPSite(mock_runner, "127.0.0.1", mock_port, ssl_context=mock_ssl)
                await mock_site.start()

                # 2) 临时将 WEBVPN_ORIGIN 指向 Mock HTTPS 并允许验证 Mock CA
                orig_origin = wrdvpn_cipher.WEBVPN_ORIGIN
                orig_b_origin = bridge_server.WEBVPN_ORIGIN
                wrdvpn_cipher.WEBVPN_ORIGIN = f"https://127.0.0.1:{mock_port}"
                bridge_server.WEBVPN_ORIGIN = f"https://127.0.0.1:{mock_port}"

                bridge_cm = cert_manager.CertManager(tmp_path / "bridge_ca")
                srv = bridge_server.BridgeServer(
                    get_cookie=lambda: "wengine_vpn_ticketwebvpn_hfut_edu_cn=TEST_CK",
                    cert_manager=bridge_cm,
                    console_html_path=ROOT / "console.html",
                    webvpn_ip="127.0.0.1",
                )
                await srv.start("127.0.0.1", bridge_port)
                # 测试期信任 mock_cm CA 以完成本地回环 TLS 校验
                mock_verify_ctx = ssl.create_default_context(cafile=str(mock_cm.ca_cert_path))
                srv._session._connector._ssl = mock_verify_ctx

                try:
                    # Check 1: 本地订阅接口 (/sub/clash.yaml, /health, /ca.crt, /api/qr)
                    def _sync_local(path: str):
                        opener = build_opener(ProxyHandler({}))
                        with opener.open(f"http://127.0.0.1:{bridge_port}{path}", timeout=5) as r:
                            return r.status, r.read(), dict(r.headers)

                    st, body, _ = await asyncio.to_thread(_sync_local, "/sub/clash.yaml")
                    self.assertEqual(st, 200)
                    self.assertIn(f"port: {bridge_port}".encode(), body)

                    st_qr, qr_bytes, _ = await asyncio.to_thread(_sync_local, "/api/qr")
                    self.assertEqual(st_qr, 200)
                    self.assertTrue(qr_bytes.startswith(b"\x89PNG"))

                    # Check 2: 标准 HTTP 代理请求 -> http://172.31.243.207/v1/models
                    def _sync_http_proxy():
                        opener = build_opener(ProxyHandler({"http": f"http://127.0.0.1:{bridge_port}"}))
                        with opener.open("http://172.31.243.207/v1/models", timeout=5) as r:
                            return r.status, json.loads(r.read().decode("utf-8"))

                    st_http, j_http = await asyncio.to_thread(_sync_http_proxy)
                    self.assertEqual(st_http, 200)
                    self.assertEqual(j_http["via"], "http-proxy")

                    # Check 3: HTTPS CONNECT 隧道 MITM -> https://one.hfut.edu.cn/hello & /redir
                    bridge_verify_ctx = ssl.create_default_context(cafile=str(bridge_cm.ca_cert_path))

                    async def _test_connect_tls(path: str) -> bytes:
                        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
                        w.write(b"CONNECT one.hfut.edu.cn:443 HTTP/1.1\r\nHost: one.hfut.edu.cn:443\r\n\r\n")
                        await w.drain()
                        resp_line = await r.readuntil(b"\r\n\r\n")
                        self.assertIn(b"200 Connection Established", resp_line)
                        await w.start_tls(bridge_verify_ctx, server_hostname="one.hfut.edu.cn")
                        w.write(f"GET {path} HTTP/1.1\r\nHost: one.hfut.edu.cn\r\nConnection: close\r\n\r\n".encode())
                        await w.drain()
                        data = await r.read()
                        w.close()
                        return data

                    raw_hello = await _test_connect_tls("/hello")
                    self.assertIn(b"https://cas.hfut.edu.cn/cas/login", raw_hello)
                    self.assertNotIn(b"__vpn_hostname_data", raw_hello)
                    self.assertNotIn(b"vpn_eval", raw_hello)
                    self.assertIn(b"window.ok=1;", raw_hello)

                    raw_redir = await _test_connect_tls("/redir")
                    self.assertIn(b"Location: https://cas.hfut.edu.cn/cas/login?ok=1", raw_redir)
                    self.assertIn(b"Set-Cookie: JSESSIONID=999; Path=/", raw_redir)

                    # Check 4: TUN 模式 CONNECT 80 明文 HTTP + SOCKS5
                    r_tun, w_tun = await asyncio.open_connection("127.0.0.1", bridge_port)
                    w_tun.write(b"CONNECT 172.31.243.207:80 HTTP/1.1\r\n\r\n")
                    await w_tun.drain()
                    self.assertIn(b"200 Connection Established", await r_tun.readuntil(b"\r\n\r\n"))
                    w_tun.write(b"GET /v1/models HTTP/1.1\r\nHost: 172.31.243.207\r\nConnection: close\r\n\r\n")
                    await w_tun.drain()
                    tun_resp = await r_tun.read()
                    w_tun.close()
                    self.assertIn(b'"via": "http-proxy"', tun_resp)

                    # SOCKS5 CONNECT 172.31.243.207:80
                    r_s5, w_s5 = await asyncio.open_connection("127.0.0.1", bridge_port)
                    w_s5.write(b"\x05\x01\x00")
                    await w_s5.drain()
                    self.assertEqual(await r_s5.readexactly(2), b"\x05\x00")
                    ip_bytes = socket.inet_aton("172.31.243.207")
                    w_s5.write(b"\x05\x01\x00\x01" + ip_bytes + b"\x00\x50")
                    await w_s5.drain()
                    s5_rep = await r_s5.readexactly(10)
                    self.assertEqual(s5_rep[:2], b"\x05\x00")
                    w_s5.write(b"GET /v1/models HTTP/1.1\r\nHost: 172.31.243.207\r\nConnection: close\r\n\r\n")
                    await w_s5.drain()
                    s5_resp = await r_s5.read()
                    w_s5.close()
                    self.assertIn(b'"via": "http-proxy"', s5_resp)

                    # Check 5: /wengine-vpn/failed 302 拦截（避免 302 死循环并直接返回 502 说明）
                    def _sync_failed_upstream():
                        opener = build_opener(ProxyHandler({"http": f"http://127.0.0.1:{bridge_port}"}))
                        try:
                            opener.open("http://222.195.7.248:8080/wengine-test-fail", timeout=5)
                            return 200, ""
                        except Exception as exc:
                            return getattr(exc, "code", 0), exc.read().decode("utf-8") if hasattr(exc, "read") else str(exc)

                    st_fail, body_fail = await asyncio.to_thread(_sync_failed_upstream)
                    self.assertEqual(st_fail, 502)
                    self.assertIn("/wengine-vpn/failed", body_fail)

                    # Check 6: 本地直连 AI (/v1/*)、通用校内反代 (/proxy/*) 与 /api/config 融合订阅
                    def _sync_ai_and_config():
                        opener = build_opener(ProxyHandler({}))
                        req_ai = Request(
                            f"http://127.0.0.1:{bridge_port}/v1/models",
                            headers={"Authorization": "Bearer sk-unit-test"},
                        )
                        with opener.open(req_ai, timeout=5) as r:
                            j_ai = json.loads(r.read().decode("utf-8"))
                        with opener.open(
                            f"http://127.0.0.1:{bridge_port}/proxy/http/172.31.243.207/80/v1/models", timeout=5
                        ) as r2:
                            j_p = json.loads(r2.read().decode("utf-8"))
                        req_bad = Request(f"http://127.0.0.1:{bridge_port}/proxy/https/example.com/443/")
                        bad_code = 0
                        try:
                            opener.open(req_bad, timeout=5)
                        except Exception as exc:
                            bad_code = getattr(exc, "code", 0)
                        airport_sub = (
                            "proxies:\n"
                            "  - {name: 'Mock-JP', type: ss, server: 8.8.8.8, port: 443}\n"
                            "proxy-groups:\n"
                            "  - {name: 'Main', type: select, proxies: ['Mock-JP']}\n"
                            "rules:\n"
                            "  - MATCH,Main\n"
                        )
                        merged_self = clash_profiles.merge_clash_yaml_with_campus(airport_sub, "127.0.0.1", bridge_port)
                        return j_ai, j_p, bad_code, merged_self

                    j_ai, j_p, bad_code, merged_self = await asyncio.to_thread(_sync_ai_and_config)
                    self.assertEqual(j_ai["via"], "http-proxy")
                    self.assertEqual(j_ai["auth"], "Bearer sk-unit-test")
                    self.assertEqual(j_p["via"], "http-proxy")
                    self.assertEqual(bad_code, 403)
                    self.assertIn("Mock-JP", merged_self)
                    self.assertIn("IP-CIDR,172.31.0.0/16", merged_self)

                    # 验证 /api/config 实时保存 upstream_sub_url（配合可访问 HTTP 订阅）
                    plain_sub_port = _free_port()
                    sub_app = web.Application()

                    async def _mock_sub_yaml(_r):
                        return web.Response(
                            text=(
                                "proxies:\n  - {name: 'Airport-SG', type: ss, server: 1.1.1.1, port: 443}\n"
                                "proxy-groups:\n  - {name: 'Auto', type: select, proxies: ['Airport-SG']}\n"
                                "rules:\n  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n  - MATCH,Auto\n"
                            ),
                            content_type="text/yaml",
                        )

                    sub_app.router.add_get("/sub.yaml", _mock_sub_yaml)
                    sub_runner = web.AppRunner(sub_app)
                    await sub_runner.setup()
                    await web.TCPSite(sub_runner, "127.0.0.1", plain_sub_port).start()
                    try:
                        def _sync_cfg_and_merged():
                            opener = build_opener(ProxyHandler({}))
                            req_cfg = Request(
                                f"http://127.0.0.1:{bridge_port}/api/config",
                                data=json.dumps({"upstream_sub_url": f"http://127.0.0.1:{plain_sub_port}/sub.yaml"}).encode("utf-8"),
                                headers={"Content-Type": "application/json"},
                                method="POST",
                            )
                            with opener.open(req_cfg, timeout=5) as r:
                                cfg_res = json.loads(r.read().decode("utf-8"))
                            with opener.open(f"http://127.0.0.1:{bridge_port}/sub/clash.yaml", timeout=5) as r2:
                                merged_res = r2.read().decode("utf-8")
                            return cfg_res, merged_res

                        cfg_res, merged_res = await asyncio.to_thread(_sync_cfg_and_merged)
                        self.assertTrue(cfg_res["ok"])
                        self.assertIn("Airport-SG", merged_res)
                        self.assertIn("🏫 校园内网", merged_res)
                        self.assertLess(merged_res.index("172.31.0.0/16"), merged_res.index("172.16.0.0/12"))
                    finally:
                        await sub_runner.cleanup()
                finally:
                    wrdvpn_cipher.WEBVPN_ORIGIN = orig_origin
                    bridge_server.WEBVPN_ORIGIN = orig_b_origin
                    await srv.stop()
                    await mock_runner.cleanup()

        asyncio.run(run_e2e())

    def test_cookiejar_302_not_poisoned_and_probe_recovers(self):
        import asyncio
        from aiohttp import web

        async def run_test():
            cookie_state = {"ck": "wengine_vpn_ticketwebvpn_hfut_edu_cn=STALE_OLD"}
            seen_cookies = []
            refresh_calls = 0

            async def mock_portal(request):
                ck = request.headers.get("Cookie", "")
                seen_cookies.append(ck)
                if "FRESH_NEW" not in ck:
                    return web.Response(
                        status=302,
                        headers={
                            "Location": "https://webvpn.hfut.edu.cn/login",
                            "Set-Cookie": "wengine_vpn_ticketwebvpn_hfut_edu_cn=POISON_RESET; Path=/",
                        },
                    )
                return web.json_response({"data": [{"name": "教务系统"}]})

            async def refresh_cb():
                nonlocal refresh_calls
                refresh_calls += 1
                cookie_state["ck"] = "wengine_vpn_ticketwebvpn_hfut_edu_cn=FRESH_NEW"
                return cookie_state["ck"]

            app = web.Application()
            app.router.add_get("/user/portal_groups", mock_portal)
            runner = web.AppRunner(app)
            await runner.setup()
            mock_port = _free_port()
            await web.TCPSite(runner, "127.0.0.1", mock_port).start()

            orig_b = bridge_server.WEBVPN_ORIGIN
            bridge_server.WEBVPN_ORIGIN = f"http://127.0.0.1:{mock_port}"
            with tempfile.TemporaryDirectory() as tmp:
                cm = cert_manager.CertManager(Path(tmp))
                srv = bridge_server.BridgeServer(
                    get_cookie=lambda: cookie_state["ck"],
                    cert_manager=cm,
                    refresh_cookie_cb=refresh_cb,
                    webvpn_ip="127.0.0.1",
                    data_dir=Path(tmp),
                )
                bridge_p = _free_port()
                await srv.start("127.0.0.1", bridge_p)
                try:
                    probe = await srv._run_probe()
                    self.assertTrue(probe["ok"], probe)
                    self.assertEqual(refresh_calls, 1)
                    self.assertEqual(len(seen_cookies), 2)
                    self.assertNotIn("POISON_RESET", seen_cookies[1])
                    self.assertIn("FRESH_NEW", seen_cookies[1])

                    # 验证 /api/clients HTTP 路由闭环与 LAN Token 校验
                    from unittest.mock import patch

                    home_dir = Path(tmp) / "fake_home"
                    (home_dir / ".claude").mkdir(parents=True)
                    with patch("pathlib.Path.home", return_value=home_dir):
                        def _http_clients():
                            opener = build_opener(ProxyHandler({}))
                            with opener.open(f"http://127.0.0.1:{bridge_p}/api/clients", timeout=5) as r:
                                g = json.loads(r.read().decode("utf-8"))
                            req_a = Request(
                                f"http://127.0.0.1:{bridge_p}/api/clients/apply",
                                data=json.dumps(
                                    {"api_key": "sk-http-test", "clients": ["claudecode"], "launch_external": False}
                                ).encode("utf-8"),
                                headers={"Content-Type": "application/json"},
                                method="POST",
                            )
                            with opener.open(req_a, timeout=5) as r:
                                a = json.loads(r.read().decode("utf-8"))
                            req_r = Request(
                                f"http://127.0.0.1:{bridge_p}/api/clients/restore",
                                data=json.dumps({"clients": ["claudecode"]}).encode("utf-8"),
                                headers={"Content-Type": "application/json"},
                                method="POST",
                            )
                            with opener.open(req_r, timeout=5) as r:
                                rst = json.loads(r.read().decode("utf-8"))
                            return g, a, rst

                        g, a, rst = await asyncio.to_thread(_http_clients)
                        self.assertTrue(g["ok"])
                        self.assertTrue(a["ok"])
                        self.assertTrue(rst["ok"])
                        self.assertFalse((home_dir / ".claude" / "settings.json").exists())
                finally:
                    bridge_server.WEBVPN_ORIGIN = orig_b
                    await srv.stop()
                    await runner.cleanup()

        asyncio.run(run_test())

    def test_client_configurator_modify_backup_and_restore(self):
        import base64
        import client_configurator
        from urllib.parse import parse_qs, urlsplit

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            bdir = Path(tmp) / "backups"
            (home / ".codex").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)
            (home / ".dsh" / "profiles" / "desktop").mkdir(parents=True)
            (home / ".zcode" / "v2").mkdir(parents=True)
            (home / ".workbuddy").mkdir(parents=True)
            (home / ".gemini" / "config" / "plugins" / "obsidian-prism").mkdir(parents=True)

            orig_files = {
                home / ".codex" / "config.toml": b'# user comment\nmodel = "gpt-5"\n\n[model_providers.deepseek]\nname = "deepseek"\nbase_url = "https://api.deepseek.com/"\n',
                home / ".claude" / "settings.json": json.dumps({"hooks": {"x": 1}, "env": {"ANTHROPIC_API_KEY": "old-k", "FOO": "bar"}}).encode(),
                home / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml": b'- id: ui-chat\n  config:\n    transcriptView: detailed\n',
                home / ".dsh" / ".credentials.yaml": b'version: 1\nrecords:\n  k/v:\n    kind: grant\n    payload: {}\nrefs:\n  OTHER_REF: keep-me\n',
                home / ".workbuddy" / "models.json": json.dumps({"models": [{"id": "custom:1", "name": "KeepMe", "vendor": "Other", "url": "https://x/v1/chat/completions", "apiKey": "k"}], "availableModels": ["KeepMe"]}).encode(),
                home / ".gemini" / "config" / "plugins" / "obsidian-prism" / "llm-profiles.json": json.dumps({"version": 1, "profiles": [], "bindings": {"thought": {"mode": "machine", "profileId": "", "modelOverride": ""}}}).encode(),
            }
            for p, content in orig_files.items():
                p.write_bytes(content)

            cc = client_configurator.ClientConfigurator(backup_dir=bdir, home_dir=home)
            det = cc.detect_clients()
            self.assertEqual(len(det["clients"]), 7)

            res = cc.configure_clients(
                api_key="sk-test-first",
                base_url="http://127.0.0.1:8790/v1",
                default_model="GLM-5.3",
                launch_external=False,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(sum(1 for r in res["results"] if r["ok"]), 7)

            # Codex checks
            codex_txt = (home / ".codex" / "config.toml").read_text("utf-8")
            self.assertIn("[model_providers.hfut]", codex_txt)
            self.assertIn('wire_api = "chat"', codex_txt)
            self.assertIn('model_provider = "hfut"', codex_txt)
            self.assertIn("[model_providers.deepseek]", codex_txt)

            # Claude Code checks (no /v1 suffix!)
            claude_doc = json.loads((home / ".claude" / "settings.json").read_text("utf-8"))
            self.assertEqual(claude_doc["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8790")
            self.assertEqual(claude_doc["env"]["ANTHROPIC_AUTH_TOKEN"], "sk-test-first")
            self.assertNotIn("ANTHROPIC_API_KEY", claude_doc["env"])
            self.assertEqual(claude_doc["hooks"], {"x": 1})

            # DSH checks
            dsh_creds = (home / ".dsh" / ".credentials.yaml").read_text("utf-8")
            self.assertIn("OPENAI_COMPATIBLE_API_KEY: sk-test-first", dsh_creds)
            self.assertIn("OTHER_REF: keep-me", dsh_creds)
            import yaml

            dsh_patch = yaml.safe_load((home / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml").read_text("utf-8"))
            pi_ai = next(item for item in dsh_patch if item.get("id") == "llm-pi-ai")
            dsh_models = pi_ai["config"]["providers"]["openai-compatible"]["models"]
            self.assertTrue(all(m.get("input") == ["text"] for m in dsh_models))

            # WorkBuddy checks
            wb_doc = json.loads((home / ".workbuddy" / "models.json").read_text("utf-8"))
            self.assertTrue(any(m.get("id") == "custom:1" for m in wb_doc["models"]))
            self.assertTrue(
                any(
                    m.get("id") == "GLM-5.3"
                    and m.get("vendor") == "HFUT AI"
                    and m.get("url") == "http://127.0.0.1:8790/v1/chat/completions"
                    for m in wb_doc["models"]
                )
            )

            # Cherry Studio deeplink check
            cherry = next(r for r in res["results"] if r["id"] == "cherry_studio")
            q = parse_qs(urlsplit(cherry["deeplink"]).query)
            payload = json.loads(base64.urlsafe_b64decode(q["data"][0]).decode("utf-8"))
            self.assertEqual(payload["baseUrl"], "http://127.0.0.1:8790/v1")
            self.assertEqual(payload["apiKey"], "sk-test-first")

            # Second configure must update key without clobbering original backup!
            cc.configure_clients(api_key="sk-test-second", base_url="http://127.0.0.1:8790/v1", launch_external=False)

            # Exact restore check
            rst = cc.restore_clients()
            self.assertTrue(rst["ok"])
            for p, orig_bytes in orig_files.items():
                self.assertEqual(p.read_bytes(), orig_bytes, f"Mismatch after restore for {p}")
            # Newly created zcode provider_config.json did not exist originally -> deleted cleanly
            self.assertFalse((home / ".zcode" / "v2" / "provider_config.json").exists())

    def test_data_dir_override_and_cli_host_binding(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            custom_dir = Path(tmp) / "sandbox-data"
            old_val = os.environ.get("HFUT_DATA_DIR")
            os.environ["HFUT_DATA_DIR"] = str(custom_dir)
            try:
                resolved = auth_helper.get_data_dir()
                self.assertEqual(resolved, custom_dir)
                self.assertTrue(custom_dir.is_dir())
            finally:
                if old_val is None:
                    os.environ.pop("HFUT_DATA_DIR", None)
                else:
                    os.environ["HFUT_DATA_DIR"] = old_val

        # Even if config saved allow_lan=True, explicit --host 127.0.0.1 must disable allow_lan
        self.assertEqual(cli.resolve_serve_binding("127.0.0.1", {"allow_lan": True}), ("127.0.0.1", False))
        self.assertEqual(cli.resolve_serve_binding("0.0.0.0", {"allow_lan": False}), ("0.0.0.0", True))
        self.assertEqual(cli.resolve_serve_binding("", {"allow_lan": False}), ("127.0.0.1", False))
        self.assertEqual(cli.resolve_serve_binding("", {"allow_lan": True}), ("0.0.0.0", True))

    def test_fetch_cookie_falls_back_when_physical_bind_fails(self):
        from unittest.mock import patch

        calls = []

        async def _fake_mode(**kwargs):
            calls.append(kwargs["use_physical_bind"])
            if kwargs["use_physical_bind"]:
                raise RuntimeError("连接 WebVPN 网关失败: Cannot connect to host webvpn.hfut.edu.cn:443 [WinError 1231]")
            return "wengine_vpn_ticketwebvpn_hfut_edu_cn=FALLBACK_OK"

        with patch.object(auth_helper, "resolve_webvpn_ip", return_value="120.209.180.217"), patch.object(
            auth_helper, "_fetch_webvpn_cookie_with_mode", side_effect=_fake_mode
        ):
            ck = asyncio.run(auth_helper._fetch_webvpn_cookie_async("u", "p", 1, lambda _m: None))
        self.assertEqual(ck, "wengine_vpn_ticketwebvpn_hfut_edu_cn=FALLBACK_OK")
        self.assertEqual(calls, [True, False])

    def test_win32_cert_trust_avoids_cmd_flash(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            cm = cert_manager.CertManager(Path(tmp))
            with patch.object(cert_manager.sys, "platform", "win32"):
                kw = cert_manager._hidden_subprocess_kwargs()
                self.assertEqual(kw.get("creationflags"), getattr(cert_manager.subprocess, "CREATE_NO_WINDOW", 0x08000000))

                from cryptography.hazmat.primitives import serialization

                ca_der = cm._ca_cert.public_bytes(serialization.Encoding.DER)
                with patch.object(cert_manager.ssl, "enum_certificates", create=True, return_value=[(ca_der, "x509_asn", True)]), patch.object(
                    cert_manager.subprocess, "run"
                ) as mock_run:
                    self.assertTrue(cm.is_ca_trusted(force_refresh=True))
                    mock_run.assert_not_called()

                # When not found in enum_certificates, fallback certutil must pass CREATE_NO_WINDOW
                fake_res = type("R", (), {"returncode": 1})()
                with patch.object(cert_manager.ssl, "enum_certificates", create=True, return_value=[]), patch.object(
                    cert_manager.subprocess, "run", return_value=fake_res
                ) as mock_run:
                    self.assertFalse(cm.is_ca_trusted(force_refresh=True))
                    mock_run.assert_called_once()
                    self.assertEqual(
                        mock_run.call_args.kwargs.get("creationflags"),
                        getattr(cert_manager.subprocess, "CREATE_NO_WINDOW", 0x08000000),
                    )

    def test_sse_bridge_events_and_end_to_end(self):
        events = bridge_server.build_sse_events(
            {
                "id": "chatcmpl-test",
                "created": 123456,
                "model": "DeepSeek-V4.1-Flash",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "reasoning_content": "先想一步",
                            "content": "OK",
                            "tool_calls": [
                                {"id": "call_1", "type": "function", "function": {"name": "ping", "arguments": "{}"}}
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7},
            },
            include_usage=True,
        )
        self.assertEqual(events[-1], b"data: [DONE]\n\n")
        parsed = [json.loads(ev.decode("utf-8")[6:].strip()) for ev in events[:-1]]
        self.assertTrue(any(p["choices"] and p["choices"][0]["delta"].get("reasoning_content") == "先想一步" for p in parsed))
        self.assertTrue(any(p["choices"] and p["choices"][0]["delta"].get("content") == "OK" for p in parsed))
        self.assertTrue(any(p["choices"] and p["choices"][0]["delta"].get("tool_calls") for p in parsed))
        self.assertEqual(parsed[-1]["usage"]["total_tokens"], 7)

        async def _run() -> None:
            mock_port = _free_port()
            bridge_port = _free_port()
            seen_upstream = {}
            enc_intranet = wrdvpn_cipher.wrd_encrypt_host("172.31.243.207")

            with tempfile.TemporaryDirectory() as tmp:
                cm = cert_manager.CertManager(Path(tmp))
                mock_ssl = cm.get_server_ssl_context("127.0.0.1")

                async def mock_vpn(request: web.Request) -> web.Response:
                    if request.path == f"/http/{enc_intranet}/v1/chat/completions":
                        seen_upstream["body"] = await request.json()
                        await asyncio.sleep(0.05)
                        return web.json_response(
                            {
                                "id": "chatcmpl-e2e",
                                "created": 1,
                                "model": "DeepSeek-V4.1-Flash",
                                "choices": [
                                    {"index": 0, "message": {"role": "assistant", "content": "bridge-ok"}, "finish_reason": "stop"}
                                ],
                                "usage": {"prompt_tokens": 2, "completion_tokens": 2, "total_tokens": 4},
                            }
                        )
                    return web.Response(status=404)

                app = web.Application()
                app.router.add_route("*", "/{tail:.*}", mock_vpn)
                runner = web.AppRunner(app)
                await runner.setup()
                site = web.TCPSite(runner, "127.0.0.1", mock_port, ssl_context=mock_ssl)
                await site.start()

                orig_origin = wrdvpn_cipher.WEBVPN_ORIGIN
                orig_bs_origin = bridge_server.WEBVPN_ORIGIN
                wrdvpn_cipher.WEBVPN_ORIGIN = f"https://127.0.0.1:{mock_port}"
                bridge_server.WEBVPN_ORIGIN = f"https://127.0.0.1:{mock_port}"
                server = bridge_server.BridgeServer(
                    get_cookie=lambda: "wengine_vpn_ticketwebvpn_hfut_edu_cn=TEST_CK",
                    cert_manager=cm,
                    webvpn_ip="127.0.0.1",
                )
                await server.start("127.0.0.1", bridge_port)
                server._session._connector._ssl = ssl.create_default_context(cafile=str(cm.ca_cert_path))
                try:
                    def _call_sse() -> tuple[int, str, str]:
                        opener = build_opener(ProxyHandler({}))
                        req = Request(
                            f"http://127.0.0.1:{bridge_port}/v1/chat/completions",
                            data=json.dumps(
                                {
                                    "model": "DeepSeek-V4.1-Flash",
                                    "messages": [{"role": "user", "content": "hi"}],
                                    "stream": True,
                                }
                            ).encode("utf-8"),
                            headers={"Content-Type": "application/json", "Authorization": "Bearer sk-x"},
                            method="POST",
                        )
                        with opener.open(req, timeout=10) as resp:
                            return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")

                    status, ctype, raw_sse = await asyncio.to_thread(_call_sse)
                    self.assertEqual(status, 200)
                    self.assertIn("text/event-stream", ctype)
                    self.assertIs(seen_upstream["body"]["stream"], False)
                    self.assertNotIn("stream_options", seen_upstream["body"])
                    data_lines = [ln[6:].strip() for ln in raw_sse.splitlines() if ln.startswith("data: ")]
                    self.assertEqual(data_lines[-1], "[DONE]")
                    chunks = [json.loads(d) for d in data_lines[:-1]]
                    text = "".join((c["choices"][0]["delta"].get("content") or "") for c in chunks if c.get("choices"))
                    self.assertEqual(text, "bridge-ok")
                finally:
                    await server.stop()
                    await runner.cleanup()
                    wrdvpn_cipher.WEBVPN_ORIGIN = orig_origin
                    bridge_server.WEBVPN_ORIGIN = orig_bs_origin

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
