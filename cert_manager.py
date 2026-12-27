"""
本地 HTTPS MITM 证书签发与 macOS / Windows / Linux 根证书信任管理：
- 自动生成并持久化本地 Root CA（HFUT WebVPN Clash Root CA）
- 为通过 FlClash / HTTP CONNECT 访问的校内 HTTPS 主机动态签发叶证书并缓存 SSLContext
- 支持 IPv4/IPv6 IPAddress 与 DNSName SubjectAlternativeName，兼容 Chrome / Safari / curl / Electron
"""

import datetime
import ipaddress
import ssl
import subprocess
import sys
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_COMMON_NAME = "HFUT WebVPN Clash Root CA"


def _hidden_subprocess_kwargs() -> dict:
    """在 Windows GUI (console=False) 下隐藏子进程黑框控制台窗口。"""
    if sys.platform != "win32":
        return {}
    kwargs: dict = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
    if startupinfo_cls is not None:
        si = startupinfo_cls()
        si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
        si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        kwargs["startupinfo"] = si
    return kwargs


class CertManager:
    def __init__(self, certs_dir: Path, max_cache: int = 256) -> None:
        self.certs_dir = certs_dir
        self.certs_dir.mkdir(parents=True, exist_ok=True)
        self.ca_cert_path = self.certs_dir / "root_ca.crt"
        self.ca_key_path = self.certs_dir / "root_ca.key"
        self.leaf_key_path = self.certs_dir / "leaf.key"
        self.max_cache = max_cache
        self._lock = threading.Lock()
        self._ctx_cache: OrderedDict[str, ssl.SSLContext] = OrderedDict()
        self._trust_cache: Optional[tuple[float, bool]] = None

        self._ca_cert, self._ca_key = self._load_or_create_ca()
        self._leaf_key = self._load_or_create_leaf_key()

    def _load_or_create_ca(self) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            try:
                cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
                key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
                if isinstance(key, rsa.RSAPrivateKey):
                    return cert, key
            except Exception:
                pass

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HFUT WebVPN Clash"),
                x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        self.ca_key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        if sys.platform != "win32":
            try:
                self.ca_key_path.chmod(0o600)
            except Exception:
                pass
        return cert, key

    def _load_or_create_leaf_key(self) -> rsa.RSAPrivateKey:
        if self.leaf_key_path.exists():
            try:
                key = serialization.load_pem_private_key(self.leaf_key_path.read_bytes(), password=None)
                if isinstance(key, rsa.RSAPrivateKey):
                    return key
            except Exception:
                pass
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.leaf_key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        if sys.platform != "win32":
            try:
                self.leaf_key_path.chmod(0o600)
            except Exception:
                pass
        return key

    def _build_san_list(self, host: str) -> list[x509.GeneralName]:
        clean = host.strip("[]")
        try:
            ip_obj = ipaddress.ip_address(clean)
            return [x509.IPAddress(ip_obj)]
        except ValueError:
            names: list[x509.GeneralName] = [x509.DNSName(clean)]
            return names

    def get_server_ssl_context(self, host: str) -> ssl.SSLContext:
        norm_host = host.strip().lower().strip("[]")
        with self._lock:
            cached = self._ctx_cache.get(norm_host)
            if cached is not None:
                self._ctx_cache.move_to_end(norm_host)
                return cached

            now = datetime.datetime.now(datetime.timezone.utc)
            subject = x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HFUT WebVPN Clash"),
                    x509.NameAttribute(NameOID.COMMON_NAME, norm_host[:64]),
                ]
            )
            leaf_builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(self._ca_cert.subject)
                .public_key(self._leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=395))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=True,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName(self._build_san_list(norm_host)), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._leaf_key.public_key()), critical=False)
            )
            try:
                ca_ski = self._ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
                aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
            except x509.ExtensionNotFound:
                aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key())
            leaf_cert = leaf_builder.add_extension(aki, critical=False).sign(self._ca_key, hashes.SHA256())

            leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM) + self._ca_cert.public_bytes(
                serialization.Encoding.PEM
            )
            key_pem = self._leaf_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            # 强制 ALPN 仅回落 HTTP/1.1，确保浏览器不升级到未代理的 HTTP/2 二进制帧
            try:
                ctx.set_alpn_protocols(["http/1.1"])
            except Exception:
                pass

            with tempfile.TemporaryDirectory() as tmp_dir:
                cert_file = Path(tmp_dir) / "chain.pem"
                key_file = Path(tmp_dir) / "leaf.pem"
                cert_file.write_bytes(leaf_pem)
                key_file.write_bytes(key_pem)
                ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

            self._ctx_cache[norm_host] = ctx
            while len(self._ctx_cache) > self.max_cache:
                self._ctx_cache.popitem(last=False)
            return ctx

    def is_ca_trusted(self, force_refresh: bool = False) -> bool:
        import time

        now = time.monotonic()
        if not force_refresh and self._trust_cache and (now - self._trust_cache[0]) < 30.0:
            return self._trust_cache[1]
        trusted = False
        if sys.platform == "darwin":
            try:
                r = subprocess.run(
                    ["security", "verify-cert", "-c", str(self.ca_cert_path), "-p", "ssl"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                trusted = r.returncode == 0
            except Exception:
                trusted = False
        elif sys.platform == "win32":
            # 优先直接读取 Windows 系统 ROOT 证书存储（纯内存 API，零子进程、绝不弹 cmd 窗口）。
            enum_certs = getattr(ssl, "enum_certificates", None)
            if callable(enum_certs):
                try:
                    ca_der = self._ca_cert.public_bytes(serialization.Encoding.DER)
                    for cert_bytes, encoding_type, _trust in enum_certs("ROOT"):
                        if encoding_type == "x509_asn" and cert_bytes == ca_der:
                            trusted = True
                            break
                except Exception:
                    trusted = False
            if not trusted:
                try:
                    r = subprocess.run(
                        ["certutil", "-user", "-verifystore", "Root", CA_COMMON_NAME],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        **_hidden_subprocess_kwargs(),
                    )
                    trusted = r.returncode == 0
                except Exception:
                    trusted = False
        self._trust_cache = (now, trusted)
        return trusted

    def install_ca_trust(self) -> tuple[bool, str]:
        self._trust_cache = None
        ca_str = str(self.ca_cert_path)
        if sys.platform == "darwin":
            # 优先尝试写入用户登录钥匙串或系统钥匙串（macOS 弹窗授权一次）
            escaped = ca_str.replace("\\", "\\\\").replace('"', '\\"')
            apple_script = (
                f'do shell script "security add-trusted-cert -d -r trustRoot '
                f'-k /Library/Keychains/System.keychain \\"{escaped}\\"" with administrator privileges'
            )
            r = subprocess.run(["osascript", "-e", apple_script], capture_output=True, text=True, timeout=60)
            if r.returncode == 0:
                return True, "已将根证书安装并信任到 macOS 系统钥匙串（Chrome / Safari / curl 均生效）。"
            err = (r.stderr or r.stdout or "").strip()
            return False, f"根证书信任未完成：{err or '已取消授权'}"
        if sys.platform == "win32":
            r = subprocess.run(
                ["certutil", "-addstore", "-user", "Root", ca_str],
                capture_output=True,
                text=True,
                timeout=30,
                **_hidden_subprocess_kwargs(),
            )
            if r.returncode == 0:
                return True, "已将根证书安装到当前 Windows 用户的受信任根证书颁发机构。"
            return False, (r.stderr or r.stdout or "").strip()
        return False, f"Linux 请手动导入根证书：{ca_str}"

    def install_command_hint(self) -> str:
        ca_str = str(self.ca_cert_path)
        if sys.platform == "darwin":
            return f'sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "{ca_str}"'
        if sys.platform == "win32":
            return f'certutil -addstore -user Root "{ca_str}"'
        return f'sudo cp "{ca_str}" /usr/local/share/ca-certificates/hfut-webvpn-clash.crt && sudo update-ca-certificates'
