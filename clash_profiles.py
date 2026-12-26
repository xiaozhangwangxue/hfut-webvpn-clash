"""
FlClash / Clash Meta (Mihomo) / Surge / PAC 订阅配置与一键导入链接生成器：
- 生成完整 Clash/FlClash YAML（含防回环 DIRECT 规则、HFUT 全校园网段/域名、可选校内学术文献库规则）
- 生成 FlClash 全局覆写 JS（可与现有机场科学上网节点共存，不覆盖原有节点）
- 生成 Proxy Provider YAML 与标准 PAC 脚本
"""

import ipaddress
from typing import Optional
from urllib.parse import quote

ACADEMIC_DOMAINS = (
    "cnki.net",
    "wanfangdata.com.cn",
    "cqvip.com",
    "duxiu.com",
    "sslibrary.com",
    "sciencedirect.com",
    "ieeexplore.ieee.org",
    "springer.com",
    "link.springer.com",
    "webofscience.com",
    "clarivate.com",
    "wiley.com",
    "onlinelibrary.wiley.com",
    "pubs.acs.org",
    "pubs.rsc.org",
    "dl.acm.org",
    "nature.com",
    "science.org",
    "apabi.cn",
    "book.sciencereading.cn",
    "wqxuetang.com",
    "r.qiyandata.com",
    "ceidata.cei.cn",
)

CAMPUS_CIDRS = (
    "172.31.0.0/16",
    "210.45.240.0/20",
    "121.251.16.0/20",
    "222.195.0.0/18",
)

_CAMPUS_NETS = tuple(ipaddress.ip_network(c) for c in CAMPUS_CIDRS)


def is_campus_host(host: str, include_academic: bool = True) -> bool:
    """判断目标主机是否属于需要经 WebVPN 穿透的校内/学术资源（排除 webvpn/cas 自身）。"""
    h = host.strip().lower().strip("[]").rstrip(".")
    if not h or h in ("webvpn.hfut.edu.cn", "cas.hfut.edu.cn"):
        return False
    try:
        ip_obj = ipaddress.ip_address(h)
        return any(ip_obj in net for net in _CAMPUS_NETS)
    except ValueError:
        pass
    if h == "hfut.edu.cn" or h.endswith(".hfut.edu.cn"):
        return True
    if include_academic:
        return any(h == d or h.endswith(f".{d}") for d in ACADEMIC_DOMAINS)
    return False

DIRECT_ANTI_LOOP_RULES = (
    "PROCESS-NAME,HFUT-WebVPN-Clash,DIRECT",
    "PROCESS-NAME,HFUT-WebVPN-Clash.exe,DIRECT",
    "DOMAIN-SUFFIX,webvpn.hfut.edu.cn,DIRECT",
    "DOMAIN-SUFFIX,cas.hfut.edu.cn,DIRECT",
    "DOMAIN-SUFFIX,alidns.com,DIRECT",
    "DOMAIN-SUFFIX,doh.pub,DIRECT",
    "IP-CIDR,120.209.180.217/32,DIRECT,no-resolve",
    "IP-CIDR,121.251.19.213/32,DIRECT,no-resolve",
    "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
    "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
)


def _proxy_auth_yaml(username: str = "", password: str = "") -> str:
    if username or password:
        return f'\n    username: "{username}"\n    password: "{password}"'
    return ""


def build_clash_yaml(
    proxy_host: str,
    proxy_port: int,
    include_academic: bool = True,
    auth_token: str = "",
) -> str:
    """生成可直接被 FlClash / Clash Meta (Mihomo) / Clash Verge 导入的完整 YAML 配置。"""
    auth_lines = _proxy_auth_yaml("hfut", auth_token) if auth_token else ""

    lines = [
        "# HFUT WebVPN Clash · 合工大校园内网直连订阅配置",
        "# 由本机 HFUT-WebVPN-Clash 自动生成并动态维护 WebVPN 登录态",
        "",
        "mode: rule",
        "allow-lan: false",
        "ipv6: false",
        "log-level: info",
        "",
        "dns:",
        "  enable: true",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  fake-ip-filter:",
        '    - "*.lan"',
        '    - "*.local"',
        '    - "webvpn.hfut.edu.cn"',
        '    - "cas.hfut.edu.cn"',
        '    - "alidns.com"',
        '    - "doh.pub"',
        "  nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "",
        "proxies:",
        '  - name: "🏫 HFUT WebVPN 网关 (推荐)"',
        "    type: http",
        f"    server: {proxy_host}",
        f"    port: {proxy_port}" + auth_lines,
        "    skip-cert-verify: true",
        '  - name: "🏫 HFUT WebVPN SOCKS5"',
        "    type: socks5",
        f"    server: {proxy_host}",
        f"    port: {proxy_port}" + auth_lines,
        "    skip-cert-verify: true",
        "",
        "proxy-groups:",
        '  - name: "🏫 校园内网"',
        "    type: select",
        "    proxies:",
        '      - "🏫 HFUT WebVPN 网关 (推荐)"',
        '      - "🏫 HFUT WebVPN SOCKS5"',
        "      - DIRECT",
    ]

    if include_academic:
        lines.extend(
            [
                '  - name: "📚 校内文献库"',
                "    type: select",
                "    proxies:",
                '      - "🏫 HFUT WebVPN 网关 (推荐)"',
                "      - DIRECT",
            ]
        )

    lines.append("")
    lines.append("rules:")
    for rule in DIRECT_ANTI_LOOP_RULES:
        lines.append(f"  - {rule}")

    lines.append("  # --- 合工大校内域名与内网 IP 段 ---")
    lines.append("  - DOMAIN-SUFFIX,hfut.edu.cn,🏫 校园内网")
    for cidr in CAMPUS_CIDRS:
        lines.append(f"  - IP-CIDR,{cidr},🏫 校园内网,no-resolve")

    if include_academic:
        lines.append("  # --- 校图书馆购买的国内外学术文献数据库 ---")
        for dom in ACADEMIC_DOMAINS:
            lines.append(f"  - DOMAIN-SUFFIX,{dom},📚 校内文献库")

    lines.append("  - MATCH,DIRECT")
    return "\n".join(lines) + "\n"


def build_provider_yaml(proxy_host: str, proxy_port: int, auth_token: str = "") -> str:
    """生成可供现有机场订阅引用的 Clash Proxy Provider YAML。"""
    auth_lines = _proxy_auth_yaml("hfut", auth_token) if auth_token else ""
    return (
        "proxies:\n"
        '  - name: "🏫 HFUT WebVPN 网关"\n'
        "    type: http\n"
        f"    server: {proxy_host}\n"
        f"    port: {proxy_port}{auth_lines}\n"
        "    skip-cert-verify: true\n"
        '  - name: "🏫 HFUT WebVPN SOCKS5"\n'
        "    type: socks5\n"
        f"    server: {proxy_host}\n"
        f"    port: {proxy_port}{auth_lines}\n"
        "    skip-cert-verify: true\n"
    )


def build_flclash_override_js(
    proxy_host: str,
    proxy_port: int,
    include_academic: bool = True,
    auth_token: str = "",
) -> str:
    """生成 FlClash / Clash Verge 全局覆写脚本：保留现有机场节点同时叠加上线校园内网路由。"""
    auth_fields = f'username: "hfut", password: "{auth_token}", ' if auth_token else ""
    acad_rules = ",\n".join(f'    "DOMAIN-SUFFIX,{d},📚 校内文献库"' for d in ACADEMIC_DOMAINS) if include_academic else ""
    acad_group = (
        """
  if (!groupNames.includes("📚 校内文献库")) {
    config["proxy-groups"].unshift({
      name: "📚 校内文献库",
      type: "select",
      proxies: [proxyName, "DIRECT"],
    });
  }"""
        if include_academic
        else ""
    )
    acad_block = f",\n{acad_rules}" if acad_rules else ""

    return f"""// FlClash / Clash Verge Rev 全局覆写脚本（与现有机场共存，不覆盖原有梯子）
const main = (config) => {{
  const proxyName = "🏫 HFUT 校园内网网关";
  const campusGroupName = "🏫 校园内网";

  config.proxies = Array.isArray(config.proxies) ? config.proxies : [];
  config.proxies = config.proxies.filter((p) => p && p.name !== proxyName);
  config.proxies.unshift({{
    name: proxyName,
    type: "http",
    server: "{proxy_host}",
    port: {proxy_port},
    {auth_fields}"skip-cert-verify": true,
  }});

  config["proxy-groups"] = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const groupNames = config["proxy-groups"].map((g) => g && g.name);
{acad_group}
  if (!groupNames.includes(campusGroupName)) {{
    config["proxy-groups"].unshift({{
      name: campusGroupName,
      type: "select",
      proxies: [proxyName, "DIRECT"],
    }});
  }}

  const campusRules = [
    "PROCESS-NAME,HFUT-WebVPN-Clash,DIRECT",
    "PROCESS-NAME,HFUT-WebVPN-Clash.exe,DIRECT",
    "DOMAIN-SUFFIX,webvpn.hfut.edu.cn,DIRECT",
    "DOMAIN-SUFFIX,cas.hfut.edu.cn,DIRECT",
    "DOMAIN-SUFFIX,alidns.com,DIRECT",
    "DOMAIN-SUFFIX,doh.pub,DIRECT",
    "IP-CIDR,120.209.180.217/32,DIRECT,no-resolve",
    "IP-CIDR,121.251.19.213/32,DIRECT,no-resolve",
    "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
    "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,hfut.edu.cn," + campusGroupName,
    "IP-CIDR,172.31.0.0/16," + campusGroupName + ",no-resolve",
    "IP-CIDR,210.45.240.0/20," + campusGroupName + ",no-resolve",
    "IP-CIDR,121.251.16.0/20," + campusGroupName + ",no-resolve",
    "IP-CIDR,222.195.0.0/18," + campusGroupName + ",no-resolve"{acad_block}
  ];

  const campusRuleSet = new Set(campusRules);
  config.rules = Array.isArray(config.rules) ? config.rules.filter((r) => !campusRuleSet.has(r)) : [];
  config.rules = campusRules.concat(config.rules);
  if (config.dns && Array.isArray(config.dns["fake-ip-filter"])) {{
    for (const bypassDom of ["webvpn.hfut.edu.cn", "cas.hfut.edu.cn", "alidns.com", "doh.pub"]) {{
      if (!config.dns["fake-ip-filter"].includes(bypassDom)) {{
        config.dns["fake-ip-filter"].push(bypassDom);
      }}
    }}
  }}
  if (config.tun && Array.isArray(config.tun["route-exclude-address"])) {{
    const campusExclude = new Set(["172.16.0.0/12", "172.31.0.0/16", "210.45.240.0/20", "121.251.16.0/20", "222.195.0.0/18"]);
    config.tun["route-exclude-address"] = config.tun["route-exclude-address"].filter((c) => !campusExclude.has(c));
  }}
  return config;
}}
"""


def merge_clash_yaml_with_campus(
    upstream_yaml: str,
    proxy_host: str,
    proxy_port: int,
    include_academic: bool = True,
    auth_token: str = "",
) -> str:
    """将用户现有的机场 Clash YAML 与 HFUT 校园网规则无损融合，使外网节点与校园内网同时生效。"""
    import yaml

    cfg = yaml.safe_load(upstream_yaml)
    if not isinstance(cfg, dict):
        raise ValueError("上游 Clash 订阅返回的不是有效的 YAML 配置对象")

    http_name = "🏫 HFUT WebVPN 网关 (推荐)"
    socks_name = "🏫 HFUT WebVPN SOCKS5"
    campus_group = "🏫 校园内网"
    acad_group = "📚 校内文献库"

    http_node: dict = {
        "name": http_name,
        "type": "http",
        "server": proxy_host,
        "port": proxy_port,
        "skip-cert-verify": True,
    }
    socks_node: dict = {
        "name": socks_name,
        "type": "socks5",
        "server": proxy_host,
        "port": proxy_port,
        "skip-cert-verify": True,
    }
    if auth_token:
        http_node["username"] = "hfut"
        http_node["password"] = auth_token
        socks_node["username"] = "hfut"
        socks_node["password"] = auth_token

    old_proxies = [
        p
        for p in (cfg.get("proxies") or [])
        if isinstance(p, dict) and p.get("name") not in (http_name, socks_name, "🏫 HFUT 校园内网网关")
    ]
    cfg["proxies"] = [http_node, socks_node] + old_proxies

    old_groups = [
        g
        for g in (cfg.get("proxy-groups") or [])
        if isinstance(g, dict) and g.get("name") not in (campus_group, acad_group)
    ]
    new_groups: list[dict] = [
        {"name": campus_group, "type": "select", "proxies": [http_name, socks_name, "DIRECT"]}
    ]
    if include_academic:
        new_groups.append({"name": acad_group, "type": "select", "proxies": [http_name, "DIRECT"]})
    cfg["proxy-groups"] = new_groups + old_groups

    campus_rules: list[str] = list(DIRECT_ANTI_LOOP_RULES)
    campus_rules.append(f"DOMAIN-SUFFIX,hfut.edu.cn,{campus_group}")
    for cidr in CAMPUS_CIDRS:
        campus_rules.append(f"IP-CIDR,{cidr},{campus_group},no-resolve")
    if include_academic:
        for dom in ACADEMIC_DOMAINS:
            campus_rules.append(f"DOMAIN-SUFFIX,{dom},{acad_group}")

    campus_rule_set = set(campus_rules)
    old_rules = [r for r in (cfg.get("rules") or []) if r not in campus_rule_set]
    cfg["rules"] = campus_rules + old_rules

    dns_cfg = cfg.get("dns")
    if isinstance(dns_cfg, dict):
        fip = dns_cfg.get("fake-ip-filter")
        if isinstance(fip, list):
            for dom in ("webvpn.hfut.edu.cn", "cas.hfut.edu.cn", "alidns.com", "doh.pub"):
                if dom not in fip:
                    fip.append(dom)

    tun_cfg = cfg.get("tun")
    if isinstance(tun_cfg, dict):
        excl = tun_cfg.get("route-exclude-address")
        if isinstance(excl, list):
            drop = {"172.16.0.0/12", *CAMPUS_CIDRS}
            tun_cfg["route-exclude-address"] = [c for c in excl if c not in drop]

    dumped = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)
    header = "# HFUT WebVPN Clash · 已融合原机场订阅与校园内网规则\n"
    return header + dumped


def build_pac_js(proxy_host: str, proxy_port: int, include_academic: bool = True) -> str:
    """生成系统 PAC 自动代理配置脚本，不安装 Clash 也可直接接管校园内网流量。"""
    dom_checks = ['dnsDomainIs(host, ".hfut.edu.cn")', 'host === "hfut.edu.cn"']
    if include_academic:
        for d in ACADEMIC_DOMAINS:
            dom_checks.append(f'dnsDomainIs(host, ".{d}") || host === "{d}"')
    dom_expr = " || ".join(dom_checks)
    return f"""function FindProxyForURL(url, host) {{
  if (host === "webvpn.hfut.edu.cn" || host === "cas.hfut.edu.cn" || host === "127.0.0.1" || host === "localhost") {{
    return "DIRECT";
  }}
  if (isInNet(host, "172.31.0.0", "255.255.0.0") ||
      isInNet(host, "210.45.240.0", "255.255.240.0") ||
      isInNet(host, "121.251.16.0", "255.255.240.0") ||
      isInNet(host, "222.195.0.0", "255.255.192.0") ||
      {dom_expr}) {{
    return "PROXY {proxy_host}:{proxy_port}; DIRECT";
  }}
  return "DIRECT";
}}
"""


def build_import_links(
    host: str,
    port: int,
    include_academic: bool = True,
    token: str = "",
    lan_host: str = "",
) -> dict[str, str]:
    """生成直接导入 FlClash / Clash / Surge / Shadowrocket 等客户端的全部链接（含局域网扫码链接）。"""
    local_base = f"http://{host}:{port}"
    local_qs_parts = []
    if not include_academic:
        local_qs_parts.append("academic=0")
    if token and host not in ("127.0.0.1", "localhost", "::1"):
        local_qs_parts.append(f"token={quote(token, safe='')}")
    local_qs = ("?" + "&".join(local_qs_parts)) if local_qs_parts else ""
    tok_qs = f"?token={quote(token, safe='')}" if (token and host not in ("127.0.0.1", "localhost", "::1")) else ""

    sub_url = f"{local_base}/sub/clash.yaml{local_qs}"
    provider_url = f"{local_base}/sub/provider.yaml{tok_qs}"
    override_js_url = f"{local_base}/sub/flclash-override.js{local_qs}"
    pac_url = f"{local_base}/proxy.pac{'' if include_academic else '?academic=0'}"
    ca_url = f"{local_base}/ca.crt"

    eff_lan_host = lan_host or host
    lan_qs_parts = []
    if not include_academic:
        lan_qs_parts.append("academic=0")
    if token:
        lan_qs_parts.append(f"token={quote(token, safe='')}")
    lan_qs = ("?" + "&".join(lan_qs_parts)) if lan_qs_parts else ""
    lan_base = f"http://{eff_lan_host}:{port}"
    lan_sub_url = f"{lan_base}/sub/clash.yaml{lan_qs}"

    profile_name = quote("HFUT校园内网", safe="")
    encoded_sub = quote(sub_url, safe="")
    encoded_lan_sub = quote(lan_sub_url, safe="")

    lan_tok_qs = f"?token={quote(token, safe='')}" if token else ""
    return {
        "base_url": local_base,
        "sub_url": sub_url,
        "flclash_deeplink": f"flclash://install-config?url={encoded_sub}&name={profile_name}",
        "clash_deeplink": f"clash://install-config?url={encoded_sub}&name={profile_name}",
        "clashmeta_deeplink": f"clashmeta://install-config?url={encoded_sub}&name={profile_name}",
        "provider_url": provider_url,
        "override_js_url": override_js_url,
        "pac_url": pac_url,
        "ca_url": ca_url,
        "http_proxy": f"http://{host}:{port}",
        "socks5_proxy": f"socks5://{host}:{port}",
        "lan_ip": eff_lan_host,
        "lan_sub_url": lan_sub_url,
        "lan_flclash_deeplink": f"flclash://install-config?url={encoded_lan_sub}&name={profile_name}",
        "lan_clash_deeplink": f"clash://install-config?url={encoded_lan_sub}&name={profile_name}",
        "lan_http_proxy": f"http://{eff_lan_host}:{port}",
        "lan_socks5_proxy": f"socks5://{eff_lan_host}:{port}",
        "ai_base_url": f"{local_base}/v1",
        "lan_ai_base_url": f"{lan_base}/v1{lan_tok_qs}",
    }
