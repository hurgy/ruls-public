#!/usr/bin/env python3
"""Build a complete sing-box config from Clash subscriptions, locally.

sing-box has no proxy-providers, so this script does what Clash did:
fetch every subscription, convert its proxies to sing-box outbounds,
group them with the same name filters as the original Clash config,
and inject them into rules/sing-box/config/config.json (the template
whose regional groups point at the placeholder outbound).

Subscription URLs and node credentials stay on your machine:
put them in subscriptions.json next to this script's repo root
(gitignored), or pass --sub NAME=URL. The output config.local.json
is gitignored too. Never commit either file to a public repo.

Usage:
  pip install pyyaml
  # subscriptions.json:
  # {"Wcloud": "https://...", "良心云": "https://...", "极速": "https://..."}
  python3 scripts/build_sing_box_config.py
  # or: python3 scripts/build_sing_box_config.py --sub Wcloud=https://... --sub 良心云=https://...
"""
import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

PLACEHOLDER = "节点占位-请替换"
# Original Clash anchors:
ACTIVE_PROVIDERS = ["Wcloud"]            # regional groups
EMBY_PROVIDERS = ["良心云", "极速"]       # Emby节点
INFO_RE = re.compile(r"剩余流量|套餐到期|距离下次重置|官网|直连")
REGIONS = {  # group prefix -> (include regex, exclude regex), from the Clash filters
    "香港": (r"(?i:港|HK|Hong)", r"台|日|韩|新|深|美|英"),
    "台湾": (r"(?i:台|TW|Taiwan)", r"港|日|韩|新|深|美|英"),
    "日本": (r"(?i:日|JP|Japan)", r"港|台|韩|新|美|英"),
    "狮城": (r"(?i:新加坡|坡|狮城|SG|Singapore)", r"台|港|日|韩|深|美|英"),
    "美国": (r"(?i:美|US|States|America)", r"港|台|韩|新|日|英"),
}


def fetch(url: str) -> str:
    if url.startswith("@"):  # local file, for testing / offline use
        return Path(url[1:]).expanduser().read_text(encoding="utf-8")
    req = urllib.request.Request(url, headers={"User-Agent": "clash.meta"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", "replace")


def tls_opts(p: dict, default_on: bool = False) -> dict | None:
    if not (p.get("tls") or default_on or p.get("reality-opts")):
        return None
    tls = {"enabled": True}
    sni = p.get("sni") or p.get("servername")
    if sni:
        tls["server_name"] = sni
    if p.get("skip-cert-verify"):
        tls["insecure"] = True
    if p.get("alpn"):
        tls["alpn"] = p["alpn"] if isinstance(p["alpn"], list) else [p["alpn"]]
    fp = p.get("client-fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    reality = p.get("reality-opts") or {}
    if reality:
        tls["reality"] = {"enabled": True, "public_key": reality.get("public-key", ""),
                          "short_id": reality.get("short-id", "")}
    return tls


def transport_opts(p: dict) -> dict | None:
    network = (p.get("network") or "tcp").lower()
    if network == "ws":
        ws = p.get("ws-opts") or {}
        t = {"type": "ws", "path": ws.get("path", "/")}
        headers = ws.get("headers") or {}
        if headers:
            t["headers"] = headers
        return t
    if network == "grpc":
        grpc = p.get("grpc-opts") or {}
        return {"type": "grpc", "service_name": grpc.get("grpc-service-name", "")}
    if network in ("h2", "http"):
        h2 = p.get("h2-opts") or p.get("http-opts") or {}
        t = {"type": "http", "path": (h2.get("path") or ["/"])[0] if isinstance(h2.get("path"), list) else h2.get("path", "/")}
        host = h2.get("host")
        if host:
            t["host"] = host if isinstance(host, list) else [host]
        return t
    return None


def convert(p: dict, tag: str) -> dict | None:
    """One Clash proxy -> one sing-box outbound (None = unsupported, warned)."""
    kind = (p.get("type") or "").lower()
    base = {"tag": tag, "server": p.get("server"), "server_port": int(p.get("port") or 0)}
    if not base["server"] or not base["server_port"]:
        return None
    out = None
    if kind == "ss":
        out = {"type": "shadowsocks", **base, "method": p.get("cipher"), "password": p.get("password")}
        plugin = p.get("plugin")
        if plugin:
            opts = p.get("plugin-opts") or {}
            if plugin == "obfs":
                out["plugin"] = "obfs-local"
                out["plugin_opts"] = f"obfs={opts.get('mode', 'http')};obfs-host={opts.get('host', '')}"
            elif plugin == "v2ray-plugin":
                out["plugin"] = "v2ray-plugin"
                out["plugin_opts"] = f"mode={opts.get('mode', 'websocket')};host={opts.get('host', '')};path={opts.get('path', '/')}"
            else:
                print(f"warning: ss plugin {plugin} not converted for {tag}", file=sys.stderr)
    elif kind == "vmess":
        out = {"type": "vmess", **base, "uuid": p.get("uuid"),
               "security": p.get("cipher") or "auto", "alter_id": int(p.get("alterId") or 0)}
    elif kind == "vless":
        out = {"type": "vless", **base, "uuid": p.get("uuid")}
        if p.get("flow"):
            out["flow"] = p["flow"]
    elif kind == "trojan":
        out = {"type": "trojan", **base, "password": p.get("password")}
    elif kind in ("hysteria2", "hy2"):
        out = {"type": "hysteria2", **base, "password": p.get("password") or p.get("auth")}
        if p.get("obfs"):
            out["obfs"] = {"type": p["obfs"], "password": p.get("obfs-password", "")}
        for clash_key, sb_key in (("up", "up_mbps"), ("down", "down_mbps")):
            if p.get(clash_key):
                m = re.match(r"(\d+)", str(p[clash_key]))
                if m:
                    out[sb_key] = int(m.group(1))
    elif kind == "hysteria":
        out = {"type": "hysteria", **base, "auth_str": p.get("auth-str") or p.get("auth")}
        for clash_key, sb_key in (("up", "up_mbps"), ("down", "down_mbps")):
            if p.get(clash_key):
                m = re.match(r"(\d+)", str(p[clash_key]))
                if m:
                    out[sb_key] = int(m.group(1))
        if p.get("obfs"):
            out["obfs"] = p["obfs"]
    elif kind == "tuic":
        out = {"type": "tuic", **base, "uuid": p.get("uuid"), "password": p.get("password")}
        if p.get("congestion-controller"):
            out["congestion_control"] = p["congestion-controller"]
        if p.get("udp-relay-mode"):
            out["udp_relay_mode"] = p["udp-relay-mode"]
    elif kind == "anytls":
        out = {"type": "anytls", **base, "password": p.get("password")}
    elif kind == "socks5":
        out = {"type": "socks", **base, "version": "5"}
        if p.get("username"):
            out["username"], out["password"] = p["username"], p.get("password", "")
    elif kind == "http":
        out = {"type": "http", **base}
        if p.get("username"):
            out["username"], out["password"] = p["username"], p.get("password", "")
    elif kind == "snell":
        out = {"type": "snell", **base, "psk": p.get("psk"), "version": int(p.get("version") or 4)}
        obfs = p.get("obfs-opts") or {}
        if obfs.get("mode"):
            out["obfs_mode"] = obfs["mode"]
            if obfs.get("host"):
                out["obfs_host"] = obfs["host"]
    else:
        print(f"warning: unsupported type {kind!r} skipped: {tag}", file=sys.stderr)
        return None
    tls = tls_opts(p, default_on=kind in ("trojan", "hysteria2", "hy2", "hysteria", "tuic", "anytls"))
    if tls:
        out["tls"] = tls
    transport = transport_opts(p)
    if transport and kind in ("vmess", "vless", "trojan"):
        out["transport"] = transport
    return out


def region_nodes(nodes: list[dict], region: str, residential: bool) -> list[str]:
    inc, exc = REGIONS[region]
    tags = []
    for n in nodes:
        name = n["name"]
        if not re.search(inc, name) or re.search(exc, name):
            continue
        if residential != ("家宽" in name):
            continue
        tags.append(n["tag"])
    return tags


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sub", action="append", default=[], metavar="NAME=URL",
                    help="subscription; repeatable. URL may be @local-file.yaml")
    ap.add_argument("--subs-file", default=str(root / "subscriptions.json"))
    ap.add_argument("--template", default=str(root / "rules/sing-box/config/config.json"))
    ap.add_argument("--out", default=str(root / "config.local.json"))
    args = ap.parse_args()

    try:
        import yaml
    except ImportError:
        sys.exit("需要 PyYAML 解析 Clash 订阅: pip install pyyaml")

    subs: dict[str, str] = {}
    subs_path = Path(args.subs_file)
    if subs_path.exists():
        subs.update(json.loads(subs_path.read_text(encoding="utf-8")))
    for item in args.sub:
        name, _, url = item.partition("=")
        subs[name.strip()] = url.strip()
    if not subs:
        sys.exit(f"没有订阅: 在 {subs_path} 写入 {{\"Wcloud\": \"https://...\", ...}}，或用 --sub NAME=URL")

    nodes: list[dict] = []  # {provider, name, tag, type, outbound}
    seen: set[str] = set()
    for provider, url in subs.items():
        if not url:
            continue
        try:
            text = fetch(url)
        except Exception as e:  # e.g. Cloudflare bot wall: keep other providers
            print(f"warning: {provider} 拉取失败 ({e})，跳过", file=sys.stderr)
            continue
        data = yaml.safe_load(text) or {}
        proxies = data.get("proxies") or []
        count = 0
        for p in proxies:
            name = str(p.get("name") or "").strip()
            if not name:
                continue
            tag = f"{provider}/{name}"
            if tag in seen:
                tag = f"{tag} ({count})"
            outbound = convert(p, tag)
            if outbound is None:
                continue
            seen.add(tag)
            nodes.append({"provider": provider, "name": name, "tag": tag,
                          "type": (p.get("type") or "").lower(), "outbound": outbound})
            count += 1
        print(f"{provider}: {count} 个节点")

    if not nodes:
        sys.exit("所有订阅都拉取失败，没有可用节点")
    active = [n for n in nodes if n["provider"] in ACTIVE_PROVIDERS] or nodes
    emby_pool = [n for n in nodes if n["provider"] in EMBY_PROVIDERS]
    emby = [n["tag"] for n in emby_pool
            if n["type"] in ("hysteria2", "hy2")
            and not re.search(r"(?i:日本|JP|Japan|东京|大阪|埼玉|🇯🇵)", n["name"])
            and not INFO_RE.search(n["name"])]

    groups: dict[str, list[str]] = {}
    for region in REGIONS:
        for residential, suffix in ((False, "节点"), (True, "家宽节点")):
            tags = region_nodes(active, region, residential)
            groups[f"{region}{suffix}"] = tags
            groups[f"{region}{'家宽' if residential else ''}故转"] = tags
            groups[f"{region}{'家宽' if residential else ''}自动"] = tags
    groups["Emby节点"] = emby
    groups["自动选择"] = [n["tag"] for n in active if not INFO_RE.search(n["name"])]
    groups["全部节点"] = [n["tag"] for n in nodes if not INFO_RE.search(n["name"])]

    config = json.loads(Path(args.template).read_text(encoding="utf-8"))
    outbounds = []
    for o in config["outbounds"]:
        if o["tag"] == PLACEHOLDER:
            continue  # placeholder removed; real nodes appended below
        if o["tag"] in groups:
            members = groups[o["tag"]] or ["直连"]
            if not groups[o["tag"]]:
                print(f"warning: {o['tag']} 没有匹配节点，暂用直连", file=sys.stderr)
            extra = ["直连"] if o["type"] == "selector" and "直连" not in members else []
            o = {**o, "outbounds": members + extra}
            o.pop("default", None)  # older cores reject selector.default; first member is the default
        o.pop("default", None)
        outbounds.append(o)
    outbounds.extend(n["outbound"] for n in nodes)
    config["outbounds"] = outbounds

    tags = {o["tag"] for o in outbounds}
    assert PLACEHOLDER not in tags
    for o in outbounds:
        for ref in o.get("outbounds", []):
            assert ref in tags, f"{o['tag']} -> missing {ref}"

    Path(args.out).write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"已生成 {args.out}（{len(nodes)} 个节点，占位出站已移除）")
    print("提醒: 该文件含节点凭据，不要提交到公开仓库。")


if __name__ == "__main__":
    main()
