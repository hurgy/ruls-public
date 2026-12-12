# sing-box 配置（由 Clash/Mihomo YAML 转换）

`config.json` 由原 Clash 配置转换而来，目标版本 sing-box 1.12+（新版 DNS 服务器格式）。

## 使用前必须改：节点

原 YAML 里只有 provider 名称（Wcloud / 良心云 / 极速），没有 `proxy-providers` 的订阅地址；
sing-box 本身也没有 Clash 的 proxy-provider / filter 机制，无法按名称正则自动分组。

所以配置里所有地区组（香港节点、台湾家宽节点、故转、自动、Emby节点等）暂时都指向一个占位出站：

```json
{ "type": "socks", "tag": "节点占位-请替换", "server": "127.0.0.1", "server_port": 1080 }
```

把你的真实节点加进 `outbounds`，再把各地区组的 `outbounds` 换成对应节点 tag 即可。
原 Clash 的分组过滤口径：地区组按名称含地区关键词筛选，家宽组额外要求名称含「家宽」，
普通组排除「家宽」；Emby节点排除日本节点与非 Hysteria2 协议、排除流量/到期提示节点。

> ⚠️ 本仓库是公开的：不要把订阅链接、节点密码/UUID 直接提交进来，填好节点的版本请只放在本地。

## 转换对照

- mixed-port 7890 → mixed 入站 `0.0.0.0:7890`（allow-lan）
- TUN（mixed 栈、auto-route、DNS 劫持）→ tun 入站 + `hijack-dns` 规则；`auto-redirect` 为 Linux 专有，未保留
- sniffer → `sniff` 规则动作（sing-box 默认嗅探 HTTP/TLS/QUIC）
- fake-ip（198.18.0.0/16）→ fakeip DNS 服务器 `198.18.0.0/15`；`.lan/.local`、geosite:cn、
  private/apple@cn/microsoft@cn/steam@cn 走国内 DoH 真实解析，其余 A/AAAA 走 fakeip
  （原 `fakeipfilter_domain` 的 .mrs 无 sing-box 对应源，用上述规则集替代）
- 国内 DoH（阿里/腾讯，`disable-qtype-65`）→ `dns-cn`，并以 HTTPS 查询类型拒绝规则实现禁用 qtype 65
- 海外 DoH（8.8.8.8 / Cloudflare，`#默认代理`）→ `dns-proxy`，detour 为「默认代理」
- proxy-groups 的 select → selector；url-test → urltest（tolerance/interval 保留）；
  fallback 在 sing-box 无对应类型，映射为 tolerance 0 的 urltest
- rules 顺序原样保留；GEOSITE,cn → cn 规则集；MATCH → `route.final`（🐟 漏网之鱼）
- rule-providers 的 .mrs → MetaCubeX `sing` 分支同名 `.srs`（binary 格式）；
  自有规则（Emby/Proxy/Direct/Hark/Muse/Apple-ota-block）→ 本仓库 `rules/sing-box/*.json`（source 格式）
- external-controller / zashboard → `experimental.clash_api`；profile.store-fake-ip → cache_file.store_fakeip
- 图标（icon）sing-box 不支持，未保留；ipv6 关闭 → DNS `ipv4_only`

## 安全提醒

`clash_api` 监听 `0.0.0.0:9090` 且 secret 为空、mixed 入站对局域网开放，
与原 Clash 配置一致；在不可信网络下请改 secret 或改为只监听 127.0.0.1。

## 本地生成完整配置（去掉占位）

仓库根目录的 `scripts/build_sing_box_config.py` 会拉取全部订阅、转换节点、
按原 Clash 过滤口径分组（地区组用 Wcloud，Emby节点用良心云+极速的 Hysteria2 且排除日本），
生成没有占位出站的 `config.local.json`：

```bash
pip install pyyaml
# 在仓库根目录新建 subscriptions.json（已 gitignore，不要提交）：
# {"Wcloud": "https://...", "良心云": "https://...", "极速": "https://..."}
python3 scripts/build_sing_box_config.py
# 或直接传参：python3 scripts/build_sing_box_config.py --sub Wcloud=https://... --sub 良心云=https://...
```

支持 ss / vmess / vless / trojan / hysteria / hysteria2 / tuic / anytls / socks5 / http / snell，
含 ws/grpc/h2 传输、TLS/Reality/uTLS。某个地区组没有匹配节点时会警告并暂用直连。
更新节点时重跑脚本即可；生成的 `config.local.json` 含凭据，已 gitignore，不要提交。
