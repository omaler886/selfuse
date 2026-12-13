# selfuse rules

## sing-box SRS 广告规则

| 文件 | 范围 | Raw URL |
| --- | --- | --- |
| `sing-box/rule-set/full.srs` | 全去广告：合并中国、全球、PCDN、监控拦截、Wuming 和 mihomo 官方广告规则 | `https://raw.githubusercontent.com/omaler886/selfuse/main/sing-box/rule-set/full.srs` |
| `sing-box/rule-set/lite.srs` | 中国广告、HTTPDNS 中国广告、PCDN 和 `lite-extra` | `https://raw.githubusercontent.com/omaler886/selfuse/main/sing-box/rule-set/lite.srs` |
| `sing-box/rule-set/lite-extra.srs` | 手工维护的补充域名及其全部子域 | `https://raw.githubusercontent.com/omaler886/selfuse/main/sing-box/rule-set/lite-extra.srs` |
| `sing-box/rule-set/global.srs` | 全球广告来源中扣除中国广告、HTTPDNS 中国广告和 PCDN | `https://raw.githubusercontent.com/omaler886/selfuse/main/sing-box/rule-set/global.srs` |

## Mihomo MRS 广告规则

| 文件 | 范围 | Raw URL |
| --- | --- | --- |
| `full.mrs` | 全去广告：合并中国、全球、PCDN、监控拦截、Wuming 和 mihomo 官方广告规则 | `https://raw.githubusercontent.com/omaler886/selfuse/main/full.mrs` |
| `lite.mrs` | 中国广告、HTTPDNS 中国广告、PCDN 和 `lite-extra` | `https://raw.githubusercontent.com/omaler886/selfuse/main/lite.mrs` |
| `lite-extra.mrs` | 手工维护的补充域名及其全部子域 | `https://raw.githubusercontent.com/omaler886/selfuse/main/lite-extra.mrs` |
| `global.mrs` | 全球广告来源中扣除中国广告、HTTPDNS 中国广告和 PCDN | `https://raw.githubusercontent.com/omaler886/selfuse/main/global.mrs` |
| `ad-domain.mrs` | 兼容旧配置的 full 别名 | `https://raw.githubusercontent.com/omaler886/selfuse/main/ad-domain.mrs` |
| `ad-ip.mrs` | 广告相关 IP/CIDR 规则 | `https://raw.githubusercontent.com/omaler886/selfuse/main/ad-ip.mrs` |

## 上游来源

`rules/sources/ad-upstreams.json` 记录完整来源、分支、路径、输出文件和计数。每个域名规则集在 `outputs` 中同时列出 Mihomo MRS 和 sing-box SRS 产物。

| 来源 | 仓库/分支 | 路径或地址 |
| --- | --- | --- |
| `ads-cn` | `omaler886/selfuse@main` | `ads-cn.mrs`，由 anti-AD、privacy-protection-tools/anti-AD、Cats-Team/AdRules 和本仓库精选规则生成 |
| `ads-global` | `omaler886/selfuse@main` | `ads-global.mrs`，由 Hagezi Pro、Hagezi Ultimate 和本仓库精选规则生成 |
| `mihomo-category-ads-all` | `MetaCubeX/meta-rules-dat@meta` | `geo/geosite/category-ads-all.mrs` |
| `httpdns-cn@ads` | `MetaCubeX/meta-rules-dat@meta` | `geo/geosite/category-httpdns-cn@ads.mrs` |
| `wuming-adguard-lite` | `Wuming155/AdGuard-Rules` GitHub Releases | `releases/latest/download/adguard_lite.txt` |
| `wuming-hosts` | `Wuming155/AdGuard-Rules` GitHub Releases | `releases/latest/download/hosts_rules.txt` |
| `wuming-whitelist` | `Wuming155/AdGuard-Rules` GitHub Releases | `releases/latest/download/whitelist.txt`，用于从合并结果扣除例外 |
| `pcdn` | `omaler886/selfuse@main` | `pcdn.mrs`，由 `rules/sources/pcdn-curated.txt` 生成 |
| `lite-extra` | `omaler886/selfuse@main` | `lite-extra.mrs`，由 `rules/sources/lite-extra-curated.txt` 生成，仅并入 `lite` |
| `monitoring-block` | `omaler886/selfuse@main` | `monitoring-block.mrs`，由本仓库精选规则和 hagezi OEM 遥测上游列表生成 |

Wuming155 自 2026-09-01 起将规则移至 GitHub Releases，旧的 `main/dist` 地址已失效。上游 README 有再分发限制提示；公开托管前应确认使用方式符合上游要求。

## 生成命令

```bash
python3 scripts/update_ad_pcdn_rules.py ./mihomo
python3 scripts/update_merged_ad_rules.py ./mihomo ./sing-box-bin
```

`update_merged_ad_rules.py` 先将补充清单编译成 `lite-extra.mrs` 和 `sing-box/rule-set/lite-extra.srs`，再读取本次生成的 `lite-extra.mrs`，与其他上游去重合并，生成 `lite.mrs` 和 `sing-box/rule-set/lite.srs`。脚本同时构建 `full`、`global`、`ad-domain.mrs` 和 `ad-ip.mrs`，并更新 `rules/sources/ad-upstreams.json`。

运行 `python3 -m unittest discover -s tests -v` 可离线验证上游地址、来源记录和下载异常处理；更新工作流也会先运行这些测试。

## Cloudflare Worker

本仓库仍保留私有导航 Worker：密码登录、书签、天气、背景图和 KV 数据。部署前配置 `wrangler.toml` 的 KV Namespace，并设置 `ACCESS_PASSWORD` 与 `SESSION_SECRET`。
