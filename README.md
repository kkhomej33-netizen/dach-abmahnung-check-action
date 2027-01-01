# DACH Abmahnung Check Action & CLI (`§ 356a BGB` / ODR / `§ 5 DDG` / Google Fonts)

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+ Stdlib Only](https://img.shields.io/badge/dependencies-0-2ea44f)](src/dach_abmahnung_check/scanner.py)
[![Webhooks](https://img.shields.io/badge/alerts-Slack%20%7C%20Discord%20%7C%20Feishu%20%7C%20DingTalk%20%7C%20WeCom-brightgreen)](#webhook-alerts--ssrf-protection)
[![Empirical Study](https://img.shields.io/badge/NOCTUA%20Open%20Index-DACH%20Compliance%20Audit-0f766e)](https://kkhomej33-netizen.github.io/noctua-open-index/studies/dach-abmahnung-compliance-audit.html)
[![Official MCP Registry (8)](https://img.shields.io/badge/Official%20MCP%20Registry-8%20Live%20Servers-1d4ed8)](https://kkhomej33-netizen.github.io/noctua-open-index/ecosystem.html)
[![noctua-b2b-mcp](https://img.shields.io/badge/MCP%20Toolkit-noctua--b2b--mcp-7c3aed)](https://github.com/kkhomej33-netizen/noctua-b2b-mcp)

> **Strict Legal Boundary / 严格法律边界声明**
> This open-source CLI & GitHub Action provides automated **static-HTML technical regression monitoring** only. It is **NOT a German law firm**, does **NOT** constitute legal advice under Germany's Legal Services Act (**RDG**, *keine Rechtsberatung*), and provides **NO** indemnity, legal defense, or warranty against warning letters (*Abmahnungen*).
>
> 本开源工具仅基于公开静态 HTML 提供自动化技术合规回归预警，**绝非德国执业律所**，不构成德国《法律服务法》（RDG）项下的法律咨询意见（*keine Rechtsberatung*），亦不提供任何警告函免罚担保或法律理赔兜底。

---

## Why This Exists (English)

Shopify, WooCommerce, and Shopware theme updates frequently overwrite footer templates, re-introduce retired legal snippets, or re-enable external Google Fonts stylesheets. **DACH Abmahnung Check** runs in **GitHub Actions** (or locally as a **zero-dependency Python CLI**) after every theme update to catch four high-frequency German/Austrian/Swiss storefront regressions in seconds:

1. **`§ 356a BGB` Electronic Withdrawal Button (*Widerrufsbutton*, mandatory from 2026-06-19)**
   - Inspects homepage/footer static HTML for a guest-accessible `"Vertrag widerrufen"` / `"Bestellung widerrufen"` entry and checks the landing page for a login wall or two-step `"Widerruf bestätigen"` confirmation form.
   - **Honest CSR / Shadow DOM Caveat**: Because this tool uses pure HTTP without a headless browser, if your withdrawal button is injected purely by client-side JavaScript (React/Vue/Shopify App Block) or Shadow DOM, static HTML inspection will flag `unverified_csr` with an explicit manual verification notice rather than pretending JS executed.
2. **Retired EU ODR Dead Links (`ec.europa.eu/consumers/odr`, shut down 2025-07-20)**
   - Scans homepage, Impressum, Widerruf, and AGB pages for residual `ec.europa.eu/consumers/odr` URLs that can trigger § 5 UWG misleading-consumer complaints.
3. **Repealed `§ 5 TMG` References & `§ 5 DDG` Impressum Basics**
   - Checks Impressum reachability (HTTP 200), direct homepage link presence, outdated `§ 5 TMG` / `Telemediengesetz` references (replaced by `§ 5 DDG` on 2024-05-14), and plain-text presence of email, street address, and register/VAT ID.
4. **External Google Fonts (`fonts.googleapis.com` / `fonts.gstatic.com`)**
   - Detects unproxied `<link>`, `src`, and CSS `url(...)` references to external Google Fonts servers (GDPR / LG München I risk).

### Anti-Bot Honesty (`WAF_BLOCKED`)
If a storefront returns Cloudflare Turnstile, Challenge, 403, or 429 anti-bot pages, the scanner **never** tries to bypass challenges and **never** emits false legal violations — it reports `WAF_BLOCKED` cleanly (`exit 0`).

---

## Quick Start

### 1. Run Locally (Zero `pip install`)

```bash
# Scan one or more DACH storefronts and output Markdown
python3 scripts/check_dach.py https://shop.example.de

# Output machine-readable JSON & fail CI only on CRITICAL
python3 scripts/check_dach.py https://shop.example.de --format json --fail-on critical

# Dry-run DingTalk (msgtype=markdown) / Slack / Feishu / Discord / WeCom webhook
WEBHOOK_URL="https://oapi.dingtalk.com/robot/send?access_token=YOUR_TOKEN" \
python3 scripts/check_dach.py https://shop.example.de --dry-run
```

### 2. Use as a GitHub Action on Every Theme Update

```yaml
name: DACH Theme Compliance Guard
on:
  push:
    paths:
      - "layout/**"
      - "sections/**"
      - "templates/**"
  schedule:
    - cron: "30 6 * * *"

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: kkhomej33-netizen/dach-abmahnung-check-action@v1
        with:
          target_urls: "https://shop.example.de"
          fail_on: "critical"
          webhook_url: ${{ secrets.WEBHOOK_URL }}
          webhook_platform: "auto"
```

---

## 中文使用指南

每次升级 Shopify / WooCommerce / Shopware 主题或安装新插件时，页脚模板很容易意外回滚，导致**德国/奥地利/瑞士（DACH）独立站**重新踩中律师警告函（*Abmahnung*）雷区。本仓库提供**零第三方依赖、纯 Python 标准库**的 MIT 开源 CLI 与 GitHub Action，每次发版或每日定时自动巡检：

| 检核维度 | 对应德语区法规节点 | 静态 HTML 扫描行为与诚实边界 |
| :--- | :--- | :--- |
| **电子撤回按钮** | `§ 356a BGB`（2026-06-19 强制生效） | 检查首页/页脚是否存在免登录 `Vertrag widerrufen` 入口与两步确认页；**若通过前端 CSR/Shadow DOM 动态渲染，明确输出 `unverified_csr` 人工复核提示，绝不伪装浏览器执行** |
| **欧盟 ODR 死链** | 欧盟条例 2024/3228 & `§ 5 UWG`（2025-07-20 已关停） | 遍历首页、Impressum、Widerruf、AGB 扫描 `ec.europa.eu/consumers/odr` 残留 |
| **Impressum 与废止 TMG** | `§ 5 DDG`（2024-05-14 取代 `§ 5 TMG`） | 检查 Impressum 可达性、首页直达链接、是否仍误引 `§ 5 TMG` 及邮箱/地址/税号纯文本要素 |
| **外部 Google Fonts** | GDPR / LG München I | 检查 HTML 与内联 CSS 中是否裸连 `fonts.googleapis.com` / `fonts.gstatic.com` |

### Webhook Alerts & SSRF Protection

支持 **Slack**、**Discord**、**飞书 / Lark**（`interactive` 卡片 + 可选加签）、**钉钉**（强制使用 `"msgtype": "markdown"` + 可选加签）、**企业微信**（`markdown` 红卡）五大通道：
- **强制 HTTPS + 私网 SSRF 拦截**：Webhook 与目标扫描 URL（含逐跳最多 5 跳重定向）均拦截 `localhost`、`127.0.0.0/8`、RFC-1918 私网、CGNAT `100.64.0.0/10`、云元数据 `169.254.169.254`、`::1`、`::ffff:127.0.0.1`、`.local`/`.internal` 及 DNS 解析私网地址。
- **1 MB 流式截断**：防大响应包耗尽 CI 内存。

---

## Local Tests

```bash
uv run --with pytest pytest -v tests/
```

---

## Need 7×24 Managed DACH Monitoring + § 11 PAngV 30-Day Price History?

This MIT repository is ideal for CI/CD theme-release checks. If your team manages multiple DACH storefronts and also needs **7×24 scheduled drift monitoring with 3-minute debounce** plus **§ 11 PAngV 30-day rolling lowest-price tracking** across Shopify/WooCommerce catalogs, explore the Noctua open ecosystem and cloud tooling index at **[Noctua Open Index](https://kkhomej33-netizen.github.io/noctua-open-index/)** and **[github.com/kkhomej33-netizen](https://github.com/kkhomej33-netizen)**.

---

## Disclosure & License

Released under the [MIT License](LICENSE). Independently developed and maintained by **Noctua Data** with AI-assisted engineering. Always consult a qualified German attorney (*Rechtsanwalt*) for formal legal compliance sign-off.
