"""命令行与 GitHub Actions 入口模块：渲染 Markdown/JSON 报告、写入 Step Summary 并触发五通道告警。"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Callable, Sequence

from .scanner import (
    DEFAULT_USER_AGENT,
    LEGAL_DISCLAIMER_EN,
    LEGAL_DISCLAIMER_ZH,
    ScanReport,
    scan_storefront,
)
from .security import SafeHttpResponse
from .webhooks import send_webhook_alert


def parse_url_list(raw_values: Sequence[str]) -> list[str]:
    """拆分逗号、分号或换行分隔的目标站点 URL 并保持顺序去重。"""
    urls: list[str] = []
    for item in raw_values:
        for part in re.split(r"[,;\n\r]+", item or ""):
            cleaned = part.strip()
            if cleaned and cleaned not in urls:
                urls.append(cleaned)
    return urls


def render_markdown_report(reports: list[ScanReport]) -> str:
    """将多站点 DACH 合规扫描结果渲染为高可读性 Markdown 报告（适配 GitHub Step Summary）。"""
    lines = [
        "# DACH Abmahnung Compliance Check Report",
        "",
        "| Storefront | Verdict | Score | § 356a BGB Button | EU ODR Link | § 5 DDG / TMG | Google Fonts |",
        "| :--- | :--- | :---: | :--- | :--- | :--- | :--- |",
    ]
    for r in reports:
        wb = r.rules.get("widerrufsbutton", {}).get("status", "n/a")
        odr = r.rules.get("odr", {}).get("status", "n/a")
        imp = r.rules.get("impressum", {}).get("status", "n/a")
        gf = r.rules.get("google_fonts", {}).get("status", "n/a")
        lines.append(
            f"| `{r.final_url}` | **{r.verdict}** | {r.compliance_score}/100 | `{wb}` | `{odr}` | `{imp}` | `{gf}` |"
        )

    for r in reports:
        lines.extend(["", f"## `{r.final_url}` ({r.verdict} · {r.compliance_score}/100)"])
        if not r.issues:
            lines.append("- No static compliance regressions detected across checked pages.")
            continue
        for iss in r.issues:
            lines.append(f"- **[{iss.severity} · {iss.code}]** ({iss.legal_ref}) {iss.title_en}")
            lines.append(f"  - Detail: {iss.detail_en}")
            lines.append(f"  - Action: {iss.recommendation_en}")

    lines.extend(
        [
            "",
            "---",
            f"> {LEGAL_DISCLAIMER_EN}",
            f"> {LEGAL_DISCLAIMER_ZH}",
        ]
    )
    return "\n".join(lines) + "\n"


def compute_exit_code(reports: list[ScanReport], fail_on: str) -> int:
    """依据 --fail-on 策略计算 CI 退出码（WAF_BLOCKED 永不触发误杀失败）。"""
    mode = (fail_on or "critical").strip().lower()
    if mode == "never":
        return 0
    if mode == "warning":
        return 1 if any(r.verdict in ("CRITICAL", "WARNING") for r in reports) else 0
    return 1 if any(r.verdict == "CRITICAL" for r in reports) else 0


def build_arg_parser() -> argparse.ArgumentParser:
    """构造 CLI 参数解析器。"""
    parser = argparse.ArgumentParser(
        prog="dach-abmahnung-check",
        description="检查 DACH 德语独立站 § 356a BGB 电子撤回按钮、欧盟 ODR 死链、§ 5 TMG/DDG 与 Google Fonts 裸连。",
    )
    parser.add_argument(
        "urls",
        nargs="*",
        help="目标德语独立站 URL（未传入时回退读取 TARGET_URLS 环境变量）",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "warning", "never"),
        default=os.getenv("FAIL_ON", "critical"),
        help="触发非零退出码的最低风险级别（默认 critical）",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default=os.getenv("OUTPUT_FORMAT", "markdown"),
        help="输出格式：markdown 或 json",
    )
    parser.add_argument(
        "--output",
        default=os.getenv("REPORT_OUTPUT_PATH", ""),
        help="可选报告保存路径",
    )
    parser.add_argument(
        "--webhook-url",
        default=os.getenv("WEBHOOK_URL", ""),
        help="可选告警 Webhook HTTPS 地址（支持 Slack/Discord/飞书/钉钉/企微）",
    )
    parser.add_argument(
        "--webhook-platform",
        default=os.getenv("WEBHOOK_PLATFORM", "auto"),
        help="Webhook 平台：auto | slack | discord | feishu | dingtalk | wecom",
    )
    parser.add_argument(
        "--webhook-secret",
        default=os.getenv("WEBHOOK_SECRET", ""),
        help="可选飞书或钉钉机器人加签密钥",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(os.getenv("REQUEST_TIMEOUT_SEC", "10")),
        help="单次 HTTP 请求超时秒数（默认 10 秒）",
    )
    parser.add_argument(
        "--user-agent",
        default=os.getenv("USER_AGENT", DEFAULT_USER_AGENT),
        help="自定义 User-Agent（便于在自有 WAF 白名单放行）",
    )
    parser.add_argument(
        "--notify-always",
        action="store_true",
        default=os.getenv("NOTIFY_ALWAYS", "").strip().lower() in ("1", "true", "yes"),
        help="即便全部站点通过也强制推送 Webhook 摘要",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=os.getenv("DRY_RUN", "").strip().lower() in ("1", "true", "yes"),
        help="仅打印 Webhook JSON 不实际发送 HTTP POST",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    fetch_fn: Callable[..., SafeHttpResponse] | None = None,
    resolve_dns: bool = True,
) -> int:
    """主入口函数，返回进程退出码。"""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    raw_urls = list(args.urls)
    if not raw_urls and os.getenv("TARGET_URLS"):
        raw_urls = [os.getenv("TARGET_URLS", "")]
    target_urls = parse_url_list(raw_urls)
    if not target_urls:
        print("错误：请通过命令行参数或 TARGET_URLS 环境变量提供至少一个 DACH 独立站 URL。", file=sys.stderr)
        return 2

    reports = [
        scan_storefront(
            url,
            timeout=args.timeout,
            user_agent=args.user_agent,
            fetch_fn=fetch_fn,
            resolve_dns=resolve_dns,
        )
        for url in target_urls
    ]

    md_output = render_markdown_report(reports)
    rendered = (
        json.dumps([r.to_dict() for r in reports], ensure_ascii=False, indent=2)
        if args.format == "json"
        else md_output
    )
    print(rendered)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")

    # 在 GitHub Actions 运行环境中自动写入 Step Summary
    summary_file = os.getenv("GITHUB_STEP_SUMMARY", "").strip()
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(md_output)

    # 存在告警或开启 --notify-always 且配置了 Webhook 时执行推送
    has_alert = any(r.verdict in ("CRITICAL", "WARNING") for r in reports)
    if args.webhook_url and (has_alert or args.notify_always or args.dry_run):
        res = send_webhook_alert(
            args.webhook_url,
            reports,
            platform=args.webhook_platform,
            secret=args.webhook_secret,
            dry_run=args.dry_run,
            resolve_dns=resolve_dns,
        )
        if args.dry_run:
            print(json.dumps(res["payload"], ensure_ascii=False, indent=2), file=sys.stderr)

    return compute_exit_code(reports, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
