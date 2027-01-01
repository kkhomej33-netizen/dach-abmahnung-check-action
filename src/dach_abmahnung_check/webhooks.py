"""多通道告警 Webhook 推送模块：支持 Slack / Discord / 飞书 / 钉钉（markdown）/ 企业微信，强制 HTTPS + SSRF 拦截。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from .scanner import LEGAL_DISCLAIMER_EN, LEGAL_DISCLAIMER_ZH, ScanReport
from .security import validate_webhook_url

SUPPORTED_PLATFORMS = ("slack", "discord", "feishu", "dingtalk", "wecom")


def detect_webhook_platform(webhook_url: str, configured: str = "auto") -> str:
    """根据显式配置或 Webhook 域名自动识别目标群聊机器人平台。"""
    override = (configured or "auto").strip().lower()
    if override == "lark":
        return "feishu"
    if override in ("wechat", "qywx", "wxwork"):
        return "wecom"
    if override in SUPPORTED_PLATFORMS:
        return override

    host = (urllib.parse.urlparse(webhook_url).hostname or "").lower()
    if "discord.com" in host or "discordapp.com" in host:
        return "discord"
    if "feishu.cn" in host or "larksuite.com" in host:
        return "feishu"
    if "dingtalk.com" in host:
        return "dingtalk"
    if "qyapi.weixin.qq.com" in host or "weixin.qq.com" in host:
        return "wecom"
    return "slack"


def compute_feishu_signature(timestamp_sec: str, secret: str) -> str:
    """计算飞书自定义机器人 HMAC-SHA256 签名。"""
    key = f"{timestamp_sec}\n{secret}".encode("utf-8")
    digest = hmac.new(key, b"", hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def compute_dingtalk_signature(timestamp_ms: str, secret: str) -> str:
    """计算钉钉自定义机器人加签值。"""
    key = secret.encode("utf-8")
    msg = f"{timestamp_ms}\n{secret}".encode("utf-8")
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def _summarize_reports(reports: list[ScanReport]) -> dict[str, Any]:
    """聚合多个站点的扫描指标与核心命中问题摘要。"""
    critical_sites = [r for r in reports if r.verdict == "CRITICAL"]
    warning_sites = [r for r in reports if r.verdict == "WARNING"]
    waf_sites = [r for r in reports if r.verdict == "WAF_BLOCKED"]
    pass_sites = [r for r in reports if r.verdict == "PASS"]

    highlights: list[str] = []
    for report in reports:
        for issue in report.issues:
            if issue.severity in ("CRITICAL", "WARNING"):
                highlights.append(f"[{issue.severity}] {report.final_url} — {issue.code}: {issue.title_en}")
            if len(highlights) >= 8:
                break
        if len(highlights) >= 8:
            break

    return {
        "total": len(reports),
        "critical": len(critical_sites),
        "warning": len(warning_sites),
        "waf_blocked": len(waf_sites),
        "passed": len(pass_sites),
        "highlights": highlights,
        "checked_at": reports[0].checked_at if reports else "",
    }


def format_slack_payload(reports: list[ScanReport]) -> dict[str, Any]:
    """构造 Slack Incoming Webhook Block Kit 富文本载荷。"""
    meta = _summarize_reports(reports)
    headline = (
        f"DACH Abmahnung Check: {meta['critical']} Critical, {meta['warning']} Warning, "
        f"{meta['passed']} Pass ({meta['total']} site(s))"
    )
    bullet_text = "\n".join(f"• {line}" for line in meta["highlights"]) or "• All scanned checks passed."
    return {
        "text": headline,
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": headline[:150], "emoji": False}},
            {"type": "section", "text": {"type": "mrkdwn", "text": bullet_text[:2900]}},
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"{LEGAL_DISCLAIMER_EN} | UTC: {meta['checked_at']}"}],
            },
        ],
    }


def format_discord_payload(reports: list[ScanReport]) -> dict[str, Any]:
    """构造 Discord Webhook Embed 卡片载荷。"""
    meta = _summarize_reports(reports)
    color = 0xDC2626 if meta["critical"] > 0 else (0xD97706 if meta["warning"] > 0 else 0x16A34A)
    desc_lines = [f"- {line}" for line in meta["highlights"]] or ["- All scanned checks passed."]
    return {
        "content": (
            f"DACH Abmahnung Check: **{meta['critical']} Critical**, "
            f"**{meta['warning']} Warning**, **{meta['passed']} Pass**."
        ),
        "embeds": [
            {
                "title": f"DACH Storefront Compliance Regression ({meta['total']} site(s))",
                "color": color,
                "description": "\n".join(desc_lines)[:3800],
                "footer": {"text": f"{LEGAL_DISCLAIMER_EN[:220]} · {meta['checked_at']}"},
            }
        ],
    }


def format_feishu_payload(reports: list[ScanReport]) -> dict[str, Any]:
    """构造飞书 / Lark 交互式卡片载荷（msg_type=interactive）。"""
    meta = _summarize_reports(reports)
    template = "red" if meta["critical"] > 0 else ("orange" if meta["warning"] > 0 else "green")
    body_md = "\n".join(f"- {line}" for line in meta["highlights"]) or "- 全部检测站点均通过静态合规基线。"
    return {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {
                "template": template,
                "title": {
                    "tag": "plain_text",
                    "content": (
                        f"DACH 合规回归自检：{meta['critical']} 高危 / {meta['warning']} 警告 / {meta['passed']} 通过"
                    ),
                },
            },
            "elements": [
                {"tag": "div", "text": {"tag": "lark_md", "content": body_md}},
                {"tag": "note", "elements": [{"tag": "plain_text", "content": LEGAL_DISCLAIMER_ZH}]},
            ],
        },
    }


def format_dingtalk_payload(reports: list[ScanReport]) -> dict[str, Any]:
    """构造钉钉机器人 Markdown 告警载荷（强制使用 msgtype=markdown）。"""
    meta = _summarize_reports(reports)
    lines = [
        f"### DACH 独立站合规回归自检（高危 {meta['critical']} / 警告 {meta['warning']} / 通过 {meta['passed']}）",
        f"- **扫描站点数：** {meta['total']}（WAF 跳过：{meta['waf_blocked']}）",
    ]
    if meta["highlights"]:
        lines.append("\n#### 命中合规风险明细")
        lines.extend(f"- {line}" for line in meta["highlights"])
    lines.append(f"\n> {LEGAL_DISCLAIMER_ZH}")
    return {
        "msgtype": "markdown",
        "markdown": {
            "title": f"DACH 合规回归预警：高危 {meta['critical']} / 警告 {meta['warning']}",
            "text": "\n".join(lines),
        },
    }


def format_wecom_payload(reports: list[ScanReport]) -> dict[str, Any]:
    """构造企业微信群机器人 Markdown 告警载荷（msgtype=markdown）。"""
    meta = _summarize_reports(reports)
    color = "warning" if (meta["critical"] > 0 or meta["warning"] > 0) else "info"
    lines = [
        f"## <font color=\"{color}\">DACH 独立站合规回归自检</font>",
        f"> 高危 **{meta['critical']}** | 警告 **{meta['warning']}** | 通过 **{meta['passed']}** | WAF 跳过 **{meta['waf_blocked']}**",
        "",
    ]
    if meta["highlights"]:
        lines.extend(f"- {line}" for line in meta["highlights"])
    else:
        lines.append("- 所有扫描站点均通过静态 HTML 合规检测。")
    lines.append(f"\n<font color=\"comment\">{LEGAL_DISCLAIMER_ZH}</font>")
    return {
        "msgtype": "markdown",
        "markdown": {
            "content": "\n".join(lines)[:4096],
        },
    }


def format_webhook_payload(platform: str, reports: list[ScanReport]) -> dict[str, Any]:
    """根据平台标识分发对应的 Webhook JSON 格式化函数。"""
    if platform == "discord":
        return format_discord_payload(reports)
    if platform == "feishu":
        return format_feishu_payload(reports)
    if platform == "dingtalk":
        return format_dingtalk_payload(reports)
    if platform == "wecom":
        return format_wecom_payload(reports)
    return format_slack_payload(reports)


def send_webhook_alert(
    webhook_url: str,
    reports: list[ScanReport],
    *,
    platform: str = "auto",
    secret: str = "",
    dry_run: bool = False,
    timeout: float = 15.0,
    resolve_dns: bool = True,
    resolver: Callable[[str], list[str]] | None = None,
) -> dict[str, Any]:
    """发送五通道 Webhook 告警（强制执行 HTTPS 与私网 SSRF 拦截）。"""
    # 无论是否 dry_run，只要提供了 URL 即强制校验 HTTPS 与私网 SSRF 防护
    safe_url = validate_webhook_url(webhook_url, resolve_dns=resolve_dns, resolver=resolver)
    resolved_platform = detect_webhook_platform(safe_url, platform)
    payload = format_webhook_payload(resolved_platform, reports)

    target_url = safe_url
    if secret:
        if resolved_platform == "feishu":
            ts_sec = str(int(time.time()))
            payload["timestamp"] = ts_sec
            payload["sign"] = compute_feishu_signature(ts_sec, secret)
        elif resolved_platform == "dingtalk":
            ts_ms = str(int(time.time() * 1000))
            sign = urllib.parse.quote_plus(compute_dingtalk_signature(ts_ms, secret))
            sep = "&" if "?" in target_url else "?"
            target_url = f"{target_url}{sep}timestamp={ts_ms}&sign={sign}"

    if dry_run:
        return {"sent": False, "dry_run": True, "platform": resolved_platform, "payload": payload}

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        target_url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "DACH-Abmahnung-Check/1.0",
        },
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = int(getattr(resp, "status", 200))
            body = resp.read(4096).decode("utf-8", errors="replace")
            return {"sent": True, "status": status, "platform": resolved_platform, "response": body}
    except urllib.error.HTTPError as exc:
        err_body = exc.read(1024).decode("utf-8", errors="replace")
        raise RuntimeError(f"Webhook 推送返回 HTTP {exc.code}: {err_body}") from exc
