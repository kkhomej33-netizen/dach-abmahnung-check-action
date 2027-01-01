"""DACH 独立站合规扫描工具离线单元测试集（全量 Mock HTTP，零外网依赖）。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# 确保可直接导入仓内 src 包
_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from dach_abmahnung_check.cli import compute_exit_code, main, render_markdown_report
from dach_abmahnung_check.scanner import (
    LEGAL_DISCLAIMER_EN,
    LEGAL_DISCLAIMER_ZH,
    scan_storefront,
)
from dach_abmahnung_check.security import (
    SSRFBlockedError,
    SafeHttpResponse,
    validate_public_http_url,
    validate_webhook_url,
)
from dach_abmahnung_check.webhooks import (
    detect_webhook_platform,
    format_webhook_payload,
    send_webhook_alert,
)


def _make_mock_fetcher(pages: dict[str, SafeHttpResponse]):
    """构造按 URL 精确返回预置静态 HTML 响应的离线抓取器。"""

    def _fetch(url: str, **kwargs) -> SafeHttpResponse:
        if url in pages:
            return pages[url]
        return SafeHttpResponse(
            url=url,
            final_url=url,
            status=404,
            headers={"content-type": "text/html; charset=utf-8"},
            body_text="<html><body>Not Found</body></html>",
        )

    return _fetch


def test_compliant_storefront_passes_all_rules() -> None:
    """验证具备 § 356a BGB 按钮、§ 5 DDG Impressum、无 ODR 且无外部 Google Fonts 的合规站全部通过。"""
    home_html = """
    <html>
      <head><title>Muster Shop</title></head>
      <body>
        <footer>
          <a href="/impressum">Impressum</a>
          <a href="/vertrag-widerrufen">Vertrag widerrufen</a>
          <a href="/agb">AGB</a>
        </footer>
      </body>
    </html>
    """
    impressum_html = """
    <html><body>
      <h1>Impressum</h1>
      <p>Angaben gemäß § 5 DDG</p>
      <p>Muster GmbH, Hauptstraße 12, 10115 Berlin</p>
      <p>E-Mail: legal@shop.example.de</p>
      <p>Handelsregister: HRB 123456, USt-IdNr.: DE123456789</p>
    </body></html>
    """
    widerruf_html = """
    <html><body>
      <h1>Vertrag widerrufen</h1>
      <form action="/submit">
        <input name="bestellnummer" type="text" />
        <input name="email" type="email" />
        <button type="submit">Widerruf bestätigen</button>
      </form>
    </body></html>
    """
    agb_html = "<html><body><h1>AGB</h1><p>Keine ODR Links mehr.</p></body></html>"

    fetcher = _make_mock_fetcher(
        {
            "https://shop.example.de": SafeHttpResponse(
                url="https://shop.example.de",
                final_url="https://shop.example.de/",
                status=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body_text=home_html,
            ),
            "https://shop.example.de/impressum": SafeHttpResponse(
                url="https://shop.example.de/impressum",
                final_url="https://shop.example.de/impressum",
                status=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body_text=impressum_html,
            ),
            "https://shop.example.de/vertrag-widerrufen": SafeHttpResponse(
                url="https://shop.example.de/vertrag-widerrufen",
                final_url="https://shop.example.de/vertrag-widerrufen",
                status=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body_text=widerruf_html,
            ),
            "https://shop.example.de/agb": SafeHttpResponse(
                url="https://shop.example.de/agb",
                final_url="https://shop.example.de/agb",
                status=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body_text=agb_html,
            ),
        }
    )

    report = scan_storefront("https://shop.example.de", fetch_fn=fetcher, resolve_dns=False)
    assert report.verdict == "PASS"
    assert report.compliance_score == 100
    assert report.rules["widerrufsbutton"]["status"] == "pass"
    assert report.rules["odr"]["status"] == "pass"
    assert report.rules["impressum"]["status"] == "pass"
    assert report.rules["google_fonts"]["status"] == "pass"
    assert report.legal_disclaimer_en == LEGAL_DISCLAIMER_EN
    assert report.legal_disclaimer_zh == LEGAL_DISCLAIMER_ZH
    assert "RDG" in report.legal_disclaimer_en
    assert "律所" in report.legal_disclaimer_zh


def test_detects_missing_button_with_csr_caveat_odr_tmg_and_gfonts() -> None:
    """验证缺失撤回按钮附诚实 CSR 提示，同时准确检出 ODR 死链、§ 5 TMG 与外部 Google Fonts。"""
    home_html = """
    <html>
      <head>
        <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap" />
      </head>
      <body>
        <div id="__next"></div>
        <footer>
          <a href="/impressum">Impressum</a>
        </footer>
      </body>
    </html>
    """
    impressum_html = """
    <html><body>
      <h1>Impressum</h1>
      <p>Angaben gemäß § 5 TMG</p>
      <p>Beispiel Handel GmbH, Lindenstraße 8, 80331 München</p>
      <p>E-Mail: info@shop.example.de, USt-IdNr.: DE999888777</p>
      <p>OS-Plattform: https://ec.europa.eu/consumers/odr/</p>
    </body></html>
    """
    fetcher = _make_mock_fetcher(
        {
            "https://shop.example.de": SafeHttpResponse(
                url="https://shop.example.de",
                final_url="https://shop.example.de/",
                status=200,
                headers={"content-type": "text/html"},
                body_text=home_html,
            ),
            "https://shop.example.de/impressum": SafeHttpResponse(
                url="https://shop.example.de/impressum",
                final_url="https://shop.example.de/impressum",
                status=200,
                headers={"content-type": "text/html"},
                body_text=impressum_html,
            ),
        }
    )

    report = scan_storefront("https://shop.example.de", fetch_fn=fetcher, resolve_dns=False)
    codes = {i.code for i in report.issues}
    assert report.verdict == "CRITICAL"
    assert "WIDERRUFSBUTTON_NOT_IN_STATIC_HTML" in codes
    assert "ODR_DEAD_LINK_FOUND" in codes
    assert "IMPRESSUM_OUTDATED_TMG" in codes
    assert "GOOGLE_FONTS_EXTERNAL_LOAD" in codes

    # 验证未检出撤回按钮时强制携带诚实 CSR / Shadow DOM 提示
    wb_rule = report.rules["widerrufsbutton"]
    assert wb_rule["status"] == "unverified_csr"
    assert wb_rule["csr_caveat"] is True
    assert wb_rule["csr_framework_detected"] is True
    assert "CSR" in wb_rule["csr_caveat_note_en"]
    assert "Shadow DOM" in wb_rule["csr_caveat_note_zh"]


def test_waf_blocked_honestly_skipped_without_false_violation() -> None:
    """验证遇 Cloudflare Turnstile 盾页时诚实标 WAF_BLOCKED 且不误杀 CI 退出码。"""
    fetcher = _make_mock_fetcher(
        {
            "https://protected.example.de": SafeHttpResponse(
                url="https://protected.example.de",
                final_url="https://protected.example.de",
                status=403,
                headers={"server": "cloudflare", "cf-mitigated": "challenge"},
                body_text="<html><title>Just a moment...</title><script src='https://challenges.cloudflare.com/turnstile/v0/api.js'></script></html>",
            )
        }
    )
    report = scan_storefront("https://protected.example.de", fetch_fn=fetcher, resolve_dns=False)
    assert report.verdict == "WAF_BLOCKED"
    assert report.waf_blocked is True
    assert compute_exit_code([report], "critical") == 0
    assert compute_exit_code([report], "warning") == 0


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://hooks.slack.com/services/A/B/C",
        "https://localhost/hook",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.8/webhook",
        "https://172.16.1.2/webhook",
        "https://192.168.1.10/webhook",
        "https://100.64.0.1/webhook",
        "https://[::1]/webhook",
        "https://[::ffff:127.0.0.1]/webhook",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@hooks.slack.com/services/A/B/C",
        "file:///etc/passwd",
    ],
)
def test_ssrf_blocks_unsafe_webhooks_and_private_targets(bad_url: str) -> None:
    """验证 Webhook 强制 HTTPS 与私网/回环/CGNAT/云元数据/账密 SSRF 全覆盖拦截。"""
    with pytest.raises(SSRFBlockedError):
        validate_webhook_url(bad_url)


def test_ssrf_blocks_dns_rebinding_to_private_ip() -> None:
    """验证目标域名 DNS 解析指向内网保留 IP 时触发 SSRF 拦截。"""
    with pytest.raises(SSRFBlockedError):
        validate_public_http_url(
            "https://rebind.example.de",
            require_https=True,
            resolve_dns=True,
            resolver=lambda _host: ["169.254.169.254"],
        )


def test_all_five_webhook_platforms_and_dingtalk_markdown_contract() -> None:
    """验证 Slack/Discord/飞书/钉钉/企业微信五通道识别与格式，确保钉钉必用 msgtype=markdown。"""
    fetcher = _make_mock_fetcher(
        {
            "https://shop.example.de": SafeHttpResponse(
                url="https://shop.example.de",
                final_url="https://shop.example.de/",
                status=200,
                headers={"content-type": "text/html"},
                body_text="<html><body><a href='https://ec.europa.eu/consumers/odr'>ODR</a></body></html>",
            )
        }
    )
    report = scan_storefront("https://shop.example.de", fetch_fn=fetcher, resolve_dns=False)

    assert detect_webhook_platform("https://hooks.slack.com/services/X/Y/Z") == "slack"
    assert detect_webhook_platform("https://discord.com/api/webhooks/1/tok") == "discord"
    assert detect_webhook_platform("https://open.feishu.cn/open-apis/bot/v2/hook/abc") == "feishu"
    assert detect_webhook_platform("https://oapi.dingtalk.com/robot/send?access_token=abc") == "dingtalk"
    assert detect_webhook_platform("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc") == "wecom"

    slack = format_webhook_payload("slack", [report])
    assert "blocks" in slack and "text" in slack

    discord = format_webhook_payload("discord", [report])
    assert "embeds" in discord and discord["embeds"][0]["color"] == 0xDC2626

    feishu = format_webhook_payload("feishu", [report])
    assert feishu["msg_type"] == "interactive"

    dingtalk = format_webhook_payload("dingtalk", [report])
    assert dingtalk["msgtype"] == "markdown"
    assert "markdown" in dingtalk and "text" in dingtalk["markdown"]

    wecom = format_webhook_payload("wecom", [report])
    assert wecom["msgtype"] == "markdown"
    assert "content" in wecom["markdown"]

    # 验证带加签的 dry_run 不会发出外网请求但完整校验 HTTPS 并产出有效载荷
    dry_res = send_webhook_alert(
        "https://oapi.dingtalk.com/robot/send?access_token=placeholder",
        [report],
        secret="SEC_TEST_SECRET",
        dry_run=True,
        resolve_dns=False,
    )
    assert dry_res["dry_run"] is True
    assert dry_res["platform"] == "dingtalk"
    assert dry_res["payload"]["msgtype"] == "markdown"


def test_cli_json_and_markdown_output(tmp_path: Path, capsys) -> None:
    """验证 CLI 支持输出 JSON/Markdown 文件并正确返回退出码。"""
    fetcher = _make_mock_fetcher(
        {
            "https://shop.example.de": SafeHttpResponse(
                url="https://shop.example.de",
                final_url="https://shop.example.de/",
                status=200,
                headers={"content-type": "text/html"},
                body_text="<html><body><a href='https://ec.europa.eu/consumers/odr'>ODR</a></body></html>",
            )
        }
    )
    out_file = tmp_path / "report.json"
    code = main(
        [
            "https://shop.example.de",
            "--format",
            "json",
            "--fail-on",
            "critical",
            "--output",
            str(out_file),
            "--webhook-url",
            "https://oapi.dingtalk.com/robot/send?access_token=placeholder",
            "--dry-run",
        ],
        fetch_fn=fetcher,
        resolve_dns=False,
    )
    assert code == 1
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(saved) == 1
    assert saved[0]["verdict"] == "CRITICAL"

    md = render_markdown_report([scan_storefront("https://shop.example.de", fetch_fn=fetcher, resolve_dns=False)])
    assert "§ 356a BGB" in md
    assert "ODR" in md
    captured = capsys.readouterr()
    assert "CRITICAL" in captured.out
