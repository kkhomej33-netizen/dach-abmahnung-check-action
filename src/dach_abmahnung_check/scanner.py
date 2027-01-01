"""DACH（德/奥/瑞）独立站核心静态 HTML 合规扫描引擎（纯 Python 标准库）。

重点检测四大德语区高频律师警告函（Abmahnung）风险回归项：
1. § 356a BGB（2026-06-19 强制生效）电子撤回按钮（Widerrufsbutton）— 静态 HTML 未检出时附带诚实 CSR/Shadow DOM 复核说明；
2. 已废止欧盟 ODR 死链残留（ec.europa.eu/consumers/odr，2025-07-20 已永久关停）；
3. § 5 DDG Impressum 标识及已废止的 § 5 TMG 误引检查；
4. 外部裸连 Google Fonts（fonts.googleapis.com / fonts.gstatic.com）GDPR 风险。

严格边界声明：本工具仅基于公开静态 HTML 做技术巡检预警，绝非德国执业律所，
不构成德国《法律服务法》（RDG）下的法律咨询意见，亦不提供任何警告函免罚或理赔担保。
"""

from __future__ import annotations

import datetime as dt
import html
import re
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from .security import SafeHttpResponse, fetch_url_safely, validate_public_http_url

DEFAULT_USER_AGENT = (
    "DACH-Abmahnung-Check/1.0 (+https://github.com/kkhomej33-netizen/dach-abmahnung-check-action)"
)

# 严格双语法律免责声明（严禁作出任何警告函免罚或法律理赔承诺）
LEGAL_DISCLAIMER_ZH = (
    "免责声明：本工具仅基于公开静态 HTML 提供自动化技术合规回归监测，绝非德国执业律所，"
    "不构成德国《法律服务法》（RDG）项下的法律意见（keine Rechtsberatung），"
    "亦不提供任何警告函免罚担保或法律理赔兜底。"
)
LEGAL_DISCLAIMER_EN = (
    "Disclaimer: Automated static-HTML technical regression check only. NOT a German law firm, "
    "does NOT constitute legal advice under Germany's RDG (keine Rechtsberatung), "
    "and provides NO indemnity or compliance guarantee."
)

# 常见 WAF / 反机器人验证页特征（命中即诚实标记 WAF_BLOCKED，严禁绕过或误报违法）
_WAF_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("challenges.cloudflare.com/turnstile", "Cloudflare Turnstile"),
    ("__cf_chl_", "Cloudflare Challenge"),
    ("cf-turnstile", "Cloudflare Turnstile"),
    ("just a moment...", "Cloudflare IUAM"),
    ("attention required! | cloudflare", "Cloudflare WAF"),
    ("checking your browser before accessing", "Cloudflare Challenge"),
    ("verify you are human", "Anti-Bot Challenge"),
    ("captcha-delivery.com", "DataDome"),
    ("px-captcha", "PerimeterX"),
    ("akamai ghost", "Akamai Bot Manager"),
    ("incapsula incident", "Imperva WAF"),
    ("sucuri website firewall", "Sucuri WAF"),
)

# § 356a BGB 电子撤回按钮锚文本与路径匹配正则
_WIDERRUF_STRONG_TEXT_RE = re.compile(
    r"(?:vertrag\s+widerrufen|bestellung\s+widerrufen|widerruf\s+ausüben|"
    r"widerrufsbutton|online\s+widerrufen|hier\s+widerrufen|kauf\s+widerrufen|"
    r"widerrufsformular|bestellung\s+stornieren|cancel\s+contract)",
    re.IGNORECASE,
)
_WIDERRUF_STRONG_PATH_RE = re.compile(
    r"/(?:vertrag-widerrufen|bestellung-widerrufen|widerrufen|widerrufsbutton|"
    r"widerruf-button|widerrufsformular|online-widerruf|order-withdrawal|cancel-contract)(?:/|$|\?)",
    re.IGNORECASE,
)
_WIDERRUF_POLICY_TEXT_RE = re.compile(r"\bwiderruf(?:srecht|sbelehrung)?\b", re.IGNORECASE)
_WIDERRUF_POLICY_PATH_RE = re.compile(
    r"/(?:widerruf|widerrufsbelehrung|widerrufsrecht|revocation|withdrawal|policies/refund-policy)(?:/|$|\?)",
    re.IGNORECASE,
)

# Impressum 与 AGB 链接匹配正则
_IMPRESSUM_TEXT_RE = re.compile(
    r"\b(?:impressum|imprint|legal\s+notice|anbieterkennzeichnung|rechtliche\s+hinweise)\b",
    re.IGNORECASE,
)
_IMPRESSUM_PATH_RE = re.compile(
    r"/(?:impressum|imprint|legal-notice|anbieterkennzeichnung|policies/legal-notice)(?:/|$|\?)",
    re.IGNORECASE,
)
_AGB_TEXT_RE = re.compile(r"\b(?:agb|allgemeine\s+geschäftsbedingungen)\b", re.IGNORECASE)
_AGB_PATH_RE = re.compile(
    r"/(?:agb|allgemeine-geschaeftsbedingungen|terms-of-service|policies/terms-of-service|terms)(?:/|$|\?)",
    re.IGNORECASE,
)

# 欧盟已废止 ODR 链接与外部 Google Fonts 检测正则
_ODR_DEAD_LINK_RE = re.compile(
    r"(?:https?://|//)?(?:webgate\.)?ec\.europa\.eu/(?:consumers/)?odr[^\s\"'<>)]*",
    re.IGNORECASE,
)
_GFONTS_ATTR_RE = re.compile(
    r"""\b(?:href|src)\s*=\s*["']([^"']*fonts\.(?:googleapis|gstatic)\.com[^"']*)["']""",
    re.IGNORECASE,
)
_GFONTS_CSS_RE = re.compile(
    r"""url\(\s*["']?([^)"']*fonts\.(?:googleapis|gstatic)\.com[^)"']*)["']?\s*\)""",
    re.IGNORECASE,
)

# § 5 DDG vs 已废止 § 5 TMG 引用检测正则
_CURRENT_DDG_RE = re.compile(r"§\s*5\s*(?:abs\.?\s*1\s*)?ddg\b|digitale-dienste-gesetz", re.IGNORECASE)
_OUTDATED_TMG_RE = re.compile(r"§\s*5\s*(?:abs\.?\s*1\s*)?tmg\b|\btelemediengesetz\b", re.IGNORECASE)

# 撤回落地页确认步骤与强制登录墙检测正则
_LOGIN_PATH_RE = re.compile(r"/(?:account/login|login|signin|anmelden|mein-konto)(?:/|$|\?)", re.IGNORECASE)
_PASSWORD_INPUT_RE = re.compile(r"""<input\b[^>]+type\s*=\s*["']password["']""", re.IGNORECASE)
_ORDER_EMAIL_INPUT_RE = re.compile(
    r"(?:bestellnummer|order[_\s-]?number|auftragsnummer|rechnungsnummer|e-?mail|kundennummer)",
    re.IGNORECASE,
)
_CONFIRM_CTA_RE = re.compile(
    r"(?:widerruf\s+bestätigen|jetzt\s+widerrufen|vertrag\s+(?:jetzt\s+|endgültig\s+)?widerrufen|"
    r"widerruf\s+(?:verbindlich\s+)?absenden|stornierung\s+bestätigen|confirm\s+withdrawal)",
    re.IGNORECASE,
)

# 提取 <a> 标签与 <button> 文本的正则
_ANCHOR_RE = re.compile(
    r"""<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)</a>""",
    re.IGNORECASE,
)
_BUTTON_RE = re.compile(r"<button\b[^>]*>([\s\S]*?)</button>", re.IGNORECASE)

# 常见前端纯 CSR 渲染框架特征（用于在未检出撤回按钮时补充更精准的复核提示）
_CSR_FRAMEWORK_RE = re.compile(
    r"(?:__NEXT_DATA__|__NUXT__|data-reactroot|id=[\"'](?:root|app|__next)[\"']|"
    r"shopify-app-block|shadowrootmode|attachShadow)",
    re.IGNORECASE,
)


@dataclass
class ExtractedAnchor:
    """从静态 HTML 中解析出的超链接摘要。"""

    href: str
    abs_url: str
    text: str


@dataclass
class ComplianceIssue:
    """单条 DACH 合规自检告警项。"""

    code: str
    severity: str
    legal_ref: str
    title_en: str
    title_zh: str
    detail_en: str
    detail_zh: str
    recommendation_en: str
    recommendation_zh: str
    evidence: str = ""


@dataclass
class ScanReport:
    """单站 DACH 合规扫描结构化结果。"""

    target_url: str
    final_url: str
    checked_at: str
    latency_ms: int
    http_status: int
    verdict: str
    compliance_score: int
    waf_blocked: bool = False
    waf_provider: str = ""
    checked_pages: list[dict[str, Any]] = field(default_factory=list)
    rules: dict[str, Any] = field(default_factory=dict)
    issues: list[ComplianceIssue] = field(default_factory=list)
    legal_disclaimer_en: str = LEGAL_DISCLAIMER_EN
    legal_disclaimer_zh: str = LEGAL_DISCLAIMER_ZH

    def to_dict(self) -> dict[str, Any]:
        """转换为可直接序列化为 JSON 的字典结构。"""
        return asdict(self)


def strip_html_to_text(raw_html: str) -> str:
    """移除注释、脚本与样式并解码 HTML 实体，得到紧凑纯文本。"""
    cleaned = re.sub(r"<!--[\s\S]*?-->", " ", raw_html or "")
    cleaned = re.sub(r"<script\b[^>]*>[\s\S]*?</script>", " ", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"<style\b[^>]*>[\s\S]*?</style>", " ", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = html.unescape(cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def detect_waf_challenge(status: int, headers: dict[str, str], html_snippet: str) -> tuple[bool, str]:
    """识别响应是否命中反机器人盾页或限流拦截，命中即诚实返回 WAF_BLOCKED。"""
    lower_headers = {k.lower(): v for k, v in (headers or {}).items()}
    cf_mitigated = lower_headers.get("cf-mitigated", "").lower()
    server = lower_headers.get("server", "").lower()
    low_body = (html_snippet or "")[:60000].lower()

    if "challenge" in cf_mitigated:
        return True, "Cloudflare Challenge"

    if status in (403, 429, 503):
        for needle, provider in _WAF_SIGNATURES:
            if needle in low_body:
                return True, provider
        if "cloudflare" in server:
            return True, "Cloudflare WAF"
        if "datadome" in server or "akamai" in server:
            return True, server
        if status in (403, 429):
            return True, "HTTP WAF / Rate Limit"

    if (
        "__cf_chl_" in low_body
        or "challenges.cloudflare.com/turnstile" in low_body
        or ("<title>just a moment...</title>" in low_body and "cloudflare" in server)
    ):
        return True, "Cloudflare Turnstile"

    return False, ""


def extract_anchors(raw_html: str, base_url: str) -> list[ExtractedAnchor]:
    """提取静态页面中的全部 HTTP/HTTPS 超链接及其可见锚文本。"""
    no_comments = re.sub(r"<!--[\s\S]*?-->", "", raw_html or "")
    anchors: list[ExtractedAnchor] = []
    for match in _ANCHOR_RE.finditer(no_comments):
        raw_href = (match.group(1) or match.group(2) or match.group(3) or "").strip()
        if not raw_href or raw_href.startswith("#") or re.match(r"^(?:javascript|mailto|tel):", raw_href, re.I):
            continue
        abs_url = urllib.parse.urljoin(base_url, raw_href)
        parsed = urllib.parse.urlparse(abs_url)
        if parsed.scheme.lower() not in ("http", "https"):
            continue
        text = strip_html_to_text(match.group(4) or "")[:140]
        anchors.append(ExtractedAnchor(href=raw_href, abs_url=abs_url, text=text))
        if len(anchors) >= 400:
            break
    return anchors


def extract_button_texts(raw_html: str) -> list[str]:
    """提取静态页面中的 <button> 标签文本，用于识别内联撤回按钮。"""
    no_comments = re.sub(r"<!--[\s\S]*?-->", "", raw_html or "")
    texts: list[str] = []
    for match in _BUTTON_RE.finditer(no_comments):
        txt = strip_html_to_text(match.group(1) or "")[:140]
        if txt:
            texts.append(txt)
        if len(texts) >= 120:
            break
    return texts


def scan_odr_dead_links(raw_html: str) -> list[str]:
    """扫描静态 HTML 中残留的欧盟 ODR 死链（ec.europa.eu/consumers/odr）。"""
    no_comments = re.sub(r"<!--[\s\S]*?-->", " ", raw_html or "")
    hits: list[str] = []
    for match in _ODR_DEAD_LINK_RE.finditer(no_comments):
        snippet = match.group(0)[:140]
        if snippet not in hits:
            hits.append(snippet)
        if len(hits) >= 5:
            break
    return hits


def scan_external_google_fonts(raw_html: str) -> list[str]:
    """扫描静态 HTML 与内联 CSS 中是否外部裸连 fonts.googleapis.com / fonts.gstatic.com。"""
    no_comments = re.sub(r"<!--[\s\S]*?-->", " ", raw_html or "")
    found: list[str] = []
    for regex in (_GFONTS_ATTR_RE, _GFONTS_CSS_RE):
        for match in regex.finditer(no_comments):
            url = match.group(1).strip()[:200]
            if url and url not in found:
                found.append(url)
            if len(found) >= 10:
                return found
    return found


def analyze_impressum_html(raw_html: str) -> dict[str, Any]:
    """解析 Impressum 页面是否误引已废止 § 5 TMG、是否更新至 § 5 DDG 及是否含基础法定要素。"""
    text = strip_html_to_text(raw_html)
    low = text.lower()
    uses_current_ddg = bool(_CURRENT_DDG_RE.search(text))
    uses_outdated_tmg = bool(_OUTDATED_TMG_RE.search(text))

    has_email = bool(
        re.search(r"mailto:[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", raw_html or "", re.I)
        or re.search(r"[a-z0-9._%+-]+\s*(?:@|\[at\]|\(at\))\s*[a-z0-9.-]+\.[a-z]{2,}", text, re.I)
    )
    has_zip_city = bool(re.search(r"\b(?:D-|DE-|AT-|CH-)?\d{4,5}\s+[A-ZÄÖÜ][a-zäöüßA-ZÄÖÜ-]{2,}", text))
    has_street = bool(
        re.search(
            r"(?:straße|strasse|str\.|weg|platz|allee|gasse|ring|damm|street|road|avenue)\s*\d*",
            text,
            re.I,
        )
    )
    has_physical_address = has_zip_city or (has_street and bool(re.search(r"\b\d{1,5}[a-z]?\b", text)))
    has_reg_or_vat = bool(
        re.search(
            r"\b(?:hrb|hra)\s*[-:.]?\s*\d+|\bamtsgericht\b|\bhandelsregister\b|"
            r"ust[\s.-]*id(?:nr)?\.?|umsatzsteuer[\s-]*identifikationsnummer|"
            r"\bde\s*\d{9}\b|\batu\s*\d{8}\b|\bche[\s.-]*\d{3}\.\d{3}\.\d{3}\b|"
            r"\bfirmenbuch\b|\bsteuernummer\b|\bkleinunternehmer\b|§\s*19\s*ustg",
            low,
            re.I,
        )
    )

    missing_fields: list[str] = []
    if not has_email:
        missing_fields.append("E-Mail-Adresse")
    if not has_physical_address:
        missing_fields.append("Ladungsfähige Anschrift")
    if not has_reg_or_vat:
        missing_fields.append("HRB/HRA/USt-IdNr.")

    return {
        "uses_outdated_tmg_ref": uses_outdated_tmg,
        "uses_current_ddg_ref": uses_current_ddg,
        "has_email": has_email,
        "has_physical_address": has_physical_address,
        "has_registration_or_vat_id": has_reg_or_vat,
        "missing_fields": missing_fields,
    }


def analyze_widerruf_landing(raw_html: str, final_url: str) -> tuple[bool, bool]:
    """检测电子撤回落地页是否疑似强制登录墙以及是否具备静态两步确认表单特征。"""
    low_url = (final_url or "").lower()
    text = strip_html_to_text(raw_html).lower()
    requires_login = bool(_LOGIN_PATH_RE.search(low_url) or _PASSWORD_INPUT_RE.search(raw_html or ""))
    has_form = bool(re.search(r"<form\b", raw_html or "", re.I))
    has_order_or_email = bool(_ORDER_EMAIL_INPUT_RE.search(raw_html or ""))
    has_confirm_cta = bool(_CONFIRM_CTA_RE.search(text))
    confirmation_step_found = (not requires_login) and has_form and (has_confirm_cta or has_order_or_email)
    return confirmation_step_found, requires_login


def _is_same_site(url: str, origin_host: str) -> bool:
    """判定链接主机名是否与目标站点同源或属于同一主域子域。"""
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return bool(host) and (host == origin_host or host.endswith(f".{origin_host}") or origin_host.endswith(f".{host}"))


def _find_link(
    anchors: list[ExtractedAnchor],
    origin_host: str,
    text_re: re.Pattern[str],
    path_re: re.Pattern[str],
) -> ExtractedAnchor | None:
    """在同站超链接中按锚文本与路径优先级查找目标页面。"""
    same_site = [a for a in anchors if _is_same_site(a.abs_url, origin_host)]
    for anchor in same_site:
        if text_re.search(anchor.text) or path_re.search(anchor.abs_url):
            return anchor
    return None


def scan_storefront(
    raw_url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
    fetch_fn: Callable[..., SafeHttpResponse] | None = None,
    resolve_dns: bool = True,
) -> ScanReport:
    """对单个 DACH 独立站执行纯 HTTP 4 子请求合规巡检（首页 + Impressum + Widerruf + AGB）。"""
    started = time.monotonic()
    checked_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 第一道防线：入口 SSRF 校验（防止任何私网/本地/元数据扫描）
    normalized_url = validate_public_http_url(raw_url, require_https=False, resolve_dns=resolve_dns)
    fetcher = fetch_fn or fetch_url_safely
    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "de-DE,de;q=0.9,en;q=0.7",
    }

    checked_pages: list[dict[str, Any]] = []

    def _fetch_role(role: str, url: str) -> SafeHttpResponse:
        """执行单角色页面抓取并登记审计日志。"""
        resp = fetcher(url, headers=headers, timeout=timeout, resolve_dns=resolve_dns)
        waf_blocked, waf_provider = detect_waf_challenge(resp.status, resp.headers, resp.body_text)
        checked_pages.append(
            {
                "role": role,
                "url": url,
                "final_url": resp.final_url,
                "status": resp.status,
                "truncated": resp.truncated,
                "waf_blocked": waf_blocked,
                "waf_provider": waf_provider,
                "redirect_hops": len(resp.redirect_chain),
            }
        )
        return resp

    # 子请求 1：目标站点首页
    home_resp = _fetch_role("home", normalized_url)
    home_waf_blocked, home_waf_provider = detect_waf_challenge(
        home_resp.status, home_resp.headers, home_resp.body_text
    )

    if home_resp.status == 0:
        issue = ComplianceIssue(
            code="HTTP_UNREACHABLE",
            severity="CRITICAL",
            legal_ref="Storefront Availability",
            title_en="Target DACH storefront is unreachable or timed out",
            title_zh="目标德语独立站无法连通或请求超时",
            detail_en=f"Failed to fetch {normalized_url} ({home_resp.error or 'network error'}).",
            detail_zh=f"抓取 {normalized_url} 失败（{home_resp.error or '网络异常'}），无法完成合规检查。",
            recommendation_en="Verify DNS, TLS certificate, and storefront uptime before retrying.",
            recommendation_zh="请核查域名解析、SSL 证书与服务器连通性后重新运行。",
        )
        return ScanReport(
            target_url=raw_url,
            final_url=home_resp.final_url,
            checked_at=checked_at,
            latency_ms=int((time.monotonic() - started) * 1000),
            http_status=0,
            verdict="CRITICAL",
            compliance_score=0,
            checked_pages=checked_pages,
            rules={},
            issues=[issue],
        )

    # 遇 WAF / Turnstile 盾页立即诚实标注 WAF_BLOCKED，绝不绕过、绝不误报违法
    if home_waf_blocked:
        issue = ComplianceIssue(
            code="WAF_BLOCKED",
            severity="INFO",
            legal_ref="Anti-Bot Protection",
            title_en=f"Skipped cleanly due to WAF/challenge ({home_waf_provider})",
            title_zh=f"检测到边缘防护盾页（{home_waf_provider}），已诚实跳过不误报违规",
            detail_en=(
                f"Origin returned HTTP {home_resp.status} with anti-bot protection. "
                "This action never bypasses CAPTCHAs/Turnstile and never raises false compliance violations."
            ),
            detail_zh=(
                f"源站返回 HTTP {home_resp.status} 并触发反机器人防护。本工具绝不绕过任何验证门禁，"
                "亦绝不将防护盾页误报为法律违规。"
            ),
            recommendation_en="Allowlist your custom User-Agent in Cloudflare WAF for your own CI runs.",
            recommendation_zh="建议在自有站点的 Cloudflare WAF 中放行本 CI 的自定义 User-Agent。",
        )
        return ScanReport(
            target_url=raw_url,
            final_url=home_resp.final_url,
            checked_at=checked_at,
            latency_ms=int((time.monotonic() - started) * 1000),
            http_status=home_resp.status,
            verdict="WAF_BLOCKED",
            compliance_score=100,
            waf_blocked=True,
            waf_provider=home_waf_provider,
            checked_pages=checked_pages,
            rules={
                "widerrufsbutton": {
                    "status": "unverified_waf",
                    "csr_caveat": True,
                    "csr_caveat_note_en": "Blocked by WAF; verify § 356a BGB button manually or allowlist CI UA.",
                    "csr_caveat_note_zh": "首页被 WAF 拦截，请放行 CI UA 后复检或人工确认 § 356a BGB 撤回按钮。",
                }
            },
            issues=[issue],
        )

    parsed_home = urllib.parse.urlparse(home_resp.final_url)
    origin = f"{parsed_home.scheme}://{parsed_home.netloc}"
    origin_host = (parsed_home.hostname or "").lower()

    anchors = extract_anchors(home_resp.body_text, home_resp.final_url)
    button_texts = extract_button_texts(home_resp.body_text)
    csr_framework_hint = bool(_CSR_FRAMEWORK_RE.search(home_resp.body_text))

    odr_hits: list[dict[str, str]] = []
    gfonts_urls: list[str] = []
    gfonts_pages: list[str] = []
    tmg_hits_pages: list[str] = []

    def _collect_shared_signals(role: str, page_url: str, page_html: str) -> None:
        """汇总多页共享红线：欧盟 ODR 死链、外部 Google Fonts 与废止 § 5 TMG 引用。"""
        for snip in scan_odr_dead_links(page_html):
            odr_hits.append({"role": role, "url": page_url, "snippet": snip})
        fonts = scan_external_google_fonts(page_html)
        if fonts:
            gfonts_pages.append(f"{role}: {page_url}")
            for f_url in fonts:
                if f_url not in gfonts_urls:
                    gfonts_urls.append(f_url)
        if _OUTDATED_TMG_RE.search(strip_html_to_text(page_html)):
            tmg_hits_pages.append(f"{role}: {page_url}")

    _collect_shared_signals("home", home_resp.final_url, home_resp.body_text)

    # 发现 Impressum、撤回按钮/撤回页与 AGB 候选链接
    impressum_anchor = _find_link(anchors, origin_host, _IMPRESSUM_TEXT_RE, _IMPRESSUM_PATH_RE)
    strong_widerruf_anchor = _find_link(anchors, origin_host, _WIDERRUF_STRONG_TEXT_RE, _WIDERRUF_STRONG_PATH_RE)
    policy_widerruf_anchor = _find_link(anchors, origin_host, _WIDERRUF_POLICY_TEXT_RE, _WIDERRUF_POLICY_PATH_RE)
    inline_widerruf_btn = next((t for t in button_texts if _WIDERRUF_STRONG_TEXT_RE.search(t)), "")
    agb_anchor = _find_link(anchors, origin_host, _AGB_TEXT_RE, _AGB_PATH_RE)

    # 子请求 2：Impressum 页面（未找到链接时自动探测 /impressum）
    impressum_url = impressum_anchor.abs_url if impressum_anchor else f"{origin}/impressum"
    impressum_resp = _fetch_role("impressum", impressum_url)
    imp_waf, _ = detect_waf_challenge(impressum_resp.status, impressum_resp.headers, impressum_resp.body_text)
    imp_ok = 200 <= impressum_resp.status < 300 and not imp_waf
    if imp_ok:
        _collect_shared_signals("impressum", impressum_resp.final_url, impressum_resp.body_text)

    # 子请求 3：电子撤回入口页或撤回政策页
    widerruf_url = (
        strong_widerruf_anchor.abs_url
        if strong_widerruf_anchor
        else (policy_widerruf_anchor.abs_url if policy_widerruf_anchor else "")
    )
    widerruf_resp: SafeHttpResponse | None = None
    if widerruf_url and widerruf_url != impressum_url:
        widerruf_resp = _fetch_role("widerruf", widerruf_url)
        w_waf, _ = detect_waf_challenge(widerruf_resp.status, widerruf_resp.headers, widerruf_resp.body_text)
        if 200 <= widerruf_resp.status < 300 and not w_waf:
            _collect_shared_signals("widerruf", widerruf_resp.final_url, widerruf_resp.body_text)

    # 子请求 4：AGB 条款页（用于排查 ODR 死链与旧 TMG 引用）
    if agb_anchor and agb_anchor.abs_url not in (impressum_url, widerruf_url):
        agb_resp = _fetch_role("agb", agb_anchor.abs_url)
        a_waf, _ = detect_waf_challenge(agb_resp.status, agb_resp.headers, agb_resp.body_text)
        if 200 <= agb_resp.status < 300 and not a_waf:
            _collect_shared_signals("agb", agb_resp.final_url, agb_resp.body_text)

    issues: list[ComplianceIssue] = []

    # 规则 1：§ 356a BGB（2026-06-19 强制生效）电子撤回按钮 Widerrufsbutton
    entry_found_static = bool(strong_widerruf_anchor or inline_widerruf_btn)
    confirm_checked = False
    confirm_found = False
    login_wall_suspected = False

    if widerruf_resp and 200 <= widerruf_resp.status < 300:
        confirm_checked = True
        confirm_found, login_wall_suspected = analyze_widerruf_landing(
            widerruf_resp.body_text, widerruf_resp.final_url
        )
    elif inline_widerruf_btn:
        confirm_checked = True
        confirm_found, login_wall_suspected = analyze_widerruf_landing(
            home_resp.body_text, home_resp.final_url
        )

    csr_note_en = (
        "Not detected in static HTML (§ 356a BGB Widerrufsbutton). Because this CLI/Action inspects static HTTP HTML "
        "without executing JavaScript, if your button is injected via CSR (React/Vue/Shopify App Block) or Shadow DOM, "
        "verify it manually in an incognito browser before treating this as a hard failure."
    )
    csr_note_zh = (
        "静态 HTML 未检出 § 356a BGB 电子撤回按钮（Widerrufsbutton）。由于本工具采用纯 HTTP 静态解析不执行 JS，"
        "若贵站通过前端 CSR（React/Vue/Shopify App Block）或 Shadow DOM 动态挂载该按钮，请人工在无痕浏览器中复核确认。"
    )

    widerruf_rule: dict[str, Any] = {
        "status": "pass",
        "entry_found_in_static_html": entry_found_static,
        "entry_url": strong_widerruf_anchor.abs_url if strong_widerruf_anchor else widerruf_url,
        "entry_text": strong_widerruf_anchor.text if strong_widerruf_anchor else inline_widerruf_btn,
        "confirmation_step_checked": confirm_checked,
        "confirmation_step_found": confirm_found,
        "requires_login_suspected": login_wall_suspected,
        "csr_framework_detected": csr_framework_hint,
        "csr_caveat": False,
        "csr_caveat_note_en": "",
        "csr_caveat_note_zh": "",
    }

    if not entry_found_static:
        widerruf_rule["status"] = "unverified_csr"
        widerruf_rule["csr_caveat"] = True
        widerruf_rule["csr_caveat_note_en"] = csr_note_en
        widerruf_rule["csr_caveat_note_zh"] = csr_note_zh
        issues.append(
            ComplianceIssue(
                code="WIDERRUFSBUTTON_NOT_IN_STATIC_HTML",
                severity="CRITICAL",
                legal_ref="§ 356a BGB (mandatory from 2026-06-19)",
                title_en="§ 356a BGB Widerrufsbutton not found in static HTML (verify manually if CSR/Shadow DOM)",
                title_zh="静态 HTML 未检出 § 356a BGB 电子撤回按钮（若属 CSR/Shadow DOM 渲染请人工复核）",
                detail_en=csr_note_en,
                detail_zh=csr_note_zh,
                recommendation_en=(
                    'Render a static, guest-accessible "Vertrag widerrufen" link in your global footer pointing '
                    'to a two-step "Widerruf bestätigen" confirmation page.'
                ),
                recommendation_zh=(
                    "在全站页脚静态模板中直接渲染免登录的“Vertrag widerrufen”入口，指向含“Widerruf bestätigen”二次确认页。"
                ),
            )
        )
    elif login_wall_suspected:
        widerruf_rule["status"] = "fail"
        issues.append(
            ComplianceIssue(
                code="WIDERRUFSBUTTON_LOGIN_WALL",
                severity="CRITICAL",
                legal_ref="§ 356a BGB (guest-accessible withdrawal)",
                title_en="Withdrawal flow appears gated behind an account login wall",
                title_zh="电子撤回入口疑似强制要求账号登录（违反 § 356a BGB 无障碍撤回要求）",
                detail_en=f"Withdrawal entry landed on a login-like page ({widerruf_resp.final_url if widerruf_resp else widerruf_url}).",
                detail_zh=f"撤回入口落点疑似需要登录账号（{widerruf_resp.final_url if widerruf_resp else widerruf_url}）。",
                recommendation_en="Allow guest withdrawal with order number and email without requiring login.",
                recommendation_zh="移除撤回入口登录墙，允许游客仅凭订单号与邮箱完成两步撤回确认。",
            )
        )
    elif confirm_checked and not confirm_found:
        widerruf_rule["status"] = "warning"
        widerruf_rule["csr_caveat"] = True
        widerruf_rule["csr_caveat_note_en"] = (
            "Withdrawal entry link exists, but static HTML on the landing page did not show a confirmation form "
            "(verify manually if rendered by JS/Shadow DOM)."
        )
        widerruf_rule["csr_caveat_note_zh"] = (
            "已检出撤回入口链接，但落地页静态 HTML 未见二次确认表单（若为前端 JS 动态挂载请人工复核）。"
        )
        issues.append(
            ComplianceIssue(
                code="WIDERRUFSBUTTON_CONFIRM_STEP_UNCLEAR",
                severity="WARNING",
                legal_ref="§ 356a Abs. 2 BGB",
                title_en="Withdrawal landing page lacks static two-step confirmation form (check if CSR)",
                title_zh="撤回落地页静态 HTML 未见“Widerruf bestätigen”二次确认表单（若属 CSR 请复核）",
                detail_en=widerruf_rule["csr_caveat_note_en"],
                detail_zh=widerruf_rule["csr_caveat_note_zh"],
                recommendation_en='Ensure step 2 exposes order/email inputs and a clear "Widerruf bestätigen" button.',
                recommendation_zh="确认第二步页面提供订单/邮箱表单与显著的“Widerruf bestätigen”确认按钮。",
            )
        )

    # 规则 2：已废止欧盟 ODR 死链残留（2025-07-20 已关停）
    odr_rule = {
        "status": "fail" if odr_hits else "pass",
        "matches": odr_hits,
    }
    if odr_hits:
        sample = odr_hits[0]
        issues.append(
            ComplianceIssue(
                code="ODR_DEAD_LINK_FOUND",
                severity="CRITICAL",
                legal_ref="EU Reg 2024/3228 & § 5 UWG (EU ODR retired 2025-07-20)",
                title_en=f"Found {len(odr_hits)} obsolete EU ODR link(s) (ec.europa.eu/consumers/odr)",
                title_zh=f"检出 {len(odr_hits)} 处已废止欧盟 ODR 死链残留（ec.europa.eu/consumers/odr）",
                detail_en=f"Residual ODR link '{sample['snippet']}' detected on {sample['role']} ({sample['url']}).",
                detail_zh=f"在 {sample['role']}（{sample['url']}）仍残留已关停的 ODR 死链：{sample['snippet']}。",
                recommendation_en="Remove all ec.europa.eu/consumers/odr URLs and obsolete OS-Plattform clauses.",
                recommendation_zh="立即从页脚、Impressum、AGB 与撤回条款中删除 ec.europa.eu/consumers/odr 链接及旧 OS 平台文案。",
                evidence=f"{sample['role']}: {sample['snippet']}",
            )
        )

    # 规则 3：§ 5 DDG Impressum 与废止 § 5 TMG 引用检查
    imp_analysis = analyze_impressum_html(impressum_resp.body_text) if imp_ok else {
        "uses_outdated_tmg_ref": False,
        "uses_current_ddg_ref": False,
        "has_email": False,
        "has_physical_address": False,
        "has_registration_or_vat_id": False,
        "missing_fields": ["Impressum unreachable"],
    }
    outdated_tmg_detected = bool(imp_analysis["uses_outdated_tmg_ref"] or tmg_hits_pages)
    impressum_rule = {
        "status": "pass",
        "link_found_on_home": bool(impressum_anchor),
        "impressum_url": impressum_resp.final_url,
        "http_status": impressum_resp.status,
        "outdated_tmg_pages": tmg_hits_pages,
        **imp_analysis,
    }

    if not imp_ok:
        impressum_rule["status"] = "fail"
        issues.append(
            ComplianceIssue(
                code="IMPRESSUM_UNREACHABLE",
                severity="CRITICAL",
                legal_ref="§ 5 DDG",
                title_en=f"Impressum page unreachable (HTTP {impressum_resp.status})",
                title_zh=f"Impressum 页面不可达或返回 HTTP {impressum_resp.status}",
                detail_en=f"Checked Impressum target {impressum_url}, received HTTP {impressum_resp.status}.",
                detail_zh=f"探测 Impressum 地址 {impressum_url} 返回 HTTP {impressum_resp.status}。",
                recommendation_en='Add a global footer "Impressum" link returning HTTP 200 within 2 clicks.',
                recommendation_zh="在全站页脚固定放置名为“Impressum”的一级直达链接并确保返回 HTTP 200。",
            )
        )
    else:
        if not impressum_anchor:
            impressum_rule["status"] = "warning"
            issues.append(
                ComplianceIssue(
                    code="IMPRESSUM_NO_HOME_LINK",
                    severity="WARNING",
                    legal_ref="§ 5 DDG (2-click rule)",
                    title_en="No direct Impressum link found in homepage static HTML",
                    title_zh="首页静态 HTML 未发现 Impressum 直达入口（存在超 2 次点击风险）",
                    detail_en=f"Fallback {impressum_resp.final_url} returned 200, but homepage HTML had no direct link.",
                    detail_zh=f"虽默认路径 {impressum_resp.final_url} 可访问，但首页静态 HTML 未发现直达入口。",
                    recommendation_en='Expose a clear "Impressum" link directly in the global footer.',
                    recommendation_zh="在全站页脚固定导航中直接展示 Impressum 链接。",
                )
            )
        if outdated_tmg_detected:
            impressum_rule["status"] = "warning" if impressum_rule["status"] == "pass" else impressum_rule["status"]
            issues.append(
                ComplianceIssue(
                    code="IMPRESSUM_OUTDATED_TMG",
                    severity="WARNING",
                    legal_ref="§ 5 DDG (replaced § 5 TMG on 2024-05-14)",
                    title_en='Outdated "§ 5 TMG" legal reference detected (replace with "§ 5 DDG")',
                    title_zh="检出已废止的“§ 5 TMG”法规引用，应更新为“§ 5 DDG”",
                    detail_en=f"Repealed TMG reference found on: {', '.join(tmg_hits_pages) or impressum_resp.final_url}.",
                    detail_zh=f"以下页面仍残留旧《电信媒体法》§ 5 TMG 引用：{', '.join(tmg_hits_pages) or impressum_resp.final_url}。",
                    recommendation_en='Replace "Angaben gemäß § 5 TMG" with "Angaben gemäß § 5 DDG".',
                    recommendation_zh="将 Impressum 及政策页中的“§ 5 TMG”全部替换为现行“§ 5 DDG”。",
                    evidence=", ".join(tmg_hits_pages)[:200],
                )
            )
        if imp_analysis["missing_fields"]:
            missing_core = (not imp_analysis["has_email"]) or (not imp_analysis["has_physical_address"])
            impressum_rule["status"] = "fail" if missing_core else "warning"
            issues.append(
                ComplianceIssue(
                    code="IMPRESSUM_MISSING_FIELDS",
                    severity="CRITICAL" if missing_core else "WARNING",
                    legal_ref="§ 5 Abs. 1 DDG",
                    title_en=f"Impressum missing key static fields: {', '.join(imp_analysis['missing_fields'])}",
                    title_zh=f"Impressum 静态文本疑似缺失关键要素：{', '.join(imp_analysis['missing_fields'])}",
                    detail_en="Plain-text inspection could not verify all expected Impressum disclosures.",
                    detail_zh="纯文本静态分析未检出完整联系地址、电子邮箱或登记/税号信息。",
                    recommendation_en="Publish entity name, physical street address, email, and HRB/USt-IdNr. in plain HTML text.",
                    recommendation_zh="以纯 HTML 文本完整载明法定主体、物理街道地址、电子邮箱及商业登记号/增值税号。",
                )
            )

    # 规则 4：外部裸连 Google Fonts（fonts.googleapis.com / fonts.gstatic.com）
    gfonts_rule = {
        "status": "fail" if gfonts_urls else "pass",
        "detected_urls": gfonts_urls,
        "affected_pages": gfonts_pages,
    }
    if gfonts_urls:
        issues.append(
            ComplianceIssue(
                code="GOOGLE_FONTS_EXTERNAL_LOAD",
                severity="WARNING",
                legal_ref="Art. 6(1) GDPR / LG München I (Az. 3 O 17493/20)",
                title_en=f"External Google Fonts detected ({len(gfonts_urls)} fonts.googleapis.com / gstatic URL(s))",
                title_zh=f"检出外部裸连 Google Fonts（共 {len(gfonts_urls)} 处 fonts.googleapis.com / gstatic）",
                detail_en=f"Direct external Google Fonts reference found: {gfonts_urls[0]}",
                detail_zh=f"页面直接加载外部 Google 字体服务器（如 {gfonts_urls[0]}），存在德国 GDPR 警告函风险。",
                recommendation_en="Self-host WOFF2 font files locally in your theme assets and remove fonts.googleapis.com links.",
                recommendation_zh="将 WOFF2 字体文件本地托管至主题静态目录，彻底移除外部 fonts.googleapis.com 链接。",
                evidence=gfonts_urls[0],
            )
        )

    # 汇总综合得分与结论
    score = 100
    for item in issues:
        if item.severity == "CRITICAL":
            score -= 28
        elif item.severity == "WARNING":
            score -= 12
    score = max(0, min(100, score))

    has_critical = any(i.severity == "CRITICAL" for i in issues)
    has_warning = any(i.severity == "WARNING" for i in issues)
    verdict = "CRITICAL" if has_critical else ("WARNING" if has_warning else "PASS")

    return ScanReport(
        target_url=raw_url,
        final_url=home_resp.final_url,
        checked_at=checked_at,
        latency_ms=int((time.monotonic() - started) * 1000),
        http_status=home_resp.status,
        verdict=verdict,
        compliance_score=score,
        checked_pages=checked_pages,
        rules={
            "widerrufsbutton": widerruf_rule,
            "odr": odr_rule,
            "impressum": impressum_rule,
            "google_fonts": gfonts_rule,
        },
        issues=issues,
    )
