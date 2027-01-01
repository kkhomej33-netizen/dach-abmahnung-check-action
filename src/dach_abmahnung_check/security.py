"""网络与安全防护模块：强制 HTTPS 校验、私网/CGNAT/云元数据 SSRF 拦截与安全 5 跳抓取。"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

# 运营商级 NAT（RFC 6598，100.64.0.0/10）保留网段
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

# 基准测试网段（RFC 2544，198.18.0.0/15）与常见内网禁止主机名
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")

# 显式拦截的本地与云厂商元数据主机名
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
    }
)

# 显式拦截的内网保留顶级后缀
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".home.arpa")

# 重定向最大跳数与单页最大读取字节数（1 MB 流式截断）
MAX_REDIRECT_HOPS = 5
MAX_RESPONSE_BYTES = 1024 * 1024


class SSRFBlockedError(ValueError):
    """当目标地址或重定向地址触发 SSRF 安全拦截时抛出的异常。"""


@dataclass
class RedirectHop:
    """单次重定向跳转记录。"""

    url: str
    status: int
    location: str = ""


@dataclass
class SafeHttpResponse:
    """受 SSRF 拦截与字节上限保护的 HTTP 响应结果。"""

    url: str
    final_url: str
    status: int
    headers: dict[str, str]
    body_text: str
    truncated: bool = False
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    error: str = ""


def is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """判定 IPv4 或 IPv6 地址是否属于私网、回环、链路本地、云元数据、多播、保留或 CGNAT 禁区。"""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
    # 若为 IPv4 映射的 IPv6 地址（如 ::ffff:127.0.0.1），同步拆出其 IPv4 地址校验
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates.append(ip_obj.ipv4_mapped)

    for addr in candidates:
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            return True
        if isinstance(addr, ipaddress.IPv4Address):
            if addr in _CGNAT_NET or addr in _BENCHMARK_NET:
                return True
    return False


def _default_resolve_host(host: str) -> list[str]:
    """通过系统 DNS 解析主机对应的全部 IPv4/IPv6 地址。"""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def validate_public_http_url(
    url: str,
    *,
    require_https: bool = False,
    resolve_dns: bool = False,
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """校验公开 HTTP/HTTPS URL 安全性，拦截私网、回环、云元数据、内嵌账密及非法协议。"""
    cleaned = (url or "").strip()
    if not cleaned:
        raise SSRFBlockedError("URL 不能为空。")

    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if require_https:
        if scheme != "https":
            raise SSRFBlockedError(f"必须使用 https:// 协议，当前协议为: {scheme or '空'}")
    elif scheme not in ("http", "https"):
        raise SSRFBlockedError(f"仅允许 http:// 或 https:// 协议，当前协议为: {scheme or '空'}")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("URL 不允许内嵌用户名或密码凭据。")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFBlockedError("URL 缺少合法主机名。")

    # 校验端口范围（仅允许标准范围，拒绝非数字或异常端口）
    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"URL 端口格式非法: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SSRFBlockedError(f"URL 端口超出合法范围: {port}")

    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"主机名命中本地或内网保留规则，已拦截: {host}")

    # 校验裸 IP 字面量（包含 IPv4、IPv6 与 IPv4-mapped IPv6）
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if is_blocked_ip(ip_obj):
            raise SSRFBlockedError(f"目标 IP 落入私网/回环/保留段，已拦截: {host}")
    elif resolve_dns:
        # 可选 DNS 实时解析校验，阻断指向 127.0.0.1 / 169.254.169.254 等地址的 DNS 重绑定域名
        resolve_fn = resolver or _default_resolve_host
        try:
            resolved_ips = resolve_fn(host)
        except OSError:
            resolved_ips = []
        for raw_ip in resolved_ips:
            try:
                parsed_ip = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if is_blocked_ip(parsed_ip):
                raise SSRFBlockedError(f"域名 {host} 解析到私网或保留地址 {raw_ip}，已触发 SSRF 拦截")

    return cleaned


def validate_webhook_url(
    url: str,
    *,
    resolve_dns: bool = False,
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    """严格校验告警 Webhook 地址：强制 HTTPS 且全面执行私网 SSRF 拦截。"""
    return validate_public_http_url(
        url,
        require_https=True,
        resolve_dns=resolve_dns,
        resolver=resolver,
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁用 urllib 自动重定向，改由逐跳 SSRF 校验循环手动接管。"""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        """禁止自动跳转，始终返回 None 交由外层循环逐跳校验。"""
        return None


def _decode_body_bytes(raw_bytes: bytes, content_type: str) -> str:
    """依据响应头字符集或 UTF-8/Latin-1 稳健解码页面文本。"""
    charset = "utf-8"
    lower_ct = (content_type or "").lower()
    if "charset=" in lower_ct:
        part = lower_ct.split("charset=", 1)[1].split(";", 1)[0].strip().strip("\"'")
        if part:
            charset = part
    try:
        return raw_bytes.decode(charset, errors="replace")
    except LookupError:
        return raw_bytes.decode("utf-8", errors="replace")


def fetch_url_safely(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_redirects: int = MAX_REDIRECT_HOPS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    resolve_dns: bool = True,
    resolver: Callable[[str], list[str]] | None = None,
) -> SafeHttpResponse:
    """使用纯标准库逐跳执行受 SSRF 拦截与 1 MB 截断保护的 HTTP GET 抓取。"""
    current_url = validate_public_http_url(
        url,
        require_https=False,
        resolve_dns=resolve_dns,
        resolver=resolver,
    )
    redirect_chain: list[RedirectHop] = []
    ssl_ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_ctx),
        _NoRedirectHandler(),
    )

    req_headers = dict(headers or {})

    for hop_index in range(max_redirects + 1):
        req = urllib.request.Request(current_url, method="GET", headers=req_headers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200))
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                # 读取最多 max_bytes + 1 字节以准确判断是否发生 1 MB 截断
                raw = resp.read(max_bytes + 1)
                truncated = len(raw) > max_bytes
                if truncated:
                    raw = raw[:max_bytes]
                text = _decode_body_bytes(raw, resp_headers.get("content-type", ""))
                return SafeHttpResponse(
                    url=url,
                    final_url=current_url,
                    status=status,
                    headers=resp_headers,
                    body_text=text,
                    truncated=truncated,
                    redirect_chain=redirect_chain,
                )
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            location = resp_headers.get("location", "").strip()

            # 处理 3xx 重定向：解析相对路径并强制执行下一跳 SSRF 校验
            if status in (301, 302, 303, 307, 308) and location:
                next_url = urllib.parse.urljoin(current_url, location)
                redirect_chain.append(RedirectHop(url=current_url, status=status, location=next_url))
                if hop_index >= max_redirects:
                    return SafeHttpResponse(
                        url=url,
                        final_url=current_url,
                        status=status,
                        headers=resp_headers,
                        body_text="",
                        redirect_chain=redirect_chain,
                        error=f"超过最大安全重定向跳数（{max_redirects} 跳）",
                    )
                current_url = validate_public_http_url(
                    next_url,
                    require_https=False,
                    resolve_dns=resolve_dns,
                    resolver=resolver,
                )
                continue

            # 读取非 3xx 错误响应正文片段（用于 WAF / Cloudflare 挑战识别）
            try:
                raw_err = exc.read(min(max_bytes, 65536))
            except Exception:
                raw_err = b""
            err_text = _decode_body_bytes(raw_err, resp_headers.get("content-type", ""))
            return SafeHttpResponse(
                url=url,
                final_url=current_url,
                status=status,
                headers=resp_headers,
                body_text=err_text,
                redirect_chain=redirect_chain,
            )
        except SSRFBlockedError:
            raise
        except Exception as exc:
            return SafeHttpResponse(
                url=url,
                final_url=current_url,
                status=0,
                headers={},
                body_text="",
                redirect_chain=redirect_chain,
                error=str(exc),
            )

    return SafeHttpResponse(
        url=url,
        final_url=current_url,
        status=0,
        headers={},
        body_text="",
        redirect_chain=redirect_chain,
        error="超过最大安全重定向跳数",
    )
