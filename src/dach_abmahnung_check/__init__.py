"""DACH 德语区独立站上线前合规自检引擎包（纯 Python 标准库零依赖）。"""

from .scanner import (
    LEGAL_DISCLAIMER_EN,
    LEGAL_DISCLAIMER_ZH,
    scan_storefront,
)
from .security import (
    SSRFBlockedError,
    validate_public_http_url,
    validate_webhook_url,
)
from .webhooks import (
    SUPPORTED_PLATFORMS,
    detect_webhook_platform,
    format_webhook_payload,
    send_webhook_alert,
)

__all__ = [
    "LEGAL_DISCLAIMER_EN",
    "LEGAL_DISCLAIMER_ZH",
    "SSRFBlockedError",
    "SUPPORTED_PLATFORMS",
    "detect_webhook_platform",
    "format_webhook_payload",
    "scan_storefront",
    "send_webhook_alert",
    "validate_public_http_url",
    "validate_webhook_url",
]
