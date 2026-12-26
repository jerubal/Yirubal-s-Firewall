"""Scheme guessing from Nmap service/tunnel metadata and curated ports (FR-3)."""

from __future__ import annotations

from collections.abc import Mapping

DEFAULT_PORT_SCHEME_MAP: dict[int, str] = {
    # HTTP
    80: "http",
    81: "http",
    591: "http",
    2375: "http",
    3000: "http",
    5000: "http",
    7001: "http",
    8000: "http",
    8008: "http",
    8080: "http",
    8081: "http",
    8088: "http",
    8500: "http",
    8888: "http",
    9000: "http",
    9090: "http",
    9200: "http",
    15672: "http",
    # HTTPS
    443: "https",
    2376: "https",
    4443: "https",
    6443: "https",
    8443: "https",
    9443: "https",
    10250: "https",
    10443: "https",
}

_HTTP_SERVICE_NAMES = frozenset(
    {
        "http",
        "http-alt",
        "http-proxy",
        "www",
        "www-http",
        "soap",
    }
)

_HTTPS_SERVICE_NAMES = frozenset(
    {
        "https",
        "https-alt",
        "ssl/http",
        "ssl/http-alt",
        "ssl/http-proxy",
        "ssl/www",
    }
)

_UNKNOWN_MARKERS = frozenset({"", "unknown", "tcpwrapped"})


def guess_scheme(
    portid: int,
    *,
    service_name: str | None = None,
    tunnel: str | None = None,
    scheme_map: Mapping[int, str] | None = None,
) -> str | None:
    """Return 'http', 'https', or None using service/tunnel metadata then port map."""
    port_map = DEFAULT_PORT_SCHEME_MAP if scheme_map is None else scheme_map
    svc = (service_name or "").strip().lower()
    tun = (tunnel or "").strip().lower()
    is_tls = tun == "ssl" or svc.startswith("ssl/")

    # 1. Explicit service metadata.
    if svc in _HTTPS_SERVICE_NAMES:
        return "https"
    if svc in _HTTP_SERVICE_NAMES:
        return "https" if is_tls else "http"
    if svc.startswith("ssl/") and "http" in svc:
        return "https"
    if "http" in svc and "smtp" not in svc:
        return "https" if is_tls else "http"

    # 2. Unknown/missing service falls back to curated port->scheme map.
    if svc in _UNKNOWN_MARKERS or svc.endswith("?"):
        mapped = port_map.get(portid)
        if mapped is None:
            return None
        return "https" if is_tls else mapped

    # 3. Known non-web service (ssh, ftp, mysql, redis, etc.).
    return None
