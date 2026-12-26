"""Safe Nmap XML 1.04+/1.05 parser with ssl-cert SAN salvage (FR-2, NFR-6)."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as StdET
from typing import Any

from netstitch.models import ParsedHost, ParsedPort, ParsedSan, ParsedScan

try:
    import defusedxml.ElementTree as DefusedET
    from defusedxml.common import DefusedXmlException
except ImportError:  # pragma: no cover - exercised only when defusedxml is absent
    DefusedET = None  # type: ignore[assignment]
    DefusedXmlException = ()  # type: ignore[assignment]

_MIN_XML_VERSION = (1, 4)
_DOCTYPE_INTERNAL_OR_EXT_RE = re.compile(
    r"<!DOCTYPE\b[^>]*(\[|\bSYSTEM\b|\bPUBLIC\b)", re.IGNORECASE | re.DOTALL
)
_ENTITY_DECL_RE = re.compile(r"<!ENTITY\b", re.IGNORECASE)
_SAN_ENTRY_RE = re.compile(
    r"(?:DNS|IP(?:\s+Address)?)\s*:\s*([^,\s;]+)", re.IGNORECASE
)
_FLAT_SAN_LINE_RE = re.compile(
    r"Subject Alternative Name:\s*([^\r\n]+)", re.IGNORECASE
)
_FLAT_CN_RE = re.compile(
    r"Subject:\s*[^\r\n]*\bcommonName=([^/\r\n,]+)", re.IGNORECASE
)
_ENCODING_DECL_RE = re.compile(rb'encoding=["\']([^"\']+)["\']', re.IGNORECASE)


class ParseError(ValueError):
    """Raised when Nmap XML cannot be parsed safely into domain records."""


class UnsafeXMLError(ParseError):
    """Raised when XML contains forbidden DTD subsets, entities, or external refs."""


def _decode_xml_bytes(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig")
    match = _ENCODING_DECL_RE.search(data[:200])
    encoding = match.group(1).decode("ascii", errors="ignore") if match else "utf-8"
    try:
        return data.decode(encoding)
    except (LookupError, UnicodeDecodeError) as exc:
        raise ParseError(f"Failed to decode XML bytes using encoding {encoding!r}") from exc


def _screen_xml_safety(text: str) -> None:
    if _ENTITY_DECL_RE.search(text):
        raise UnsafeXMLError("XML entity declarations (<!ENTITY>) are forbidden")
    if _DOCTYPE_INTERNAL_OR_EXT_RE.search(text):
        raise UnsafeXMLError(
            "XML internal DTD subsets and SYSTEM/PUBLIC doctypes are forbidden"
        )


def _safe_fromstring(xml_input: str | bytes) -> Any:
    text = _decode_xml_bytes(xml_input) if isinstance(xml_input, bytes) else xml_input
    _screen_xml_safety(text)

    if DefusedET is not None:
        try:
            return DefusedET.fromstring(
                text,
                forbid_dtd=False,  # Nmap emits harmless `<!DOCTYPE nmaprun>`
                forbid_entities=True,
                forbid_external=True,
            )
        except DefusedXmlException as exc:
            raise UnsafeXMLError(f"Unsafe XML rejected by defusedxml: {exc}") from exc
        except StdET.ParseError as exc:
            raise ParseError(f"Malformed Nmap XML: {exc}") from exc

    try:
        return StdET.fromstring(text)
    except StdET.ParseError as exc:
        raise ParseError(f"Malformed Nmap XML: {exc}") from exc


def _parse_version_tuple(version_str: str) -> tuple[int, int]:
    parts = version_str.strip().split(".")
    if len(parts) < 2:
        raise ParseError(f"Invalid xmloutputversion: {version_str!r}")
    try:
        return int(parts[0]), int(parts[1])
    except ValueError as exc:
        raise ParseError(f"Invalid xmloutputversion: {version_str!r}") from exc


def _normalize_addr(raw: str) -> str:
    try:
        ip = ipaddress.ip_address(raw.strip())
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ip)
    except ValueError:
        return raw.strip()


def _add_san(
    sink: list[ParsedSan],
    seen: set[tuple[str, str]],
    value: str,
    kind: str,
) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if kind == "ip":
        try:
            cleaned = str(ipaddress.ip_address(cleaned))
        except ValueError:
            return
        is_wildcard = False
    else:
        cleaned = cleaned.lower().rstrip(".")
        is_wildcard = cleaned.startswith("*.")
    key = (kind, cleaned)
    if key not in seen:
        seen.add(key)
        sink.append(ParsedSan(value=cleaned, kind=kind, is_wildcard=is_wildcard))


def _extract_san_string(raw_value: str, sink: list[ParsedSan], seen: set[tuple[str, str]]) -> None:
    for match in _SAN_ENTRY_RE.finditer(raw_value):
        token = match.group(0)
        entry = match.group(1)
        if token.lower().startswith("ip"):
            _add_san(sink, seen, entry, "ip")
        else:
            _add_san(sink, seen, entry, "dns")


def _extract_ssl_cert_sans(port_elem: Any) -> tuple[ParsedSan, ...]:
    """Salvage DNS/IP SANs (with CN fallback) strictly from `ssl-cert` NSE output."""
    sans: list[ParsedSan] = []
    seen: set[tuple[str, str]] = set()
    cn_candidates: list[str] = []

    for script in port_elem.findall("script"):
        if script.attrib.get("id") != "ssl-cert":
            continue

        # 1a. Structured NSE extensions: <table key="extensions"> -> X509v3 Subject Alternative Name.
        for ext_table in script.findall("./table[@key='extensions']/table"):
            name_elem = ext_table.find("./elem[@key='name']")
            val_elem = ext_table.find("./elem[@key='value']")
            if (
                name_elem is not None
                and val_elem is not None
                and name_elem.text
                and "subject alternative name" in name_elem.text.lower()
                and val_elem.text
            ):
                _extract_san_string(val_elem.text, sans, seen)

        # 1b. Alternate structured layout: <table key="subject_alt_name"><elem key="dns|ip">
        for elem in script.findall("./table[@key='subject_alt_name']//elem"):
            key = (elem.attrib.get("key") or "").lower()
            text = (elem.text or "").strip()
            if not text:
                continue
            if "ip" in key:
                _add_san(sans, seen, text, "ip")
            elif "dns" in key:
                _add_san(sans, seen, text, "dns")

        # 1c. Structured CN fallback candidate.
        for cn_elem in script.findall("./table[@key='subject']/elem[@key='commonName']"):
            if cn_elem.text and cn_elem.text.strip():
                cn_candidates.append(cn_elem.text.strip())

        # 2. Flat `output="..."` attribute fallback.
        output = script.attrib.get("output") or ""
        if output:
            for san_match in _FLAT_SAN_LINE_RE.finditer(output):
                _extract_san_string(san_match.group(1), sans, seen)
            cn_match = _FLAT_CN_RE.search(output)
            if cn_match:
                cn_candidates.append(cn_match.group(1).strip())

    # Apply CN fallback only when no SAN entries were present.
    if not sans:
        for cn in cn_candidates:
            _add_san(sans, seen, cn, "cn")

    return tuple(sans)


def _extract_host_ostype(host_elem: Any) -> str | None:
    osclass = host_elem.find("./os/osmatch/osclass")
    if osclass is not None:
        family = osclass.attrib.get("osfamily")
        if family:
            return family
    osmatch = host_elem.find("./os/osmatch")
    if osmatch is not None:
        return osmatch.attrib.get("name")
    return None


def parse_nmap_xml(xml_input: str | bytes) -> ParsedScan:
    """Parse Nmap XML (xmloutputversion >= 1.04) into normalized dataclasses."""
    root = _safe_fromstring(xml_input)
    if root.tag != "nmaprun":
        raise ParseError(f"Expected <nmaprun> root element, got <{root.tag}>")

    xml_version = root.attrib.get("xmloutputversion", "")
    if _parse_version_tuple(xml_version) < _MIN_XML_VERSION:
        raise ParseError(
            f"Unsupported Nmap xmloutputversion {xml_version!r} (expected >= 1.04)"
        )

    hosts: list[ParsedHost] = []
    for host_elem in root.findall("host"):
        addr: str | None = None
        mac: str | None = None
        vendor: str | None = None

        for addr_elem in host_elem.findall("address"):
            atype = addr_elem.attrib.get("addrtype", "")
            raw_addr = addr_elem.attrib.get("addr", "").strip()
            if not raw_addr:
                continue
            if atype in ("ipv4", "ipv6") and addr is None:
                addr = _normalize_addr(raw_addr)
            elif atype == "mac":
                mac = raw_addr.upper()
                vendor = addr_elem.attrib.get("vendor") or None

        if addr is None:
            continue

        status_elem = host_elem.find("status")
        status = status_elem.attrib.get("state", "unknown") if status_elem is not None else "unknown"

        hostnames: list[str] = []
        seen_hn: set[str] = set()
        for hn_elem in host_elem.findall("./hostnames/hostname"):
            name = (hn_elem.attrib.get("name") or "").strip().lower().rstrip(".")
            if name and name not in seen_hn:
                seen_hn.add(name)
                hostnames.append(name)

        ostype = _extract_host_ostype(host_elem)

        ports: list[ParsedPort] = []
        for port_elem in host_elem.findall("./ports/port"):
            proto = (port_elem.attrib.get("protocol") or "tcp").lower()
            portid_raw = port_elem.attrib.get("portid", "")
            try:
                portid = int(portid_raw)
            except ValueError as exc:
                raise ParseError(f"Invalid portid {portid_raw!r} on host {addr}") from exc
            if portid < 1 or portid > 65535:
                raise ParseError(f"Port out of range {portid} on host {addr}")

            state_elem = port_elem.find("state")
            state = state_elem.attrib.get("state", "unknown") if state_elem is not None else "unknown"
            reason = state_elem.attrib.get("reason") if state_elem is not None else None

            svc_elem = port_elem.find("service")
            service_name = None
            tunnel = None
            product = None
            version = None
            port_ostype = None
            cpe_list: list[str] = []
            if svc_elem is not None:
                service_name = svc_elem.attrib.get("name") or None
                tunnel = svc_elem.attrib.get("tunnel") or None
                product = svc_elem.attrib.get("product") or None
                version = svc_elem.attrib.get("version") or None
                port_ostype = svc_elem.attrib.get("ostype") or None
                for cpe_elem in svc_elem.findall("cpe"):
                    if cpe_elem.text and cpe_elem.text.strip():
                        cpe_list.append(cpe_elem.text.strip())

            sans = _extract_ssl_cert_sans(port_elem)
            ports.append(
                ParsedPort(
                    proto=proto,
                    portid=portid,
                    state=state,
                    reason=reason,
                    service_name=service_name,
                    tunnel=tunnel,
                    product=product,
                    version=version,
                    cpe=",".join(cpe_list) if cpe_list else None,
                    ostype=port_ostype,
                    sans=sans,
                )
            )

        hosts.append(
            ParsedHost(
                addr=addr,
                status=status,
                mac=mac,
                vendor=vendor,
                ostype=ostype,
                hostnames=tuple(hostnames),
                ports=tuple(ports),
            )
        )

    return ParsedScan(
        scanner=root.attrib.get("scanner", "nmap"),
        args=root.attrib.get("args", ""),
        xml_version=xml_version,
        nmap_version=root.attrib.get("version") or None,
        hosts=tuple(hosts),
    )
