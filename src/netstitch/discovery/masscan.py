"""Masscan JSON / JSONL fast-sweep ingestion adapter (NFR-8, C1, FR-5).

Produces the exact same `ParsedScan` dataclass as `netstitch.nmap.parser`,
so `graph/`, `bridge/`, `diff/`, and `report/` require zero changes.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netstitch.graph.repo import AssetGraph
from netstitch.models import ParsedHost, ParsedPort, ParsedScan
from netstitch.nmap.parser import ParseError
from netstitch.scope import ScopeAllowlist
from netstitch.scope.matcher import Resolver

_VALID_PROTOS = frozenset({"tcp", "udp"})


def _normalize_ip_str(raw: str) -> str:
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError as exc:
        raise ParseError(f"Invalid IP address in Masscan record: {raw!r}") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def _iter_json_records(raw_text: str) -> list[dict[str, Any]]:
    stripped = raw_text.strip()
    if not stripped:
        return []

    # Case 1: standard valid JSON array.
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
        except json.JSONDecodeError:
            loaded = None
        if isinstance(loaded, list):
            if not all(isinstance(item, dict) for item in loaded):
                raise ParseError("Masscan JSON array must contain objects")
            return loaded

    # Case 2: Masscan streaming JSONL (optionally wrapped in [ ] with trailing commas).
    records: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(stripped.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line in ("[", "]"):
            continue
        if line.endswith(","):
            line = line[:-1].rstrip()
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ParseError(f"Malformed Masscan JSON on line {line_no}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ParseError(f"Expected JSON object on line {line_no}")
        records.append(obj)
    return records


def parse_masscan_json(raw_input: str | bytes) -> ParsedScan:
    """Parse Masscan `-oJ` JSON or streaming JSONL into a normalized ParsedScan."""
    try:
        text = raw_input.decode("utf-8") if isinstance(raw_input, bytes) else raw_input
    except UnicodeDecodeError as exc:
        raise ParseError(f"Unable to decode Masscan input as UTF-8: {exc}") from exc

    records = _iter_json_records(text)
    ports_by_ip: dict[str, dict[tuple[str, int], ParsedPort]] = {}

    for rec in records:
        # Ignore Masscan's completion marker (`{"finished": 1}`).
        if rec.get("finished") is not None and "ip" not in rec:
            continue

        raw_ip = rec.get("ip")
        raw_ports = rec.get("ports")
        if not isinstance(raw_ip, str) or not isinstance(raw_ports, list):
            raise ParseError(f"Invalid Masscan record missing 'ip' or 'ports': {rec!r}")

        ip = _normalize_ip_str(raw_ip)
        host_ports = ports_by_ip.setdefault(ip, {})

        for p_obj in raw_ports:
            if not isinstance(p_obj, dict):
                raise ParseError(f"Invalid port entry in Masscan record for {ip}: {p_obj!r}")
            port_val = p_obj.get("port")
            if isinstance(port_val, bool) or not isinstance(port_val, int) or not (1 <= port_val <= 65535):
                raise ParseError(f"Invalid port number in Masscan record for {ip}: {port_val!r}")
            proto = str(p_obj.get("proto", "tcp")).strip().lower()
            if proto not in _VALID_PROTOS:
                raise ParseError(f"Unsupported protocol in Masscan record for {ip}: {proto!r}")

            state = str(p_obj.get("status", "open")).strip().lower()
            reason_raw = p_obj.get("reason")
            reason = str(reason_raw).strip() if reason_raw is not None else None
            svc_obj = p_obj.get("service")
            svc_name: str | None = None
            product: str | None = None
            if isinstance(svc_obj, dict):
                name_raw = svc_obj.get("name")
                banner_raw = svc_obj.get("banner")
                svc_name = str(name_raw).strip() if name_raw else None
                product = str(banner_raw).strip()[:200] if banner_raw else None

            host_ports[(proto, port_val)] = ParsedPort(
                proto=proto,
                portid=port_val,
                state=state,
                reason=reason,
                service_name=svc_name,
                product=product,
            )

    hosts = tuple(
        ParsedHost(
            addr=ip,
            status="up",
            ports=tuple(
                host_ports[k] for k in sorted(host_ports.keys(), key=lambda x: (x[0], x[1]))
            ),
        )
        for ip, host_ports in sorted(ports_by_ip.items())
    )

    return ParsedScan(
        scanner="masscan",
        args="masscan -oJ",
        xml_version="masscan-json",
        nmap_version=None,
        hosts=hosts,
    )


def ingest_masscan_file(
    path: str | Path,
    *,
    scope: ScopeAllowlist,
    graph: AssetGraph,
    scheme_map: Mapping[int, str] | None = None,
    enqueue_handoffs: bool = True,
    resolver: Resolver | None = None,
) -> tuple[int, dict[str, int]]:
    """Parse a Masscan JSON/JSONL file, enforce C1 scope per host, and ingest into AssetGraph."""
    scope.require_non_empty()
    file_path = Path(path)
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise ParseError(f"Unable to read Masscan file {file_path}: {exc}") from exc

    parsed = parse_masscan_json(raw)

    allowed_hosts: list[ParsedHost] = []
    skipped_out_of_scope = 0
    for host in parsed.hosts:
        decision = scope.check_target(host.addr, resolver=resolver)
        graph.record_scope_check(decision, action="masscan_import")
        if decision.allowed:
            allowed_hosts.append(host)
        else:
            skipped_out_of_scope += 1
            graph.record_change(
                f"out_of_scope_seen:masscan:{host.addr}",
                "out_of_scope_seen",
                host.addr,
                detail={"action": "masscan_import", "reason": decision.reason},
            )

    all_ports = sorted({p.portid for h in allowed_hosts for p in h.ports})
    port_spec = ",".join(str(p) for p in all_ports) if all_ports else "none"

    scan_id = graph.create_scan(
        profile="masscan_import",
        port_spec=port_spec,
        scope=scope.allow_rules,
        exclude=scope.exclude_rules,
        argv=["masscan-import", str(file_path.name)],
    )
    filtered = ParsedScan(
        scanner=parsed.scanner,
        args=parsed.args,
        xml_version=parsed.xml_version,
        hosts=tuple(allowed_hosts),
    )
    counts = graph.ingest_parsed_scan(
        scan_id,
        filtered,
        scheme_map=scheme_map,
        enqueue_handoffs=enqueue_handoffs,
    )
    graph.finish_scan(scan_id, exit_code=0, stderr_tail=None)
    counts["skipped_out_of_scope"] = skipped_out_of_scope
    return scan_id, counts
