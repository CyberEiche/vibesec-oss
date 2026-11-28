"""
Target Validation Truth Layer.
Enforces honest dynamic testing by verifying DNS, TCP reachability, and HTTP/TLS capability
prior to vulnerability generation.
"""

from __future__ import annotations

import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple

import httpx

from vibesec.models import RawFinding, Severity


class TargetValidationState(str, Enum):
    VERIFIED_TARGET = "VERIFIED_TARGET"
    PARTIAL_TARGET = "PARTIAL_TARGET"
    UNREACHABLE_TARGET = "UNREACHABLE_TARGET"


@dataclass
class TargetValidationResult:
    state: TargetValidationState
    host: str
    port: int
    ip_addresses: List[str] = field(default_factory=list)
    response_time_ms: float = 0.0
    error_message: Optional[str] = None
    target_url: str = ""


def parse_target(url: str) -> Tuple[str, str, str, int]:
    """
    Parses and normalizes target URL into (normalized_url, scheme, host, port).
    Handles missing scheme (defaults to https, or http for localhost / port 80).
    """
    cleaned = url.strip()
    if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
        if ":" in cleaned and not cleaned.startswith("localhost:"):
            prefix = cleaned.split(":", 1)[0]
            if "/" in prefix or "." in prefix:
                if "localhost" in cleaned or ":80" in cleaned:
                    cleaned = f"http://{cleaned}"
                else:
                    cleaned = f"https://{cleaned}"
            else:
                # e.g. javascript:alert(1), mailto:, etc.
                pass
        elif "localhost" in cleaned or ":80" in cleaned:
            cleaned = f"http://{cleaned}"
        else:
            cleaned = f"https://{cleaned}"

    try:
        parsed = urllib.parse.urlsplit(cleaned)
        scheme = (parsed.scheme or "http").lower()
        host = parsed.hostname or ""
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            port = 0
    except ValueError:
        return cleaned, "http", "", 0

    return cleaned, scheme, host, port


def validate_target_truth(
    url: str,
    timeout: float = 3.0,
    http_client: Optional[httpx.Client] = None,
) -> TargetValidationResult:
    """
    Executes 3-stage validation pipeline:
    1. DNS resolution (socket.getaddrinfo)
    2. TCP handshake (socket.create_connection)
    3. HTTP / TLS probe (httpx HEAD/GET)
    """
    normalized_url, scheme, host, port = parse_target(url)

    if not host or port <= 0 or port > 65535 or scheme not in ("http", "https"):
        return TargetValidationResult(
            state=TargetValidationState.UNREACHABLE_TARGET,
            host=host,
            port=port,
            ip_addresses=[],
            error_message="Invalid target URL or port",
            target_url=normalized_url,
        )

    # Step 1: DNS Resolution
    try:
        addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ip_addresses = sorted(list(set(item[4][0] for item in addr_info)))
        if not ip_addresses:
            return TargetValidationResult(
                state=TargetValidationState.UNREACHABLE_TARGET,
                host=host,
                port=port,
                ip_addresses=[],
                error_message="DNS resolution returned no IP addresses",
                target_url=normalized_url,
            )
    except (socket.gaierror, socket.herror, OSError) as exc:
        return TargetValidationResult(
            state=TargetValidationState.UNREACHABLE_TARGET,
            host=host,
            port=port,
            ip_addresses=[],
            error_message=f"DNS resolution failed: {exc}",
            target_url=normalized_url,
        )

    # Step 2: TCP Handshake
    tcp_connected = False
    last_tcp_error: Optional[Exception] = None
    start_time = time.perf_counter()

    for ip in ip_addresses:
        try:
            sock = socket.create_connection((ip, port), timeout=timeout)
            sock.close()
            tcp_connected = True
            break
        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            last_tcp_error = exc

    if not tcp_connected:
        return TargetValidationResult(
            state=TargetValidationState.UNREACHABLE_TARGET,
            host=host,
            port=port,
            ip_addresses=ip_addresses,
            error_message=f"TCP connection failed: {last_tcp_error}",
            target_url=normalized_url,
        )

    # Step 3: HTTP / TLS Probe
    try:
        http_start = time.perf_counter()
        if http_client is not None:
            resp = http_client.head(normalized_url)
        else:
            with httpx.Client(timeout=timeout, verify=False, follow_redirects=True) as client:
                resp = client.head(normalized_url)

        elapsed_ms = (time.perf_counter() - http_start) * 1000.0
        return TargetValidationResult(
            state=TargetValidationState.VERIFIED_TARGET,
            host=host,
            port=port,
            ip_addresses=ip_addresses,
            response_time_ms=round(elapsed_ms, 2),
            error_message=None,
            target_url=normalized_url,
        )
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.RemoteProtocolError, ssl.SSLError) as exc:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return TargetValidationResult(
            state=TargetValidationState.PARTIAL_TARGET,
            host=host,
            port=port,
            ip_addresses=ip_addresses,
            response_time_ms=round(elapsed_ms, 2),
            error_message=f"HTTP/TLS check failed ({type(exc).__name__}): {exc}",
            target_url=normalized_url,
        )
    except httpx.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return TargetValidationResult(
            state=TargetValidationState.PARTIAL_TARGET,
            host=host,
            port=port,
            ip_addresses=ip_addresses,
            response_time_ms=round(elapsed_ms, 2),
            error_message=f"HTTP request error: {exc}",
            target_url=normalized_url,
        )


def apply_target_truth(
    findings: List[RawFinding],
    validation: TargetValidationResult,
) -> List[RawFinding]:
    """
    Truth enforcement middleware:
    - UNREACHABLE_TARGET: Replaces remote findings with exactly 1 INFO finding.
    - PARTIAL_TARGET: Caps any HIGH/CRITICAL findings at MEDIUM with audit note.
    - VERIFIED_TARGET: Preserves findings and severity intact.
    """
    if validation.state == TargetValidationState.UNREACHABLE_TARGET:
        err = validation.error_message or "Target host failed DNS or TCP reachability check"
        return [
            RawFinding(
                engine="Prober",
                rule_id="VIBESEC-TARGET-UNREACHABLE",
                title=f"Target unreachable — remote scans aborted: {validation.host}:{validation.port}",
                severity=Severity.INFO,
                file=validation.host,
                description=f"Target failed validation: {err}. Remote probes aborted to prevent false positives.",
                extra={
                    "validation_state": validation.state.value,
                    "host": validation.host,
                    "port": validation.port,
                },
            )
        ]

    if validation.state == TargetValidationState.PARTIAL_TARGET:
        for f in findings:
            f.extra["validation_state"] = validation.state.value
            if f.severity in (Severity.CRITICAL, Severity.HIGH):
                original = f.severity.value
                f.severity = Severity.MEDIUM
                f.extra["original_severity"] = original
                note = f" [downgraded from {original}: target reachability partial / unverified]"
                f.description = (f.description or "") + note

        return findings

    # VERIFIED_TARGET
    for f in findings:
        f.extra["validation_state"] = validation.state.value

    return findings
