from __future__ import annotations

import base64
import os
import socket
from contextlib import nullcontext

from mtproxy_tg_ws.balancer import balancer
from mtproxy_tg_ws.config import CFPROXY_DEFAULT_DOMAINS, coerce_domain_list
from mtproxy_tg_ws.utils import create_ssl_context

CFPROXY_TEST_DCS = [1, 2, 3, 4, 5, 203]
CFWORKER_TEST_DST = {
    1: "149.154.175.50",
    2: "149.154.167.51",
    3: "149.154.175.100",
    4: "149.154.167.91",
    5: "149.154.171.5",
    203: "91.105.192.100",
}


def _run_connectivity_test(
    cases: list[tuple[int, str, str, str, str]], *, secure: bool = True
) -> dict[int, bool | str]:
    ctx = create_ssl_context() if secure else None
    port = 443 if secure else 80
    results: dict[int, bool | str] = {}
    for dc, connect_host, sni_host, req_host, path in cases:
        try:
            with socket.create_connection((connect_host, port), timeout=5) as raw:
                connection = (
                    ctx.wrap_socket(raw, server_hostname=sni_host)
                    if secure
                    else nullcontext(raw)
                )
                with connection as ssock:
                    ws_key = base64.b64encode(os.urandom(16)).decode()
                    req = (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: {req_host}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        f"Sec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Protocol: binary\r\n"
                        f"\r\n"
                    ).encode()
                    ssock.sendall(req)
                    ssock.settimeout(5)
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = ssock.recv(512)
                        if not chunk:
                            break
                        buf += chunk
                    first = buf.decode("utf-8", errors="replace").split("\r\n")[0]
                    results[dc] = True if "101" in first else (first or "нет ответа")
        except socket.timeout:
            results[dc] = "timeout"
        except OSError as exc:
            message = str(exc)
            results[dc] = message[:60] if len(message) > 60 else message
    return results


def test_cfproxy_domains(
    domains: list[str], *, secure: bool = True
) -> dict[str, dict[int, bool | str]]:
    output: dict[str, dict[int, bool | str]] = {}
    for domain in domains:
        cases = []
        for dc in CFPROXY_TEST_DCS:
            host = f"kws{dc}.{domain}"
            cases.append((dc, host, host, host, "/apiws"))
        output[domain] = _run_connectivity_test(cases, secure=secure)
    return output


def test_cfworker_domains(
    domains: list[str], *, secure: bool = True
) -> dict[str, dict[int, bool | str]]:
    output: dict[str, dict[int, bool | str]] = {}
    for domain in domains:
        cases = []
        for dc in CFPROXY_TEST_DCS:
            dst = CFWORKER_TEST_DST[dc]
            path = f"/apiws?dst={dst}&dc={dc}&media=0"
            cases.append((dc, domain, domain, domain, path))
        output[domain] = _run_connectivity_test(cases, secure=secure)
    return output


def default_cfproxy_domains(user_domains: str = "") -> list[str]:
    custom = coerce_domain_list(user_domains)
    if custom:
        return custom
    current = [
        str(item)
        for item in (getattr(balancer, "domains", None) or [])
        if str(item).strip()
    ]
    return current or list(CFPROXY_DEFAULT_DOMAINS)


def format_connectivity_report(
    title: str, per_domain: dict[str, dict[int, bool | str]]
) -> str:
    blocks: list[str] = [title]
    for domain, results in per_domain.items():
        ok = [dc for dc, value in results.items() if value is True]
        fail = [(dc, value) for dc, value in results.items() if value is not True]
        if len(ok) == len(results) and results:
            blocks.append(f"{domain}: все DC доступны ({len(ok)})")
            continue
        if not ok:
            blocks.append(f"{domain}: недоступен")
        else:
            blocks.append(f"{domain}: ок DC {', '.join(str(dc) for dc in ok)}")
        for dc, value in fail:
            blocks.append(f"  DC {dc}: {value}")
    return "\n".join(blocks)
