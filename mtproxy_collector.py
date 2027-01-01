from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import html
import json
import logging
import os
import re
import statistics
import sys
import threading
import time
import warnings
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, unquote, urljoin, urlsplit
from urllib.request import Request, urlopen

from telethon import TelegramClient, functions
from telethon.network.connection.tcpmtproxy import ConnectionTcpMTProxyRandomizedIntermediate
from telethon.sessions import MemorySession

from mtproxy_net import (
    create_insecure_ssl_context,
    create_verified_ssl_context,
    is_tls_verification_error,
    telegram_web_dns_override,
    telegram_web_dns_override_enabled,
)
from mtproxy_dc_checks import (
    DcCheckResult,
    TelegramProResult,
    mtproxy_dc_check,
    mtproxy_ping_series,
    parse_mtproxy_secret,
    route_metrics,
    socks5_telegram_pro,
)


DEFAULT_SOURCES = [
    # cyb-portal: один источник, из которого стягиваются сразу три списка —
    # MTProto, FakeTLS и SOCKS5 (см. scrape_cyb_portal).
    "https://cyb-portal.com/mtproxy",
    "https://mtpro.xyz/mtproto-ru",
    "https://mtpro.xyz/api/?type=mtproto",
    "https://mtpro.xyz/api/?type=mtproto-ru",
    "https://hookzof.github.io/mtpro.xyz/mtproto.html",
    "https://mtproxy.cfd/",
    "https://mtproxy.tg/",
    "https://mtproxytg.netlify.app/",
    "mtproxytg mirrors",
    "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
    "https://raw.githubusercontent.com/Grim1313/mtproto-for-telegram/refs/heads/master/all_proxies.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt",
    "https://raw.githubusercontent.com/yemixzy/proxy-projects/main/proxies/mtproto.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/tg/mtproto.txt",
    "https://raw.githubusercontent.com/Freedom-Guard/Proxy/main/proxies/mtproto.txt",
    "https://raw.githubusercontent.com/seriyps/mtproto_proxy/master/proxies.txt",
    "https://raw.githubusercontent.com/MTProto/MTProtoProxy/master/proxies/mtproto.txt",
    "https://raw.githubusercontent.com/kort0881/telegram-proxy-collector/main/proxy_all.txt",
]

DEFAULT_SOCKS5_SOURCES = [
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all",
    "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
    "https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/socks5.txt",
    "https://gist.githubusercontent.com/December000/fd23d2530ffc29264297a5e687a79ecd/raw/all.yaml",
    "https://raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/proxy.txt",
    "https://raw.githubusercontent.com/CB-X2-Jun/proxy-lists/main/public/proxies.json",
    "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/refs/heads/main/proxies/all/data.txt",
]

MTPROXYTG_MIRROR_GROUP = "mtproxytg mirrors"
MTPROXYTG_MIRRORS = [f"https://mtproxytg{index}.vercel.app/" for index in range(2, 11)]

# Страницы веб-превью Telegram-каналов (https://t.me/s/<канал>/...) исключены
# из парсинга: это тот же Telegram-контент, что и удалённые TG-источники —
# тяжёлые страницы, медленные ответы и почти нулевая прибавка прокси.
TELEGRAM_WEB_PREVIEW_RE = re.compile(
    r"^https?://(?:www\.)?(?:t|telegram)\.me/s/[^\s]+$",
    re.IGNORECASE,
)


def is_telegram_web_preview_source(source_url: str) -> bool:
    """True для страниц t.me/s/... (веб-превью Telegram-каналов).

    Такие источники больше не парсятся — ссылки t.me/proxy? из них не
    извлекаются. Прямые прокси-ссылки t.me/proxy|socks (это не источники,
    а сами прокси) и зеркала mtproxytg сюда не попадают.
    """
    return bool(TELEGRAM_WEB_PREVIEW_RE.match(str(source_url or "").strip()))

# cyb-portal.com/mtproxy — агрегатор публичных MTProto/FakeTLS/SOCKS5 прокси.
# Публичный JSON API: /api/mtproxy?type=mtproto|fakettls|socks5.
CYB_PORTAL_SOURCE_URL = "https://cyb-portal.com/mtproxy"
CYB_PORTAL_API_URL = "https://cyb-portal.com/api/mtproxy"
CYB_PORTAL_API_TYPES = ("mtproto", "fakettls", "socks5")

LIST_DIR_NAME = "list"
LIST_FILE_NAME = "proxy_list.txt"
REJECTED_FILE_NAME = "rejected_list.txt"
ALL_FILE_NAME = "all_list.txt"
SOCKS5_FILE_NAME = "socks5_list.txt"
SOCKS5_ALL_FILE_NAME = "socks5_all_list.txt"
SOCKS5_REJECTED_FILE_NAME = "socks5_rejected_list.txt"
REPORT_FILE_NAME = "report.json"
# Негативный кэш (дедупликация между запусками): ключ прокси -> timestamp
# последнего отклонения. Прокси из кэша не проверяются повторно, пока не
# истечёт TTL — нет смысла каждый refresh гонять один и тот же огромный
# массив мёртвых прокси через сетевую проверку.
DEAD_CACHE_FILE_NAME = "dead_cache.json"
DEAD_CACHE_MAX_ENTRIES = 5000
DEFAULT_DEAD_CACHE_TTL_HOURS = 24.0

BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/135.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/json,text/javascript,*/*;q=0.9",
    "Accept-Language": "ru,en-US;q=0.9,en;q=0.8",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
}

SCRIPT_SRC_RE = re.compile(r"<script[^>]+\bsrc=[\"']([^\"']+)[\"']", re.IGNORECASE)
CONFIG_URL_RE = re.compile(r"(?:API_URL|PUB_URL)\s*[:=]\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
ATOB_RE = re.compile(
    r"\batob\(\s*[\"'](?P<payload>[A-Za-z0-9+/_=-]{32,})[\"']\s*\)",
    re.IGNORECASE,
)
JSON_URL_RE = re.compile(
    r"https?://[^\s\"'<>]+(?:\.json(?:[?#][^\s\"'<>]*)?|/api/\?type=[^\s\"'<>]+)",
    re.IGNORECASE,
)
PROXY_LINK_RE = re.compile(
    r"(?:https?://(?:t|telegram)\.me/proxy\?[^\s\"'<>]+|tg://proxy\?[^\s\"'<>]+)",
    re.IGNORECASE,
)
SOCKS_LINK_RE = re.compile(
    r"(?:https?://(?:t|telegram)\.me/socks\?[^\s\"'<>]+|tg://socks\?[^\s\"'<>]+|socks5h?://[^\s\"'<>]+)",
    re.IGNORECASE,
)
PROXY_OBJECT_RE = re.compile(
    r"\{[^{}]*?[\"']?(?:host|server)[\"']?\s*:\s*[\"'](?P<host>[^\"']+)[\"']"
    r"[^{}]*?[\"']?port[\"']?\s*:\s*[\"']?(?P<port>\d+)[\"']?"
    r"[^{}]*?[\"']?secret[\"']?\s*:\s*[\"'](?P<secret>[^\"']+)[\"'][^{}]*?\}",
    re.IGNORECASE | re.DOTALL,
)
SIMPLE_PROXY_RE = re.compile(
    r"(?<![A-Za-z0-9.-])(?P<host>[A-Za-z0-9.-]{1,253}):(?P<port>\d{1,5}):(?P<secret>[0-9A-Fa-f]{16,512})(?![0-9A-Fa-f])"
)
SERVER_PORT_SECRET_RE = re.compile(
    r"\bServer\s*:\s*(?P<host>[A-Za-z0-9.-]{1,253})"
    r".{0,512}?\bPort\s*:\s*(?P<port>\d{1,5})"
    r".{0,512}?\bSecret\s*:\s*(?P<secret>[0-9A-Fa-fA-Za-z+/_=-]{16,512})",
    re.IGNORECASE | re.DOTALL,
)
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
SECRET_RE = re.compile(r"^[0-9a-fA-F]{16,512}$")
SECRET_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]{16,512}={0,2}$")

PROBE_API_ID = 9
# Telethon requires a nonempty parameter. The probe never signs in.
PROBE_API_HASH = "anonymous-probe"

logging.getLogger().setLevel(logging.CRITICAL)
logging.getLogger("telethon").setLevel(logging.CRITICAL)

LogSink = Callable[[str], None]
EventSink = Callable[[str, dict[str, Any]], None]


def _raise_if_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("refresh_cancelled")


def run_async(coro):
    if sys.platform == "win32" and hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
        loop = asyncio.WindowsSelectorEventLoopPolicy().new_event_loop()
    else:
        loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        return loop.run_until_complete(coro)
    finally:
        with contextlib.suppress(Exception):
            loop.run_until_complete(loop.shutdown_asyncgens())
        with contextlib.suppress(Exception):
            loop.run_until_complete(loop.shutdown_default_executor())
        asyncio.set_event_loop(None)
        loop.close()


@dataclass
class ProxyRecord:
    host: str
    port: int
    secret: str
    sources: set[str] = field(default_factory=set)
    discovered_from: set[str] = field(default_factory=set)

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.host, self.port, self.secret)

    @property
    def url(self) -> str:
        return (
            f"https://t.me/proxy?server={quote(self.host, safe='')}"
            f"&port={self.port}&secret={self.secret}"
        )


@dataclass
class Socks5Record:
    host: str
    port: int
    username: str = ""
    password: str = ""
    sources: set[str] = field(default_factory=set)
    discovered_from: set[str] = field(default_factory=set)

    @property
    def key(self) -> tuple[str, int, str, str]:
        return (self.host, self.port, self.username, self.password)

    @property
    def url(self) -> str:
        user_query = f"&user={quote(self.username, safe='')}" if self.username else ""
        pass_query = f"&pass={quote(self.password, safe='')}" if self.password else ""
        return (
            f"https://t.me/socks?server={quote(self.host, safe='')}"
            f"&port={self.port}{user_query}{pass_query}"
        )


@dataclass
class ScanArtifacts:
    proxies: list[ProxyRecord] = field(default_factory=list)
    socks5: list[Socks5Record] = field(default_factory=list)
    data_urls: set[str] = field(default_factory=set)
    script_urls: set[str] = field(default_factory=set)


@dataclass
class SourceSummary:
    source_url: str
    fetched_urls: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    mtproxy_found: int = 0
    mtproxy_new: int = 0
    mtproxy_duplicate: int = 0
    socks5_found: int = 0
    socks5_new: int = 0
    socks5_duplicate: int = 0
    script_urls_found: int = 0
    data_urls_found: int = 0


@dataclass
class ProbeOutcome:
    proxy: ProxyRecord
    attempts: int
    successes: int
    failures: int
    success_rate: float
    avg_latency_ms: float | None
    p95_latency_ms: float | None
    min_latency_ms: float | None
    max_latency_ms: float | None
    high_latency_ratio: float
    max_consecutive_failures: int
    max_consecutive_high_latency: int
    accepted: bool
    reason: str
    elapsed_seconds: float
    early_stop: str | None
    # --- Проверки через DC Telegram (система SubGenerator telegram_pro) ---
    dc_connect_ms: float | None = None
    dc_auth_ok: bool = False
    dc_id: int | None = None
    # --- Медиа-способность (загрузка langpack через MTProto) ---
    media_kbps: float | None = None
    media_bytes: int = 0
    media_state: str = "skipped"  # ok / timeout / slow / error / skipped / flood
    # --- Стабильность маршрута (система route.py) ---
    jitter_ms: float | None = None
    # --- Итоговый балл 0..100 ---
    telegram_score: float = 0.0


@dataclass(frozen=True)
class ProbeSettings:
    duration: float
    interval: float
    timeout: float
    max_latency_ms: float
    min_success_rate: float
    max_high_latency_ratio: float
    high_latency_streak: int
    unreachable_failures: int
    # DC-проверка через дата-центры Telegram (req_pq_multi ping + req_pq auth).
    dc_check_enabled: bool = True
    # Число tcp-ping'ов в серии (ee-секреты; латентность+стабильность).
    ping_probes: int = 6
    # Медиа-проверка: загрузка языкового пакета через MTProto (без логина).
    media_enabled: bool = True
    media_timeout: float = 10.0
    media_min_kbps: float = 128.0


@dataclass
class CollectorConfig:
    sources: list[str] = field(default_factory=lambda: list(DEFAULT_SOURCES))
    out_dir: Path = field(default_factory=lambda: Path(LIST_DIR_NAME))
    duration: float = 35.0
    interval: float = 3.0
    timeout: float = 8.0
    # 32 воркера (как в SubGenerator): probe_all идёт через asyncio.Semaphore,
    # DC-проверки — через выделенный ThreadPool той же ширины.
    workers: int = 32
    max_latency_ms: float = 300.0
    min_success_rate: float = 0.7
    max_high_latency_ratio: float = 0.6
    high_latency_streak: int = 3
    max_proxies: int = 0
    fetch_timeout: float = 15.0
    verbose: bool = True
    # Дедупликация между запусками: пропуск недавно отклонённых прокси.
    dead_cache_enabled: bool = True
    dead_cache_ttl_hours: float = DEFAULT_DEAD_CACHE_TTL_HOURS
    # Проверки через DC Telegram (система SubGenerator).
    dc_check_enabled: bool = True
    ping_probes: int = 6
    media_enabled: bool = True
    media_timeout: float = 10.0
    media_min_kbps: float = 128.0
    # Пробинг SOCKS5-прокси через DC Telegram (писать только рабочие).
    socks5_probe_enabled: bool = True
    socks5_workers: int = 32


@dataclass
class CollectorRunResult:
    config: CollectorConfig
    source_summaries: list[SourceSummary]
    proxies: list[ProxyRecord]
    socks5: list[Socks5Record]
    outcomes: list[ProbeOutcome]
    working: list[ProbeOutcome]
    rejected: list[ProbeOutcome]
    out_dir: Path
    all_txt_path: Path
    working_txt_path: Path
    rejected_txt_path: Path
    socks5_all_txt_path: Path
    report_json_path: Path
    dead_cache_skipped: int = 0
    socks5_probes: list = field(default_factory=list)
    socks5_working_txt_path: Path | None = None
    socks5_rejected_txt_path: Path | None = None


class Fetcher:
    def __init__(self, timeout: float) -> None:
        self.timeout = timeout
        self.retries = max(1, int(os.environ.get("MTPROXY_FETCH_RETRIES", "3") or 3))
        self.ssl_context = create_verified_ssl_context()
        self.insecure_ssl_context = create_insecure_ssl_context()
        self.allow_insecure_tls = os.environ.get("MTPROXY_ALLOW_INSECURE_TLS", "1").strip().lower() not in {"0", "false", "no", "off"}
        self.telegram_dns_override = telegram_web_dns_override_enabled()

    def fetch_text(self, url: str, referer: str | None = None) -> str:
        headers = dict(BROWSER_HEADERS)
        if referer:
            headers["Referer"] = referer
        request = Request(url, headers=headers)

        last_exc: Exception | None = None
        for attempt in range(1, self.retries + 1):
            try:
                return self._fetch_text_once(request)
            except Exception as exc:
                last_exc = exc
                if attempt >= self.retries or not _is_retryable_fetch_error(exc):
                    break
                time.sleep(min(2.0, 0.35 * attempt))
        exc = last_exc or RuntimeError("unknown fetch error")
        raise _fetch_runtime_error(url, exc) from exc

    def _fetch_text_once(self, request: Request) -> str:
        try:
            return self._fetch_text(request, self.ssl_context)
        except Exception as exc:
            if self.allow_insecure_tls and is_tls_verification_error(exc):
                try:
                    return self._fetch_text(request, self.insecure_ssl_context)
                except Exception as retry_exc:
                    exc = retry_exc
            raise exc

    def _fetch_text(self, request: Request, context) -> str:
        with telegram_web_dns_override(self.telegram_dns_override):
            response_context = urlopen(request, timeout=self.timeout, context=context)
        with response_context as response:
            payload = response.read()
            charset = response.headers.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")


def _is_retryable_fetch_error(exc: Exception) -> bool:
    if isinstance(exc, HTTPError):
        return int(getattr(exc, "code", 0) or 0) in {408, 425, 429, 500, 502, 503, 504}
    if isinstance(exc, (TimeoutError, URLError, OSError)):
        return True
    return False


def _fetch_runtime_error(url: str, exc: Exception) -> RuntimeError:
    if isinstance(exc, TimeoutError):
        return RuntimeError(f"{url} -> timed out")
    if isinstance(exc, HTTPError):
        return RuntimeError(f"{url} -> HTTP {exc.code}")
    if isinstance(exc, URLError):
        return RuntimeError(f"{url} -> {exc.reason}")
    if isinstance(exc, OSError):
        return RuntimeError(f"{url} -> {exc}")
    return RuntimeError(f"{url} -> {exc}")


def emit_event(event_sink: EventSink | None, event_name: str, **payload: Any) -> None:
    if event_sink is not None:
        event_sink(event_name, payload)


def log(
    message: str,
    *,
    verbose_only: bool = False,
    verbose: bool = True,
    sink: LogSink | None = None,
) -> None:
    if verbose_only and not verbose:
        return
    if sink is not None:
        sink(message)
    else:
        print(message)


def percent(part: int, whole: int) -> float:
    if whole <= 0:
        return 0.0
    return part / whole


def percentile(values: list[float], ratio: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, round((len(ordered) - 1) * ratio)))
    return ordered[index]


def normalize_host(host: str) -> str | None:
    host = host.strip().rstrip(".").lower()
    if not host or "${" in host or "{{" in host:
        return None
    if not HOST_RE.fullmatch(host):
        return None
    return host


def _decode_secret_to_hex(raw_secret: str) -> str | None:
    if SECRET_RE.fullmatch(raw_secret) and len(raw_secret) % 2 == 0:
        return raw_secret.lower()
    if not SECRET_B64_RE.fullmatch(raw_secret):
        return None
    try:
        padded = raw_secret + ("=" * ((4 - len(raw_secret) % 4) % 4))
        decoded = base64.urlsafe_b64decode(padded)
    except Exception:
        return None
    hex_secret = decoded.hex()
    if SECRET_RE.fullmatch(hex_secret) and len(hex_secret) % 2 == 0:
        return hex_secret
    return None


def normalize_secret(secret: str) -> str | None:
    secret = "".join(str(secret).strip().split())
    if not secret or "${" in secret or "{{" in secret:
        return None
    return _decode_secret_to_hex(secret)


def normalize_auth_value(value: str | None) -> str:
    if value is None:
        return ""
    return value.strip()


def make_proxy(host: str, port: Any, secret: str, source_url: str, found_in: str) -> ProxyRecord | None:
    host_value = normalize_host(host)
    secret_value = normalize_secret(secret)
    try:
        port_value = int(str(port).strip())
    except ValueError:
        return None

    if not host_value or not secret_value or not (1 <= port_value <= 65535):
        return None

    return ProxyRecord(
        host=host_value,
        port=port_value,
        secret=secret_value,
        sources={source_url},
        discovered_from={found_in},
    )


def make_socks5(
    host: str,
    port: Any,
    username: str | None,
    password: str | None,
    source_url: str,
    found_in: str,
) -> Socks5Record | None:
    host_value = normalize_host(host)
    try:
        port_value = int(str(port).strip())
    except ValueError:
        return None

    if not host_value or not (1 <= port_value <= 65535):
        return None

    return Socks5Record(
        host=host_value,
        port=port_value,
        username=normalize_auth_value(username),
        password=normalize_auth_value(password),
        sources={source_url},
        discovered_from={found_in},
    )


def parse_proxy_link(link: str, source_url: str, found_in: str) -> ProxyRecord | None:
    raw_link = html.unescape(link).replace("&#038;", "&")
    parsed = urlsplit(raw_link)
    query = parse_qs(parsed.query, keep_blank_values=True)
    host = query.get("server", [None])[0]
    port = query.get("port", [None])[0]
    secret = query.get("secret", [None])[0]
    if not host or not port or not secret:
        return None
    return make_proxy(host, port, secret, source_url, found_in)


def parse_socks5_link(link: str, source_url: str, found_in: str) -> Socks5Record | None:
    raw_link = html.unescape(link).replace("&#038;", "&")
    parsed = urlsplit(raw_link)
    if parsed.scheme.lower().startswith("socks5"):
        host = parsed.hostname
        port = parsed.port
        username = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
        if host is None or port is None:
            return None
        return make_socks5(host, port, username, password, source_url, found_in)

    query = parse_qs(parsed.query, keep_blank_values=True)
    host = query.get("server", [None])[0]
    port = query.get("port", [None])[0]
    username = query.get("user", query.get("username", query.get("login", [""])))[0]
    password = query.get("pass", query.get("password", [""]))[0]
    if not host or not port:
        return None
    return make_socks5(host, port, username, password, source_url, found_in)


def parse_json_proxies(payload: Any, source_url: str, found_in: str) -> list[ProxyRecord]:
    results: list[ProxyRecord] = []

    if isinstance(payload, dict):
        candidates = []
        for key in ("proxies", "data", "items", "result"):
            value = payload.get(key)
            if isinstance(value, list):
                candidates.extend(value)
        if not candidates:
            candidates.append(payload)
    elif isinstance(payload, list):
        candidates = payload
    else:
        return results

    for item in candidates:
        if not isinstance(item, dict):
            continue
        host = item.get("host") or item.get("server") or item.get("ip")
        port = item.get("port")
        secret = item.get("secret")
        if host is None or port is None or secret is None:
            continue
        proxy = make_proxy(str(host), port, str(secret), source_url, found_in)
        if proxy:
            results.append(proxy)
    return results


def parse_simple_proxy_triplet(line: str, source_url: str, found_in: str) -> ProxyRecord | None:
    match = SIMPLE_PROXY_RE.search(str(line or ""))
    if match is None:
        return None
    return make_proxy(
        match.group("host"),
        match.group("port"),
        match.group("secret"),
        source_url,
        found_in,
    )


def parse_json_socks5(payload: Any, source_url: str, found_in: str) -> list[Socks5Record]:
    results: list[Socks5Record] = []

    if isinstance(payload, dict):
        candidates = []
        for key in ("proxies", "data", "items", "result"):
            value = payload.get(key)
            if isinstance(value, list):
                candidates.extend(value)
        if not candidates:
            candidates.append(payload)
    elif isinstance(payload, list):
        candidates = payload
    else:
        return results

    for item in candidates:
        if not isinstance(item, dict):
            continue
        host = item.get("host") or item.get("server") or item.get("ip")
        port = item.get("port")
        protocol = str(item.get("type") or item.get("protocol") or item.get("scheme") or "").lower()
        username = item.get("user") or item.get("username") or item.get("login") or ""
        password = item.get("pass") or item.get("password") or ""
        if host is None or port is None:
            continue
        if "socks" not in protocol and not (username or password):
            continue
        proxy = make_socks5(str(host), port, str(username), str(password), source_url, found_in)
        if proxy is not None:
            results.append(proxy)
    return results


def extract_scripts(text: str, base_url: str) -> set[str]:
    urls: set[str] = set()
    for match in SCRIPT_SRC_RE.finditer(text):
        script_url = urljoin(base_url, html.unescape(match.group(1)))
        split = urlsplit(script_url)
        if split.scheme in {"http", "https"}:
            urls.add(script_url)
    return urls


def scan_text(text: str, source_url: str, current_url: str) -> ScanArtifacts:
    normalized = html.unescape(text).replace("\\/", "/").replace("&#038;", "&")
    artifacts = ScanArtifacts()

    for match in PROXY_LINK_RE.finditer(normalized):
        proxy = parse_proxy_link(match.group(0), source_url, current_url)
        if proxy:
            artifacts.proxies.append(proxy)

    for match in SOCKS_LINK_RE.finditer(normalized):
        proxy = parse_socks5_link(match.group(0), source_url, current_url)
        if proxy:
            artifacts.socks5.append(proxy)

    for match in PROXY_OBJECT_RE.finditer(normalized):
        proxy = make_proxy(
            match.group("host"),
            match.group("port"),
            match.group("secret"),
            source_url,
            current_url,
        )
        if proxy:
            artifacts.proxies.append(proxy)

    for match in SIMPLE_PROXY_RE.finditer(normalized):
        proxy = make_proxy(
            match.group("host"),
            match.group("port"),
            match.group("secret"),
            source_url,
            current_url,
        )
        if proxy:
            artifacts.proxies.append(proxy)

    for match in SERVER_PORT_SECRET_RE.finditer(normalized):
        proxy = make_proxy(
            match.group("host"),
            match.group("port"),
            match.group("secret"),
            source_url,
            current_url,
        )
        if proxy:
            artifacts.proxies.append(proxy)

    # Извлекаем IP:PORT как SOCKS5 (без авторизации), исключая уже использованные как MTProto
    ip_port_re = re.compile(r"\b(?P<host>(?:\d{1,3}\.){3}\d{1,3}):(?P<port>\d{1,5})\b")
    existing_mtproto_ips = {p.host for p in artifacts.proxies}
    existing_socks5_keys_set = {p.key for p in artifacts.socks5}
    for match in ip_port_re.finditer(normalized):
        host = match.group("host")
        port_str = match.group("port")
        try:
            port = int(port_str)
        except ValueError:
            continue
        if not (1 <= port <= 65535):
            continue
        if host in existing_mtproto_ips:
            continue
        proxy = make_socks5(host, port_str, None, None, source_url, current_url)
        if proxy is not None and proxy.key not in existing_socks5_keys_set:
            artifacts.socks5.append(proxy)
            existing_socks5_keys_set.add(proxy.key)

    for match in CONFIG_URL_RE.finditer(normalized):
        artifacts.data_urls.add(urljoin(current_url, match.group(1)))

    for match in JSON_URL_RE.finditer(normalized):
        artifacts.data_urls.add(match.group(0))

    artifacts.script_urls = extract_scripts(normalized, current_url)
    for match in ATOB_RE.finditer(normalized):
        payload = match.group("payload")
        try:
            padded = payload + ("=" * ((4 - len(payload) % 4) % 4))
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if not decoded:
            continue
        nested = scan_text(decoded, source_url, current_url)
        artifacts.proxies.extend(nested.proxies)
        artifacts.socks5.extend(nested.socks5)
        artifacts.data_urls.update(nested.data_urls)
        artifacts.script_urls.update(nested.script_urls)
    return artifacts


def merge_proxy(registry: dict[tuple[str, int, str], ProxyRecord], proxy: ProxyRecord) -> bool:
    existing = registry.get(proxy.key)
    if existing is None:
        registry[proxy.key] = proxy
        return True
    existing.sources.update(proxy.sources)
    existing.discovered_from.update(proxy.discovered_from)
    return False


def merge_socks5(registry: dict[tuple[str, int, str, str], Socks5Record], proxy: Socks5Record) -> bool:
    existing = registry.get(proxy.key)
    if existing is None:
        registry[proxy.key] = proxy
        return True
    existing.sources.update(proxy.sources)
    existing.discovered_from.update(proxy.discovered_from)
    return False


def record_proxy(
    summary: SourceSummary,
    registry: dict[tuple[str, int, str], ProxyRecord],
    proxy: ProxyRecord,
) -> None:
    summary.mtproxy_found += 1
    if merge_proxy(registry, proxy):
        summary.mtproxy_new += 1
    else:
        summary.mtproxy_duplicate += 1


def record_socks5(
    summary: SourceSummary,
    registry: dict[tuple[str, int, str, str], Socks5Record],
    proxy: Socks5Record,
) -> None:
    summary.socks5_found += 1
    if merge_socks5(registry, proxy):
        summary.socks5_new += 1
    else:
        summary.socks5_duplicate += 1


def fetch_data_url(
    data_url: str,
    source_url: str,
    fetcher: Fetcher,
    registry: dict[tuple[str, int, str], ProxyRecord],
    socks5_registry: dict[tuple[str, int, str, str], Socks5Record],
    summary: SourceSummary,
    visited_data_urls: set[str],
    *,
    verbose: bool,
    log_sink: LogSink | None,
) -> None:
    if data_url in visited_data_urls:
        return
    visited_data_urls.add(data_url)
    summary.fetched_urls.append(data_url)

    try:
        payload = fetcher.fetch_text(data_url, referer=source_url)
    except RuntimeError as exc:
        summary.errors.append(str(exc))
        log(
            f"[source] data fetch failed: {exc}",
            verbose_only=True,
            verbose=verbose,
            sink=log_sink,
        )
        return

    try:
        parsed_json = json.loads(payload)
    except json.JSONDecodeError:
        parsed_json = None

    if parsed_json is not None:
        for proxy in parse_json_proxies(parsed_json, source_url, data_url):
            record_proxy(summary, registry, proxy)
        for proxy in parse_json_socks5(parsed_json, source_url, data_url):
            record_socks5(summary, socks5_registry, proxy)
        return

    artifacts = scan_text(payload, source_url, data_url)
    summary.script_urls_found += len(artifacts.script_urls)
    summary.data_urls_found += len(artifacts.data_urls)
    for proxy in artifacts.proxies:
        record_proxy(summary, registry, proxy)
    for proxy in artifacts.socks5:
        record_socks5(summary, socks5_registry, proxy)


def scrape_source(
    source_url: str,
    fetcher: Fetcher,
    registry: dict[tuple[str, int, str], ProxyRecord],
    socks5_registry: dict[tuple[str, int, str, str], Socks5Record],
    visited_data_urls: set[str],
    *,
    verbose: bool,
    log_sink: LogSink | None,
) -> SourceSummary:
    summary = SourceSummary(source_url=source_url)
    summary.fetched_urls.append(source_url)

    try:
        html_text = fetcher.fetch_text(source_url, referer=source_url)
    except RuntimeError as exc:
        summary.errors.append(str(exc))
        return summary

    # Если источник — JSON API (например, cyb-portal /api/mtproxy), парсим
    # структурированные записи напрямую, без regex-сканирования HTML.
    try:
        parsed_json = json.loads(html_text)
    except json.JSONDecodeError:
        parsed_json = None
    if parsed_json is not None:
        for proxy in parse_json_proxies(parsed_json, source_url, source_url):
            record_proxy(summary, registry, proxy)
        for record in parse_json_socks5(parsed_json, source_url, source_url):
            record_socks5(summary, socks5_registry, record)
        return summary

    artifacts = scan_text(html_text, source_url, source_url)
    summary.script_urls_found += len(artifacts.script_urls)
    summary.data_urls_found += len(artifacts.data_urls)
    for proxy in artifacts.proxies:
        record_proxy(summary, registry, proxy)
    for proxy in artifacts.socks5:
        record_socks5(summary, socks5_registry, proxy)

    data_urls = set(artifacts.data_urls)
    source_host = urlsplit(source_url).netloc
    for script_url in sorted(artifacts.script_urls):
        if urlsplit(script_url).netloc != source_host:
            continue
        if script_url in summary.fetched_urls:
            continue
        summary.fetched_urls.append(script_url)
        try:
            script_text = fetcher.fetch_text(script_url, referer=source_url)
        except RuntimeError as exc:
            summary.errors.append(str(exc))
            continue

        script_artifacts = scan_text(script_text, source_url, script_url)
        summary.script_urls_found += len(script_artifacts.script_urls)
        summary.data_urls_found += len(script_artifacts.data_urls)
        for proxy in script_artifacts.proxies:
            record_proxy(summary, registry, proxy)
        for proxy in script_artifacts.socks5:
            record_socks5(summary, socks5_registry, proxy)
        data_urls.update(script_artifacts.data_urls)

    for data_url in sorted(data_urls):
        fetch_data_url(
            data_url=data_url,
            source_url=source_url,
            fetcher=fetcher,
            registry=registry,
            socks5_registry=socks5_registry,
            summary=summary,
            visited_data_urls=visited_data_urls,
            verbose=verbose,
            log_sink=log_sink,
        )

    return summary


def is_mtproxytg_mirror_group(source_url: str) -> bool:
    return str(source_url or "").strip().lower() in {
        MTPROXYTG_MIRROR_GROUP,
        "mtproxytg",
        "mtproxytg-mirrors",
        "mtproxytg mirrors",
    }


def _cyb_portal_host_path(candidate: str) -> str:
    """Нормализует URL к виду 'host/path' (без схемы и www)."""
    value = str(candidate or "").strip().lower().rstrip("/")
    for scheme in ("https://", "http://"):
        if value.startswith(scheme):
            value = value[len(scheme):]
            break
    if value.startswith("www."):
        value = value[len("www."):]
    return value


def is_cyb_portal_source(source_url: str) -> bool:
    """Распознает источник cyb-portal (страница /mtproxy или прямой API-URL)."""
    host_path = _cyb_portal_host_path(source_url)
    if host_path == _cyb_portal_host_path(CYB_PORTAL_SOURCE_URL):
        return True
    return host_path.startswith(_cyb_portal_host_path(CYB_PORTAL_API_URL))


def scrape_cyb_portal(
    fetcher: Fetcher,
    registry: dict[tuple[str, int, str], ProxyRecord],
    socks5_registry: dict[tuple[str, int, str, str], Socks5Record],
    *,
    verbose: bool,
    log_sink: LogSink | None,
) -> SourceSummary:
    """Стягивает все 3 списка cyb-portal.com: MTProto, FakeTLS и SOCKS5.

    Источник оформлен одним псевдо-URL (https://cyb-portal.com/mtproxy) и
    разворачивается в три запроса к публичному JSON API:
    /api/mtproxy?type=mtproto, ?type=fakettls и ?type=socks5.
    MTProto/FakeTLS записи попадают в общий реестр MTProto (проверка + списки),
    SOCKS5 — в socks5-реестр (экспорт в list/socks5_list.txt).
    """
    summary = SourceSummary(source_url=CYB_PORTAL_SOURCE_URL)
    for api_type in CYB_PORTAL_API_TYPES:
        api_url = f"{CYB_PORTAL_API_URL}?type={api_type}"
        summary.fetched_urls.append(api_url)
        try:
            payload = fetcher.fetch_text(api_url, referer=CYB_PORTAL_SOURCE_URL)
        except RuntimeError as exc:
            summary.errors.append(str(exc))
            log(
                f"[source] cyb-portal {api_type} fetch failed: {exc}",
                verbose_only=True,
                verbose=verbose,
                sink=log_sink,
            )
            continue
        try:
            parsed_json = json.loads(payload)
        except json.JSONDecodeError:
            summary.errors.append(f"{api_url} -> invalid JSON")
            log(
                f"[source] cyb-portal {api_type}: response is not JSON",
                verbose_only=True,
                verbose=verbose,
                sink=log_sink,
            )
            continue
        proxies = parse_json_proxies(parsed_json, CYB_PORTAL_SOURCE_URL, api_url)
        for proxy in proxies:
            proxy.sources.add(f"cyb-portal:{api_type}")
            record_proxy(summary, registry, proxy)
        socks5 = parse_json_socks5(parsed_json, CYB_PORTAL_SOURCE_URL, api_url)
        for record in socks5:
            record.sources.add(f"cyb-portal:{api_type}")
            record_socks5(summary, socks5_registry, record)
        log(
            f"[source] cyb-portal {api_type}: mtproto={len(proxies)} socks5={len(socks5)}",
            verbose_only=True,
            verbose=verbose,
            sink=log_sink,
        )
    return summary


def scrape_mtproxytg_mirrors(
    fetcher: Fetcher,
    registry: dict[tuple[str, int, str], ProxyRecord],
    socks5_registry: dict[tuple[str, int, str, str], Socks5Record],
    visited_data_urls: set[str],
    *,
    verbose: bool,
    log_sink: LogSink | None,
) -> SourceSummary:
    group_summary = SourceSummary(source_url=MTPROXYTG_MIRROR_GROUP)
    for mirror_url in MTPROXYTG_MIRRORS:
        mirror_summary = scrape_source(
            source_url=mirror_url,
            fetcher=fetcher,
            registry=registry,
            socks5_registry=socks5_registry,
            visited_data_urls=visited_data_urls,
            verbose=verbose,
            log_sink=log_sink,
        )
        group_summary.fetched_urls.extend(mirror_summary.fetched_urls)
        group_summary.errors.extend(f"{mirror_url}: {error}" for error in mirror_summary.errors)
        group_summary.mtproxy_found += mirror_summary.mtproxy_found
        group_summary.mtproxy_new += mirror_summary.mtproxy_new
        group_summary.mtproxy_duplicate += mirror_summary.mtproxy_duplicate
        group_summary.socks5_found += mirror_summary.socks5_found
        group_summary.socks5_new += mirror_summary.socks5_new
        group_summary.socks5_duplicate += mirror_summary.socks5_duplicate
        group_summary.script_urls_found += mirror_summary.script_urls_found
        group_summary.data_urls_found += mirror_summary.data_urls_found
        if mirror_summary.mtproxy_found > 0 or mirror_summary.socks5_found > 0:
            log(
                f"[source] mtproxytg mirror selected: {mirror_url}",
                verbose=verbose,
                sink=log_sink,
            )
            break
    return group_summary


def create_probe_client(proxy: ProxyRecord, timeout: float) -> TelegramClient:
    connection = ConnectionTcpMTProxyRandomizedIntermediate
    proxy_tuple = (proxy.host, proxy.port, proxy.secret)

    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message="proxy argument will be ignored because python-socks is not installed",
            category=UserWarning,
        )
        return TelegramClient(
            MemorySession(),
            PROBE_API_ID,
            PROBE_API_HASH,
            connection=connection,
            proxy=proxy_tuple,
            timeout=max(1, int(timeout)),
            connection_retries=0,
            request_retries=0,
            auto_reconnect=False,
            receive_updates=False,
        )


async def perform_mtproto_request(
    client: TelegramClient,
    request: object,
    timeout: float,
) -> float | None:
    try:
        started_at = time.perf_counter()
        await asyncio.wait_for(client(request), timeout=timeout)
        return (time.perf_counter() - started_at) * 1000.0
    except Exception:
        return None


async def disconnect_probe_client(client: TelegramClient, timeout: float) -> None:
    try:
        await asyncio.wait_for(client.disconnect(), timeout=timeout)
    except Exception:
        return
    background_tasks = [
        task
        for task in (
            getattr(client, "_updates_handle", None),
            getattr(client, "_keepalive_handle", None),
        )
        if task is not None
    ]
    if background_tasks:
        with contextlib.suppress(Exception):
            await asyncio.wait(background_tasks, timeout=timeout)
    disconnected = getattr(client, "disconnected", None)
    if disconnected is not None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(disconnected, timeout=timeout)


def classify_probe(
    proxy: ProxyRecord,
    latencies_ms: list[float],
    attempts: int,
    failures: int,
    max_consecutive_failures: int,
    max_consecutive_high_latency: int,
    settings: ProbeSettings,
    elapsed_seconds: float,
    early_stop: str | None,
    *,
    dc_result: DcCheckResult | None = None,
    jitter_ms: float | None = None,
    media_kbps: float | None = None,
    media_bytes: int = 0,
    media_state: str = "skipped",
) -> ProbeOutcome:
    """Классифицировать результат проверки прокси.

    Гейты (в порядке приоритета):
    1. DC Telegram: connect + req_pq-auth обязательны (система telegram_pro) —
       иначе причины dc_unreachable / mtproto_auth_failed.
    2. Латентность/стабильность серии запросов (как раньше).
    3. Медиа: таймаут загрузки или скорость ниже порога — slow_media.
    """
    successes = len(latencies_ms)
    high_latency_count = sum(value > settings.max_latency_ms for value in latencies_ms)
    success_rate = percent(successes, attempts)
    high_latency_ratio = percent(high_latency_count, successes)
    avg_latency_ms = statistics.mean(latencies_ms) if latencies_ms else None
    p95_latency_ms = percentile(latencies_ms, 0.95)
    min_latency_ms = min(latencies_ms) if latencies_ms else None
    max_latency_ms = max(latencies_ms) if latencies_ms else None

    accepted = True
    reason = "ok"
    if dc_result is not None and settings.dc_check_enabled:
        if not dc_result.connect_ok:
            accepted = False
            reason = "dc_unreachable"
        elif not dc_result.auth_ok:
            accepted = False
            reason = "mtproto_auth_failed"
    if accepted:
        if successes == 0:
            accepted = False
            reason = "unreachable"
        elif success_rate < settings.min_success_rate:
            accepted = False
            reason = "unstable"
        elif (
            avg_latency_ms is not None
            and (
                avg_latency_ms > settings.max_latency_ms
                or max_consecutive_high_latency >= settings.high_latency_streak
                or high_latency_ratio >= settings.max_high_latency_ratio
            )
        ):
            reason = "slow"
    # Count a completed Telegram media response once. Small replies alone
    # do not identify the cause (in particular, they do not prove DPI).
    if accepted and settings.media_enabled and media_state == "ok" and media_bytes < 32 * 1024:
        accepted = False
        reason = "payload_short"
    if accepted and settings.media_enabled and media_state == "timeout":
        # Медиа-контент (685 КБ языкового пакета) не скачался за бюджет —
        # прокси не справится с загрузкой фото/видео.
        accepted = False
        reason = "slow_media"
    if accepted and media_kbps is not None and media_kbps < settings.media_min_kbps:
        accepted = False
        reason = "slow_media"

    telegram_score = _proxy_quality_score(
        kind=parse_mtproxy_secret(proxy.secret)[0],
        dc_result=dc_result,
        media_kbps=media_kbps,
        media_state=media_state,
        avg_latency_ms=avg_latency_ms,
        dc_check_enabled=settings.dc_check_enabled,
    )

    return ProbeOutcome(
        proxy=proxy,
        attempts=attempts,
        successes=successes,
        failures=failures,
        success_rate=success_rate,
        avg_latency_ms=avg_latency_ms,
        p95_latency_ms=p95_latency_ms,
        min_latency_ms=min_latency_ms,
        max_latency_ms=max_latency_ms,
        high_latency_ratio=high_latency_ratio,
        max_consecutive_failures=max_consecutive_failures,
        max_consecutive_high_latency=max_consecutive_high_latency,
        accepted=accepted,
        reason=reason,
        elapsed_seconds=elapsed_seconds,
        early_stop=early_stop,
        dc_connect_ms=dc_result.connect_ms if dc_result is not None else None,
        dc_auth_ok=bool(dc_result.auth_ok) if dc_result is not None else False,
        dc_id=dc_result.dc_id if dc_result is not None else None,
        media_kbps=media_kbps,
        media_bytes=media_bytes,
        media_state=media_state,
        jitter_ms=jitter_ms,
        telegram_score=telegram_score,
    )


def _proxy_quality_score(
    *,
    kind: str,
    dc_result: DcCheckResult | None,
    media_kbps: float | None,
    media_state: str,
    avg_latency_ms: float | None,
    dc_check_enabled: bool,
) -> float:
    """Балл прокси 0..100 (веса как в telegram_score SubGenerator).

    - connect (0.30) и auth (0.30) — проверки через DC Telegram;
    - медиа-компонент (0.40):
      * plain/dd — скорость загрузки языкового пакета (1 МБ/с = максимум);
      * ee — нормированное качество пинга (150 мс = 1.0, 1500 мс = 0);
      * если медиа недоступна (ошибка/flood) — компонент считается по пингу,
        чтобы ee-прокси не штрафовались за отсутствие API-медиа.
    """
    connect = dc_result.connect_ok if dc_result is not None else True
    auth = dc_result.auth_ok if dc_result is not None else True
    if not dc_check_enabled:
        connect = auth = True
    if not (connect and auth):
        # Прокси, не прошедший DC-проверку, не может быть «частично хорошим»:
        # score 0 — как в SubGenerator (connect + auth обязательны).
        return 0.0
    score = (0.30 if connect else 0.0) + (0.30 if auth else 0.0)

    if media_kbps is not None and media_state == "ok":
        quality = min(1.0, max(0.0, float(media_kbps) / 1024.0))
    else:
        if avg_latency_ms is None:
            quality = 0.3
        else:
            quality = min(1.0, max(0.0, (1500.0 - float(avg_latency_ms)) / 1350.0))
    score += 0.40 * quality
    return round(score * 100.0, 1)


async def _langpack_media_kbps(
    client: TelegramClient,
    timeout: float,
) -> tuple[float | None, int, str]:
    """Медиа-проверка: загрузка языкового пакета через MTProto (без логина).

    langpack.getLangPack доступен без авторизации (клиенты используют его
    для локализации экрана входа) и тянет ~700 КБ реальных данных — это
    честный замер способности прокси к загрузке медиа.

    Возвращает (kbps, размер_байт, состояние). Состояния:
    ok / timeout (медленно) / flood (сервер просит подождать) / error.
    """
    from telethon import errors as telethon_errors

    try:
        started_at = time.perf_counter()
        result = await asyncio.wait_for(
            client(functions.langpack.GetLangPackRequest(lang_pack="android", lang_code="en")),
            timeout=timeout,
        )
        elapsed = max(0.001, time.perf_counter() - started_at)
    except asyncio.TimeoutError:
        return None, 0, "timeout"
    except telethon_errors.FloodWaitError:
        return None, 0, "flood"
    except Exception:
        return None, 0, "error"

    strings = getattr(result, "strings", None) or []
    size = 64
    for item in strings:
        size += 12 + len(str(getattr(item, "key", "")).encode()) + 1
        value = getattr(item, "value", None)
        if value is not None:
            size += len(str(value).encode()) + 1
        for attr in ("zero_value", "one_value", "two_value", "few_value", "many_value", "other_value"):
            plural = getattr(item, attr, None)
            if plural is not None:
                size += len(str(plural).encode()) + 1
    kbps = (size / 1024.0) / elapsed
    return round(kbps, 1), size, "ok"


async def probe_proxy(
    proxy: ProxyRecord,
    settings: ProbeSettings,
    *,
    cancel_event: threading.Event | None = None,
    executor=None,
) -> ProbeOutcome:
    """Проверка одного MTProto-прокси (plain/dd/ee).

    Этап 1 — DC-проверка через дата-центры Telegram (система telegram_pro
    из SubGenerator): tcp-ping req_pq_multi до DC + транспортный обмен
    req_pq -> resPQ. Работает для ВСЕХ типов секретов: ee (FakeTLS) — через
    собственный туннель (telethon ee не умеет), plain/dd — через
    obfuscated2. Мёртвый прокси отсеивается здесь за секунды — без
    35-секундного цикла telethon.

    Этап 2а (ee) — серия tcp-ping'ов req_pq_multi через туннель: латентность,
    джиттер и потери (система route.py). Заменяет telethon-цикл.

    Этап 2б (plain/dd) — telethon-цикл GetConfig/GetNearestDc как раньше:
    латентность и стабильность на прикладном уровне.

    Этап 3 (plain/dd) — медиа-проверка: загрузка ~700 КБ языкового пакета
    через MTProto без логина; реальная скорость загрузки контента.
    """
    started_at = time.perf_counter()
    loop = asyncio.get_running_loop()

    dc_result: DcCheckResult | None = None
    if settings.dc_check_enabled:
        dc_result = await loop.run_in_executor(
            executor,
            lambda: mtproxy_dc_check(proxy.host, proxy.port, proxy.secret, timeout=settings.timeout),
        )
        _raise_if_cancelled(cancel_event)
        if not dc_result.connect_ok:
            # Прокси мёртв: ни один DC не ответил на tcp-ping. Быстрый отсев.
            return classify_probe(
                proxy=proxy,
                latencies_ms=[],
                attempts=1,
                failures=1,
                max_consecutive_failures=1,
                max_consecutive_high_latency=0,
                settings=settings,
                elapsed_seconds=time.perf_counter() - started_at,
                early_stop="dc_unreachable",
                dc_result=dc_result,
            )

    secret_kind = parse_mtproxy_secret(proxy.secret)[0]

    if secret_kind == "ee":
        # FakeTLS-прокси: telethon не умеет ee-секреты — вся проверка через
        # собственный туннель (серия req_pq_multi ping до выбранного DC).
        dc_id = dc_result.dc_id if dc_result and dc_result.dc_id else 2
        rtts, lost = await loop.run_in_executor(
            executor,
            lambda: mtproxy_ping_series(
                proxy.host,
                proxy.port,
                proxy.secret,
                dc_id,
                probes=settings.ping_probes,
                timeout=settings.timeout,
            ),
        )
        _raise_if_cancelled(cancel_event)
        metrics = route_metrics(rtts, lost, settings.ping_probes)
        consecutive_high = 0
        max_consecutive_high_latency = 0
        for value in rtts:
            if value > settings.max_latency_ms:
                consecutive_high += 1
                max_consecutive_high_latency = max(max_consecutive_high_latency, consecutive_high)
            else:
                consecutive_high = 0
        return classify_probe(
            proxy=proxy,
            latencies_ms=rtts,
            attempts=settings.ping_probes,
            failures=lost,
            max_consecutive_failures=lost,
            max_consecutive_high_latency=max_consecutive_high_latency,
            settings=settings,
            elapsed_seconds=time.perf_counter() - started_at,
            early_stop="unreachable" if not rtts and lost >= settings.unreachable_failures else None,
            dc_result=dc_result,
            jitter_ms=metrics.jitter,
        )

    deadline = started_at + settings.duration
    attempts = 0
    failures = 0
    latencies_ms: list[float] = []
    consecutive_failures = 0
    max_consecutive_failures = 0
    consecutive_high_latency = 0
    max_consecutive_high_latency = 0
    early_stop: str | None = None
    request_index = 0
    client: TelegramClient | None = None
    requests = [functions.help.GetConfigRequest(), functions.help.GetNearestDcRequest()]

    try:
        while True:
            _raise_if_cancelled(cancel_event)
            if client is None or not client.is_connected():
                try:
                    client = create_probe_client(proxy, timeout=settings.timeout)
                    await asyncio.wait_for(client.connect(), timeout=settings.timeout)
                except Exception:
                    if client is not None:
                        with contextlib.suppress(Exception):
                            await disconnect_probe_client(client, settings.timeout)
                    failures += 1
                    attempts += 1
                    consecutive_failures += 1
                    max_consecutive_failures = max(max_consecutive_failures, consecutive_failures)
                    consecutive_high_latency = 0
                    client = None
                    if not latencies_ms and consecutive_failures >= settings.unreachable_failures:
                        early_stop = "unreachable"
                        break
                    now = time.perf_counter()
                    if now >= deadline:
                        break
                    sleep_for = min(settings.interval, max(0.0, deadline - now))
                    if sleep_for > 0:
                        _raise_if_cancelled(cancel_event)
                        await asyncio.sleep(sleep_for)
                    continue

            request = requests[request_index % len(requests)]
            request_index += 1
            latency_ms = await perform_mtproto_request(client, request, settings.timeout)
            _raise_if_cancelled(cancel_event)
            attempts += 1

            if latency_ms is None:
                failures += 1
                consecutive_failures += 1
                max_consecutive_failures = max(max_consecutive_failures, consecutive_failures)
                consecutive_high_latency = 0
                try:
                    await disconnect_probe_client(client, settings.timeout)
                except Exception:
                    pass
                client = None
            else:
                latencies_ms.append(latency_ms)
                consecutive_failures = 0
                if latency_ms > settings.max_latency_ms:
                    consecutive_high_latency += 1
                    max_consecutive_high_latency = max(
                        max_consecutive_high_latency,
                        consecutive_high_latency,
                    )
                else:
                    consecutive_high_latency = 0

            now = time.perf_counter()
            if now >= deadline:
                break
            sleep_for = min(settings.interval, max(0.0, deadline - now))
            if sleep_for > 0:
                _raise_if_cancelled(cancel_event)
                await asyncio.sleep(sleep_for)
    finally:
        # Этап 3 (plain/dd): медиа-проверка на живом клиенте — до disconnect.
        media_kbps: float | None = None
        media_bytes = 0
        media_state = "skipped"
        if settings.media_enabled and client is not None and client.is_connected():
            media_kbps, media_bytes, media_state = await _langpack_media_kbps(
                client, settings.media_timeout
            )
        if client is not None:
            try:
                await disconnect_probe_client(client, settings.timeout)
            except Exception:
                pass

    elapsed_seconds = time.perf_counter() - started_at
    jitter_ms: float | None = None
    if len(latencies_ms) > 1:
        diffs = [abs(b - a) for a, b in zip(latencies_ms, latencies_ms[1:])]
        jitter_ms = sum(diffs) / len(diffs)
    return classify_probe(
        proxy=proxy,
        latencies_ms=latencies_ms,
        attempts=attempts,
        failures=failures,
        max_consecutive_failures=max_consecutive_failures,
        max_consecutive_high_latency=max_consecutive_high_latency,
        settings=settings,
        elapsed_seconds=elapsed_seconds,
        early_stop=early_stop,
        dc_result=dc_result,
        jitter_ms=jitter_ms,
        media_kbps=media_kbps,
        media_bytes=media_bytes,
        media_state=media_state,
    )


async def probe_all(
    proxies: list[ProxyRecord],
    settings: ProbeSettings,
    concurrency: int,
    *,
    verbose: bool,
    log_sink: LogSink | None,
    event_sink: EventSink | None,
    cancel_event: threading.Event | None = None,
) -> list[ProbeOutcome]:
    semaphore = asyncio.Semaphore(concurrency)
    progress_lock = asyncio.Lock()
    results: list[ProbeOutcome] = []
    completed = 0
    total = len(proxies)

    # Выделенный пул потоков для блокирующих туннельных проверок (DC-ping,
    # серии через FakeTLS/obfuscated2): не упирается в дефолтный executor
    # цикла событий и даёт полную параллельность на уровне concurrency.
    from concurrent.futures import ThreadPoolExecutor

    dc_executor = ThreadPoolExecutor(
        max_workers=max(4, int(concurrency)),
        thread_name_prefix="dc-check",
    )

    async def runner(proxy: ProxyRecord) -> None:
        nonlocal completed
        _raise_if_cancelled(cancel_event)
        async with semaphore:
            _raise_if_cancelled(cancel_event)
            outcome = await probe_proxy(
                proxy, settings, cancel_event=cancel_event, executor=dc_executor
            )
            results.append(outcome)

            if verbose:
                avg = (
                    f"{outcome.avg_latency_ms:.1f} ms"
                    if outcome.avg_latency_ms is not None
                    else "n/a"
                )
                media = (
                    f" media={outcome.media_kbps:.0f}KB/s"
                    if outcome.media_kbps is not None
                    else ""
                )
                dc = f" dc={outcome.dc_connect_ms:.0f}ms" if outcome.dc_connect_ms is not None else ""
                score = f" score={outcome.telegram_score}"
                log(
                    f"[probe] {proxy.host}:{proxy.port} -> {outcome.reason} "
                    f"(ok={outcome.successes}/{outcome.attempts}, avg={avg}{dc}{media}{score})",
                    verbose_only=True,
                    verbose=verbose,
                    sink=log_sink,
                )

            async with progress_lock:
                completed += 1
                completed_now = completed

            emit_event(
                event_sink,
                "probe_result",
                outcome=outcome,
                completed=completed_now,
                total=total,
            )

    try:
        _raise_if_cancelled(cancel_event)
        await asyncio.gather(*(runner(proxy) for proxy in proxies))
    finally:
        dc_executor.shutdown(wait=False)
    return results


def write_text_file(path: Path, lines: list[str]) -> None:
    content = "\n".join(lines).strip()
    if content:
        content += "\n"
    path.write_text(content, encoding="utf-8")


def outcome_sort_key(outcome: ProbeOutcome) -> tuple[float, float, float, str]:
    # Сначала более высокий telegram_score (DC + медиа), затем привычные
    # метрики: доля успехов, латентность, p95.
    score = outcome.telegram_score if getattr(outcome, "telegram_score", 0) else 0.0
    avg_latency = outcome.avg_latency_ms if outcome.avg_latency_ms is not None else 10_000_000.0
    p95_latency = outcome.p95_latency_ms if outcome.p95_latency_ms is not None else 10_000_000.0
    return (-score, -outcome.success_rate, avg_latency, p95_latency, outcome.proxy.url)


# --- Дедупликация между запусками (dead-cache) ---


def dead_cache_key(proxy: ProxyRecord) -> str:
    """Стабильный строковый ключ прокси для негативного кэша."""
    return f"{proxy.host}|{proxy.port}|{proxy.secret}"


def load_dead_cache(out_dir: Path) -> dict[str, float]:
    """Читает list/dead_cache.json; повреждённый/отсутствующий файл = пустой кэш."""
    path = Path(out_dir) / DEAD_CACHE_FILE_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    cache: dict[str, float] = {}
    for key, value in data.items():
        try:
            cache[str(key)] = float(value)
        except (TypeError, ValueError):
            continue
    return cache


def prune_dead_cache(cache: dict[str, float], ttl_seconds: float, now: float, max_entries: int = DEAD_CACHE_MAX_ENTRIES) -> dict[str, float]:
    """Убирает просроченные записи; при переполнении оставляет самые свежие."""
    fresh = {key: ts for key, ts in cache.items() if now - ts < ttl_seconds}
    if len(fresh) > max_entries:
        fresh = dict(sorted(fresh.items(), key=lambda item: item[1], reverse=True)[:max_entries])
    return fresh


def save_dead_cache(out_dir: Path, cache: dict[str, float]) -> None:
    """Атомарно сохраняет dead-cache (замена tmp -> файл)."""
    path = Path(out_dir) / DEAD_CACHE_FILE_NAME
    try:
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        tmp_path.write_text(
            json.dumps(cache, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        tmp_path.replace(path)
    except OSError:
        return


def split_by_dead_cache(
    proxies: list[ProxyRecord],
    cache: dict[str, float],
    ttl_seconds: float,
    now: float | None = None,
) -> tuple[list[ProxyRecord], int]:
    """Делит массив на (к проверке, сколько пропущено как недавно отклонённые)."""
    moment = time.time() if now is None else now
    kept: list[ProxyRecord] = []
    skipped = 0
    for proxy in proxies:
        rejected_at = cache.get(dead_cache_key(proxy))
        if rejected_at is not None and moment - rejected_at < ttl_seconds:
            skipped += 1
            continue
        kept.append(proxy)
    return kept, skipped


def update_dead_cache(
    cache: dict[str, float],
    outcomes: list[ProbeOutcome],
    ttl_seconds: float,
    now: float | None = None,
) -> dict[str, float]:
    """Отклонённые -> в кэш (со свежим timestamp), рабочие -> удаляются из кэша."""
    moment = time.time() if now is None else now
    for outcome in outcomes:
        key = dead_cache_key(outcome.proxy)
        if outcome.accepted:
            cache.pop(key, None)
        else:
            cache[key] = moment
    return prune_dead_cache(cache, ttl_seconds, moment)


def build_report(
    source_summaries: list[SourceSummary],
    all_proxies: list[ProxyRecord],
    all_socks5: list[Socks5Record],
    outcomes: list[ProbeOutcome],
    config: CollectorConfig,
    socks5_probes: list[tuple[Socks5Record, TelegramProResult]] | None = None,
) -> dict[str, Any]:
    working = [item for item in outcomes if item.accepted]
    rejected = [item for item in outcomes if not item.accepted]
    socks5_probes = socks5_probes or []

    return {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "settings": {
            "sources": list(config.sources),
            "duration_seconds": config.duration,
            "interval_seconds": config.interval,
            "timeout_seconds": config.timeout,
            "workers": config.workers,
            "max_latency_ms": config.max_latency_ms,
            "min_success_rate": config.min_success_rate,
            "max_high_latency_ratio": config.max_high_latency_ratio,
            "high_latency_streak": config.high_latency_streak,
            "max_proxies": config.max_proxies,
            "fetch_timeout": config.fetch_timeout,
            "dead_cache_enabled": config.dead_cache_enabled,
            "dead_cache_ttl_hours": config.dead_cache_ttl_hours,
            "telegram_web_dns_override": telegram_web_dns_override_enabled(),
            "dc_check_enabled": config.dc_check_enabled,
            "media_enabled": config.media_enabled,
            "media_timeout": config.media_timeout,
            "media_min_kbps": config.media_min_kbps,
            "socks5_probe_enabled": config.socks5_probe_enabled,
        },
        "counts": {
            "unique_proxies": len(all_proxies),
            "unique_socks5": len(all_socks5),
            "working": len(working),
            "rejected": len(rejected),
            "socks5_working": sum(1 for _record, result in socks5_probes if result.accepted),
            "socks5_probed": len(socks5_probes),
        },
        "sources": [
            {
                "source_url": summary.source_url,
                "fetched_urls": summary.fetched_urls,
                "fetched_count": len(summary.fetched_urls),
                "mtproxy_found": summary.mtproxy_found,
                "mtproxy_new": summary.mtproxy_new,
                "mtproxy_duplicate": summary.mtproxy_duplicate,
                "socks5_found": summary.socks5_found,
                "socks5_new": summary.socks5_new,
                "socks5_duplicate": summary.socks5_duplicate,
                "script_urls_found": summary.script_urls_found,
                "data_urls_found": summary.data_urls_found,
                "errors": summary.errors,
                "error_count": len(summary.errors),
            }
            for summary in source_summaries
        ],
        "proxies": [
            {
                "url": outcome.proxy.url,
                "host": outcome.proxy.host,
                "port": outcome.proxy.port,
                "secret": outcome.proxy.secret,
                "sources": sorted(outcome.proxy.sources),
                "discovered_from": sorted(outcome.proxy.discovered_from),
                "accepted": outcome.accepted,
                "reason": outcome.reason,
                "attempts": outcome.attempts,
                "successes": outcome.successes,
                "failures": outcome.failures,
                "success_rate": round(outcome.success_rate, 4),
                "avg_latency_ms": round(outcome.avg_latency_ms, 2)
                if outcome.avg_latency_ms is not None
                else None,
                "p95_latency_ms": round(outcome.p95_latency_ms, 2)
                if outcome.p95_latency_ms is not None
                else None,
                "min_latency_ms": round(outcome.min_latency_ms, 2)
                if outcome.min_latency_ms is not None
                else None,
                "max_latency_ms": round(outcome.max_latency_ms, 2)
                if outcome.max_latency_ms is not None
                else None,
                "high_latency_ratio": round(outcome.high_latency_ratio, 4),
                "max_consecutive_failures": outcome.max_consecutive_failures,
                "max_consecutive_high_latency": outcome.max_consecutive_high_latency,
                "elapsed_seconds": round(outcome.elapsed_seconds, 2),
                "early_stop": outcome.early_stop,
                # Проверки через DC Telegram (система telegram_pro SubGenerator)
                "dc_connect_ms": outcome.dc_connect_ms,
                "dc_auth_ok": outcome.dc_auth_ok,
                "dc_id": outcome.dc_id,
                "secret_kind": parse_mtproxy_secret(outcome.proxy.secret)[0],
                # Медиа-способность (загрузка langpack, без логина)
                "media_kbps": outcome.media_kbps,
                "media_bytes": outcome.media_bytes,
                "media_state": outcome.media_state,
                # Стабильность маршрута (jitter)
                "jitter_ms": round(outcome.jitter_ms, 1) if outcome.jitter_ms is not None else None,
                # Итоговый балл
                "telegram_score": outcome.telegram_score,
            }
            for outcome in sorted(outcomes, key=lambda item: item.proxy.url)
        ],
        "socks5": [
            {
                "url": proxy.url,
                "host": proxy.host,
                "port": proxy.port,
                "username": proxy.username,
                "password": proxy.password,
                "sources": sorted(proxy.sources),
                "discovered_from": sorted(proxy.discovered_from),
            }
            for proxy in sorted(all_socks5, key=lambda item: item.url)
        ],
        "socks5_probes": [
            {
                "url": record.url,
                "host": record.host,
                "port": record.port,
                **result.row(),
            }
            for record, result in sorted(
                socks5_probes,
                key=lambda item: (-item[1].telegram_score, item[0].url),
            )
        ],
        "notes": [
            "Validation is performed through real Telegram MTProto requests over the proxy.",
            "DC check: tcp-ping (req_pq_multi) to Telegram data centers + req_pq->resPQ transport auth (SubGenerator telegram_pro system).",
            "ee/FakeTLS proxies are probed through the built-in obfuscated2+FakeTLS tunnel (telethon cannot handle ee secrets).",
            "Media check: language-pack download (~700 KB) over MTProto without login measures real content download speed.",
            "SOCKS5 records are probed through Telegram DCs + upload to api.telegram.org; only working ones go to socks5_list.txt.",
        ],
    }


def probe_socks5_records(
    records: list[Socks5Record],
    config: CollectorConfig,
    *,
    verbose: bool = False,
    log_sink: LogSink | None = None,
    event_sink: EventSink | None = None,
    cancel_event: threading.Event | None = None,
) -> list[tuple[Socks5Record, TelegramProResult]]:
    """Проверка SOCKS5-прокси через DC Telegram (система SubGenerator).

    Каждый SOCKS5: tcp-ping req_pq_multi до DC (из 5) + транспортный
    req_pq -> resPQ + upload 4 МБ в api.telegram.org. Рабочие (connect +
    auth + score >= 60) попадают в socks5_list.txt, остальные — в
    socks5_rejected_list.txt.
    """
    results: list[tuple[Socks5Record, TelegramProResult]] = []

    def check(record: Socks5Record) -> tuple[Socks5Record, TelegramProResult | None]:
        if cancel_event is not None and cancel_event.is_set():
            return record, None
        try:
            result = socks5_telegram_pro(
                record.host,
                record.port,
                timeout=config.timeout,
                username=record.username,
                password=record.password,
            )
        except Exception:
            result = TelegramProResult(reason="probe_error")
        return record, result

    from concurrent.futures import ThreadPoolExecutor

    workers = max(2, min(int(config.socks5_workers or 32), max(1, len(records))))
    completed = 0
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="socks5-probe") as pool:
        for record, result in pool.map(check, records):
            if result is None:
                break
            results.append((record, result))
            completed += 1
            log(
                f"[socks5] {record.host}:{record.port} -> {result.reason} "
                f"(connect={result.connect}, auth={result.auth}, "
                f"upload={result.upload_kbps}, score={result.telegram_score})",
                verbose_only=True,
                verbose=verbose,
                sink=log_sink,
            )
            emit_event(
                event_sink,
                "socks5_probe_result",
                host=record.host,
                port=record.port,
                accepted=result.accepted,
                reason=result.reason,
                telegram_score=result.telegram_score,
                completed=completed,
                total=len(records),
            )
    return results


def run_collection(
    config: CollectorConfig,
    *,
    log_sink: LogSink | None = None,
    event_sink: EventSink | None = None,
    write_output: bool = True,
    cancel_event: threading.Event | None = None,
) -> CollectorRunResult:
    out_dir = Path(config.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    fetcher = Fetcher(timeout=config.fetch_timeout)
    registry: dict[tuple[str, int, str], ProxyRecord] = {}
    socks5_registry: dict[tuple[str, int, str, str], Socks5Record] = {}
    source_summaries: list[SourceSummary] = []
    visited_data_urls: set[str] = set()

    log("[phase] scraping sources", verbose=config.verbose, sink=log_sink)
    emit_event(
        event_sink,
        "phase",
        phase="scraping",
        total_sources=len(config.sources),
        out_dir=str(out_dir),
    )

    for index, source_url in enumerate(config.sources, start=1):
        _raise_if_cancelled(cancel_event)
        # Страницы t.me/s/ (веб-превью Telegram) не парсятся вовсе — источник
        # пропускается, даже если он остался в конфиге или добавлен вручную.
        if is_telegram_web_preview_source(source_url):
            log(
                f"[source] {source_url} -> skipped (telegram web preview)",
                verbose=config.verbose,
                sink=log_sink,
            )
            emit_event(
                event_sink,
                "source_skipped",
                source_url=source_url,
                index=index,
                total=len(config.sources),
                reason="telegram_web_preview",
            )
            continue
        log(f"[source] {source_url}", verbose=config.verbose, sink=log_sink)
        emit_event(
            event_sink,
            "source_started",
            source_url=source_url,
            index=index,
            total=len(config.sources),
        )

        if is_mtproxytg_mirror_group(source_url):
            summary = scrape_mtproxytg_mirrors(
                fetcher=fetcher,
                registry=registry,
                socks5_registry=socks5_registry,
                visited_data_urls=visited_data_urls,
                verbose=config.verbose,
                log_sink=log_sink,
            )
        elif is_cyb_portal_source(source_url):
            summary = scrape_cyb_portal(
                fetcher=fetcher,
                registry=registry,
                socks5_registry=socks5_registry,
                verbose=config.verbose,
                log_sink=log_sink,
            )
        else:
            summary = scrape_source(
                source_url=source_url,
                fetcher=fetcher,
                registry=registry,
                socks5_registry=socks5_registry,
                visited_data_urls=visited_data_urls,
                verbose=config.verbose,
                log_sink=log_sink,
            )
        source_summaries.append(summary)

        log(
            f"[source] done -> fetched={len(summary.fetched_urls)} errors={len(summary.errors)} "
            f"unique_total={len(registry)}",
            verbose=config.verbose,
            sink=log_sink,
        )
        emit_event(
            event_sink,
            "source_finished",
            source_url=source_url,
            index=index,
            total=len(config.sources),
            fetched=len(summary.fetched_urls),
            errors=len(summary.errors),
            unique_total=len(registry),
            summary=summary,
        )
        _raise_if_cancelled(cancel_event)

    proxies = sorted(registry.values(), key=lambda item: item.url)
    socks5 = sorted(socks5_registry.values(), key=lambda item: item.url)
    if config.max_proxies > 0:
        proxies = proxies[: config.max_proxies]

    # Дедупликация между запусками: прокси, отклонённые в предыдущих
    # прогонах (в пределах TTL), не проверяются повторно — массив
    # «на проверку» содержит только новое + ранее не проверенное.
    dead_cache: dict[str, float] = {}
    dead_cache_skipped = 0
    probe_targets = proxies
    if config.dead_cache_enabled and proxies:
        dead_cache_ttl_seconds = max(0.0, float(config.dead_cache_ttl_hours or 0.0)) * 3600.0
        dead_cache = load_dead_cache(out_dir)
        if dead_cache_ttl_seconds <= 0:
            dead_cache = {}
        if dead_cache:
            probe_targets, dead_cache_skipped = split_by_dead_cache(
                proxies,
                dead_cache,
                dead_cache_ttl_seconds,
            )
            if dead_cache_skipped:
                log(
                    f"[phase] dead-cache: skipping {dead_cache_skipped} recently rejected proxies "
                    f"(ttl={config.dead_cache_ttl_hours:.0f}h), probing {len(probe_targets)}",
                    verbose=config.verbose,
                    sink=log_sink,
                )
                emit_event(
                    event_sink,
                    "phase",
                    phase="probing",
                    total_proxies=len(probe_targets),
                    dead_cache_skipped=dead_cache_skipped,
                )

    all_txt_path = out_dir / ALL_FILE_NAME
    working_txt_path = out_dir / LIST_FILE_NAME
    rejected_txt_path = out_dir / REJECTED_FILE_NAME
    socks5_all_txt_path = out_dir / SOCKS5_ALL_FILE_NAME
    report_json_path = out_dir / REPORT_FILE_NAME

    if probe_targets:
        log(f"[phase] probing {len(probe_targets)} unique proxies", verbose=config.verbose, sink=log_sink)
        emit_event(
            event_sink,
            "phase",
            phase="probing",
            total_proxies=len(probe_targets),
        )

        settings = ProbeSettings(
            duration=config.duration,
            interval=config.interval,
            timeout=config.timeout,
            max_latency_ms=config.max_latency_ms,
            min_success_rate=config.min_success_rate,
            max_high_latency_ratio=config.max_high_latency_ratio,
            high_latency_streak=config.high_latency_streak,
            unreachable_failures=3,
            dc_check_enabled=config.dc_check_enabled,
            ping_probes=config.ping_probes,
            media_enabled=config.media_enabled,
            media_timeout=config.media_timeout,
            media_min_kbps=config.media_min_kbps,
        )

        _raise_if_cancelled(cancel_event)
        outcomes = run_async(
            probe_all(
                proxies=probe_targets,
                settings=settings,
                concurrency=max(1, config.workers),
                verbose=config.verbose,
                log_sink=log_sink,
                event_sink=event_sink,
                cancel_event=cancel_event,
            )
        )
        # Обновляем негативный кэш по фактическим результатам проверки:
        # отклонённые запоминаем (со свежим TTL), рабочие — вычищаем из кэша.
        if config.dead_cache_enabled:
            dead_cache_ttl_seconds = max(0.0, float(config.dead_cache_ttl_hours or 0.0)) * 3600.0
            dead_cache = update_dead_cache(dead_cache, outcomes, dead_cache_ttl_seconds)
            save_dead_cache(out_dir, dead_cache)
    elif dead_cache_skipped:
        log(
            f"[phase] all {dead_cache_skipped} unique proxies skipped as recently rejected (dead-cache)",
            verbose=config.verbose,
            sink=log_sink,
        )
        emit_event(
            event_sink,
            "phase",
            phase="probing",
            total_proxies=0,
            dead_cache_skipped=dead_cache_skipped,
        )
        outcomes = []
    else:
        log(
            "[phase] no MTProto proxies collected from web sources; continuing with cached/runtime sources",
            verbose=config.verbose,
            sink=log_sink,
        )
        emit_event(
            event_sink,
            "phase",
            phase="probing",
            total_proxies=0,
        )
        outcomes = []

    working = sorted((item for item in outcomes if item.accepted), key=outcome_sort_key)
    rejected = sorted(
        (item for item in outcomes if not item.accepted),
        key=lambda item: (item.reason, outcome_sort_key(item)),
    )

    # --- Пробинг SOCKS5-записей через DC Telegram (система SubGenerator) ---
    socks5_probes: list[tuple[Socks5Record, TelegramProResult]] = []
    if config.socks5_probe_enabled and socks5:
        log(
            f"[phase] probing {len(socks5)} socks5 records through telegram DCs",
            verbose=config.verbose,
            sink=log_sink,
        )
        emit_event(event_sink, "phase", phase="socks5_probing", total_socks5=len(socks5))
        _raise_if_cancelled(cancel_event)
        socks5_probes = probe_socks5_records(
            socks5,
            config,
            verbose=config.verbose,
            log_sink=log_sink,
            event_sink=event_sink,
            cancel_event=cancel_event,
        )
        socks5_working = sum(1 for _r, result in socks5_probes if result.accepted)
        log(
            f"[phase] socks5 probing done: working={socks5_working}/{len(socks5_probes)}",
            verbose=config.verbose,
            sink=log_sink,
        )

    _raise_if_cancelled(cancel_event)
    socks5_working_txt_path: Path | None = None
    socks5_rejected_txt_path: Path | None = None
    if write_output:
        write_text_file(all_txt_path, [proxy.url for proxy in proxies])
        write_text_file(working_txt_path, [item.proxy.url for item in working])
        write_text_file(rejected_txt_path, [item.proxy.url for item in rejected])
        # SOCKS5: рабочие (прошедшие DC + upload) — в socks5_list.txt,
        # отклонённые — в socks5_rejected_list.txt, все найденные — в
        # socks5_all_list.txt. Раньше список писался непроверенным.
        socks5_accepted = sorted(
            ((record, result) for record, result in socks5_probes if result.accepted),
            key=lambda item: (-item[1].telegram_score, -float(item[1].upload_kbps or 0), item[0].url),
        )
        socks5_rejected_list = [
            record for record, result in socks5_probes if not result.accepted
        ]
        write_text_file(socks5_all_txt_path, [record.url for record in socks5])
        socks5_working_txt_path = out_dir / SOCKS5_FILE_NAME
        socks5_rejected_txt_path = out_dir / SOCKS5_REJECTED_FILE_NAME
        if socks5_probes:
            write_text_file(
                socks5_working_txt_path,
                [record.url for record, _result in socks5_accepted],
            )
            write_text_file(
                socks5_rejected_txt_path,
                [record.url for record in socks5_rejected_list],
            )
        else:
            # Пробинг выключен — прежнее поведение: все найденные ссылки.
            write_text_file(socks5_working_txt_path, [record.url for record in socks5])
        report_json_path.write_text(
            json.dumps(
                build_report(
                    source_summaries,
                    proxies,
                    socks5,
                    outcomes,
                    config,
                    socks5_probes=socks5_probes,
                ),
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    result = CollectorRunResult(
        config=config,
        source_summaries=source_summaries,
        proxies=proxies,
        socks5=socks5,
        outcomes=outcomes,
        working=working,
        rejected=rejected,
        out_dir=out_dir,
        all_txt_path=all_txt_path,
        working_txt_path=working_txt_path,
        rejected_txt_path=rejected_txt_path,
        socks5_all_txt_path=socks5_all_txt_path,
        report_json_path=report_json_path,
        dead_cache_skipped=dead_cache_skipped,
        socks5_probes=socks5_probes,
        socks5_working_txt_path=socks5_working_txt_path,
        socks5_rejected_txt_path=socks5_rejected_txt_path,
    )

    if write_output:
        emit_event(
            event_sink,
            "files_written",
            out_dir=str(out_dir),
            all_txt_path=str(all_txt_path),
            working_txt_path=str(working_txt_path),
            rejected_txt_path=str(rejected_txt_path),
            socks5_all_txt_path=str(socks5_all_txt_path),
            socks5_working_txt_path=str(socks5_working_txt_path),
            socks5_rejected_txt_path=str(socks5_rejected_txt_path),
            report_json_path=str(report_json_path),
        )
    socks5_working_count = sum(1 for _r, result_ in socks5_probes if result_.accepted)
    log(
        f"[done] unique={len(proxies)} socks5={len(socks5)} socks5_working={socks5_working_count} "
        f"working={len(working)} rejected={len(rejected)} "
        f"dead_cache_skipped={dead_cache_skipped} out_dir={out_dir}",
        verbose=config.verbose,
        sink=log_sink,
    )
    log(
        "[note] validation includes telegram DC checks (req_pq_multi ping + req_pq auth) "
        "and, for plain/dd, media download speed (language pack).",
        verbose=config.verbose,
        sink=log_sink,
    )
    emit_event(
        event_sink,
        "run_complete",
        working=len(working),
        rejected=len(rejected),
        unique=len(proxies),
        socks5_working=socks5_working_count,
        dead_cache_skipped=dead_cache_skipped,
        out_dir=str(out_dir),
    )
    return result


def config_from_args(args: argparse.Namespace) -> CollectorConfig:
    return CollectorConfig(
        sources=list(args.sources),
        out_dir=Path(args.out_dir),
        duration=args.duration,
        interval=args.interval,
        timeout=args.timeout,
        workers=args.workers,
        max_latency_ms=args.max_latency_ms,
        min_success_rate=args.min_success_rate,
        max_high_latency_ratio=args.max_high_latency_ratio,
        high_latency_streak=args.high_latency_streak,
        max_proxies=args.max_proxies,
        fetch_timeout=args.fetch_timeout,
        verbose=not args.quiet,
        dead_cache_enabled=not args.no_dead_cache,
        dead_cache_ttl_hours=args.dead_cache_ttl_hours,
        dc_check_enabled=not args.no_dc_check,
        ping_probes=args.ping_probes,
        media_enabled=not args.no_media_check,
        media_timeout=args.media_timeout,
        media_min_kbps=args.media_min_kbps,
        socks5_probe_enabled=not args.no_socks5_probe,
    )


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Collect MTProto proxy links from configured sources, deduplicate them, "
            "probe stability, and write TXT/JSON reports."
        )
    )
    parser.add_argument(
        "--sources",
        nargs="*",
        default=DEFAULT_SOURCES,
        help="Source URLs to scrape. Defaults to the six URLs requested in the task.",
    )
    parser.add_argument(
        "--out-dir",
        default=LIST_DIR_NAME,
        help="Output directory for txt/json files.",
    )
    parser.add_argument(
        "--no-dead-cache",
        action="store_true",
        help=(
            "Disable cross-run deduplication (dead-cache): recently rejected "
            "proxies are skipped until the TTL expires."
        ),
    )
    parser.add_argument(
        "--dead-cache-ttl-hours",
        type=float,
        default=DEFAULT_DEAD_CACHE_TTL_HOURS,
        help=(
            "How long (hours) a rejected proxy is remembered in dead-cache "
            f"and skipped on next runs. Default: {DEFAULT_DEAD_CACHE_TTL_HOURS}."
        ),
    )
    parser.add_argument(
        "--no-dc-check",
        action="store_true",
        help="Disable Telegram DC checks (req_pq_multi ping + req_pq auth).",
    )
    parser.add_argument(
        "--ping-probes",
        type=int,
        default=6,
        help="Number of tcp-pings per FakeTLS (ee) proxy (default: 6).",
    )
    parser.add_argument(
        "--no-media-check",
        action="store_true",
        help="Disable media download check (language pack).",
    )
    parser.add_argument(
        "--media-timeout",
        type=float,
        default=10.0,
        help="Media check budget in seconds (default: 10).",
    )
    parser.add_argument(
        "--media-min-kbps",
        type=float,
        default=128.0,
        help="Minimum media download speed, KB/s (default: 128).",
    )
    parser.add_argument(
        "--no-socks5-probe",
        action="store_true",
        help="Do not probe SOCKS5 records through Telegram DCs.",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=35.0,
        help="Probe window per proxy in seconds. Default: 35.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=3.0,
        help="Delay between connect attempts in seconds. Default: 3.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Timeout for one Telegram MTProto attempt in seconds. Default: 8.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=32,
        help="Max concurrent proxy probes. Default: 32.",
    )
    parser.add_argument(
        "--max-latency-ms",
        type=float,
        default=300.0,
        help="Latency above this value is marked as slow and deprioritized. Default: 300.",
    )
    parser.add_argument(
        "--min-success-rate",
        type=float,
        default=0.7,
        help="Minimum success ratio to keep a proxy. Default: 0.7.",
    )
    parser.add_argument(
        "--max-high-latency-ratio",
        type=float,
        default=0.6,
        help="Mark proxy as slow if high latency dominates successful attempts. Default: 0.6.",
    )
    parser.add_argument(
        "--high-latency-streak",
        type=int,
        default=3,
        help="Mark proxy as slow after this many high-latency successes in a row. Default: 3.",
    )
    parser.add_argument(
        "--max-proxies",
        type=int,
        default=0,
        help="Optional cap for quick tests. 0 means no cap.",
    )
    parser.add_argument(
        "--fetch-timeout",
        type=float,
        default=15.0,
        help="Timeout for HTTP fetches while scraping sources. Default: 15.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Reduce console output.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        run_collection(config_from_args(args))
    except RuntimeError as exc:
        print(str(exc))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
