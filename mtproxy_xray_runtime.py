from __future__ import annotations

import atexit
import base64
import contextlib
import ctypes
import gzip
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import ssl
import struct
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, quote, unquote, urlparse, urlsplit, urlunsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from mtproxy_dc_checks import (
    TELEGRAM_MT_PROTO_DCS,
    socks5_route_series,
    socks5_telegram_pro,
)


HOME_CHECK_URL = "https://raw.githubusercontent.com/pengvench/sub_generator/alive/subs_all.txt"
DEFAULT_XRAY_SUBSCRIPTIONS = [HOME_CHECK_URL]

LEGACY_XRAY_SUBSCRIPTION_PATTERNS = (
    "flaafix/AetrisVPN", "iampedii/whitedns-sub/", "vpnsvpns.github.io/Prihs/mifa.json",
    "charity.invisibleshrimp.su/",
    "s3.toostep.top/",
    "github.com/zieng2/wl",
    "github.com/whoahaow/rjsxrd",
    "mifa.world/",
    "github.com/igareck/vpn-configs-for-russia",
    # Вытеснены списком от 1.6.9 (AetrisVPN + whitedns + mifa):
    "misha12333211-ctrl/proxy-subs",
    "yax.nenadoblokirowatgnidda.ru",
)


def is_legacy_xray_subscription(url: str) -> bool:
    """True, если URL относится к удалённому списку подписок."""
    return any(pattern in url for pattern in LEGACY_XRAY_SUBSCRIPTION_PATTERNS)


TELEGRAM_PROBE_TARGETS = [
    ("api.telegram.org", 443, "api.telegram.org"),
    ("telegram.org", 443, "telegram.org"),
]
TELEGRAM_DCS = [
    (host, port)
    for _dc_id, host, port in TELEGRAM_MT_PROTO_DCS
]
TELEGRAM_XRAY_PROBE_TOTAL = 1 + len(TELEGRAM_DCS)
XRAY_SPEED_TEST_HOST = "speed.cloudflare.com"
XRAY_SPEED_TEST_PATH = "/__down?bytes=262144"
XRAY_SPEED_UPLOAD_PATH = "/__up"
XRAY_PROBE_SPEED_TEST_BYTES = 512 * 1024
XRAY_PROBE_SPEED_TEST_SECONDS = 2.5
XRAY_ACTIVE_SPEED_TEST_BYTES = 128 * 1024 * 1024
XRAY_ACTIVE_SPEED_TEST_SECONDS = 8.0

# Быстрые HTTPS-цели для проверки пинга (лёгкие, без больших тел ответа).
GSTATIC_GENERATE_204 = ("www.gstatic.com", 443, "www.gstatic.com", "/generate_204")
IP_SB_IP = ("api.ip.sb", 443, "api.ip.sb", "/ip")

# M-Lab Locate API: возвращает ближайшие NDT7-серверы с wss:// URL.
M_LAB_LOCATE_URL = "https://locate.measurementlab.net/v2/nearest/ndt/ndt7"
M_LAB_NDT7_TIMEOUT_SEC = 12.0
M_LAB_NDT7_SAMPLE_SEC = 2.5
# Медиа-проверка Telegram Bot API: ожидаем HTTP/2 200 или 302 через HEAD.
TELEGRAM_API_HEAD_TARGET = ("api.telegram.org", 443, "api.telegram.org")
# Клиентский MTProto сервер Telegram (DC), используемый при медиа-проверке.
TELEGRAM_MEDIA_DC = ("149.154.167.220", 443)

# Фильтр «мёртвых» подписок: после N последовательных неудач источник
# исключается из повторных попыток на cooldown, чтобы refresh не тратил
# время (и не входил в бесконечный цикл) на гарантированно недоступные URL.
XRAY_DEAD_SOURCE_FAILURES = 3
XRAY_DEAD_SOURCE_COOLDOWN_SEC = 3600.0


XRAY_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks"}

SING_BOX_PROTOCOLS = {"hysteria", "hysteria2", "hy2"}
XRAY_GOOD_DOWNLOAD_KBPS = 512.0
# Минимальная скорость загрузки/выгрузки для принятия конфига при полной проверке
# (2 МБ/с). Измерения download_kbps/upload_kbps ведутся в КБ/с.
XRAY_MIN_MEDIA_KBPS = 2048.0
NODE_LINK_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2|hysteria)://[^\s\"'<>]+",
    re.IGNORECASE,
)
NODE_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "hysteria://")
SUBSCRIPTION_USER_AGENT = "v2rayN/6.23 MTProxyAutoSwitch/1.0"


@dataclass
class XrayRuntimeConfig:
    subscription_urls: list[str] = field(default_factory=lambda: list(DEFAULT_XRAY_SUBSCRIPTIONS))
    socks_host: str = "127.0.0.1"
    socks_port: int = 10808
    # Limit simultaneous core processes separately from socket checks.
    probe_workers: int = 32
    probe_timeout_sec: float = 8.0
    max_servers: int = 2000
    # Лимит полной проверки (Фаза 2: telegram_pro + route + спид-тест).
    # Полная проверка — дорогая (десятки секунд на ноду), поэтому ей проходят
    # только N лучших по пингу кандидатов (как stress_test(limit=...) в
    # SubGenerator); остальные остаются «пропингованными» кандидатами.
    # 0 — без лимита (проверять всех, очень долго на больших подписках).
    stress_limit: int = 40
    xray_binary_path: str = ""
    sing_box_binary_path: str = ""
    selection_strategy: str = "sticky_session"
    manual_upstream_url: str = ""

    @property
    def endpoint(self) -> str:
        return f"{self.socks_host}:{int(self.socks_port)}"


@dataclass
class XrayNode:
    protocol: str
    raw_url: str
    name: str
    host: str
    port: int
    credential: str
    query: dict[str, str] = field(default_factory=dict)
    source_url: str = ""
    runtime: str = "xray"
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, int, str]:
        dedup = _node_dedup_text(self.raw_url) or str(self.credential or "")
        digest = hashlib.sha256(dedup.encode("utf-8", errors="ignore")).hexdigest()[:16]
        return (self.protocol, self.host.lower(), int(self.port), digest)

    def title(self) -> str:
        return self.name or f"{self.protocol}://{self.host}:{self.port}"


@dataclass
class XrayProbeResult:
    node: XrayNode
    accepted: bool
    reason: str
    latency_ms: float | None
    successes: int
    attempts: int
    runtime: str
    api_latency_ms: float | None = None
    dc_latency_ms: float | None = None
    download_kbps: float | None = None
    upload_kbps: float | None = None
    # True — узел прошёл обязательные проверки для выбранного источника.
    # False — только быстрый пинг (кандидат, не гарантированно рабочий).
    fully_checked: bool = False
    # --- Система SubGenerator (без DPI): telegram_pro + route ---
    # tcp-ping req_pq_multi до DC + req_pq auth + upload 4 МБ в Telegram.
    telegram_score: float | None = None
    tg_connect_ms: float | None = None
    tg_auth_ok: bool = False
    tg_upload_kbps: float | None = None
    # Стабильность маршрута: avg/p95/jitter/loss (route.py).
    route_avg_ms: float | None = None
    route_p95_ms: float | None = None
    route_jitter_ms: float | None = None
    route_loss: float | None = None

    def row(self) -> dict[str, Any]:
        return {
            "url": self.node.raw_url,
            "protocol": self.node.protocol,
            "runtime": self.runtime,
            "name": self.node.title(),
            "host": self.node.host,
            "port": self.node.port,
            "accepted": self.accepted,
            "reason": self.reason,
            "latency_ms": self.latency_ms,
            "api_latency_ms": self.api_latency_ms,
            "dc_latency_ms": self.dc_latency_ms,
            "download_kbps": self.download_kbps,
            "upload_kbps": self.upload_kbps,
            "telegram_score": self.telegram_score,
            "tg_connect_ms": self.tg_connect_ms,
            "tg_auth_ok": self.tg_auth_ok,
            "tg_upload_kbps": self.tg_upload_kbps,
            "route_avg_ms": self.route_avg_ms,
            "route_p95_ms": self.route_p95_ms,
            "route_jitter_ms": self.route_jitter_ms,
            "route_loss": self.route_loss,
            "fully_checked": self.fully_checked,
            "successes": self.successes,
            "attempts": self.attempts,
            "source": self.node.source_url,
        }


class XrayCoreRuntime:
    def __init__(
        self,
        config: XrayRuntimeConfig,
        *,
        root_dir: Path,
        out_dir: Path,
        log_sink: Callable[[str], None] | None = None,
        event_sink: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.config = config
        self.root_dir = root_dir
        self.out_dir = out_dir
        self.log_sink = log_sink
        self.event_sink = event_sink
        self._lock = threading.RLock()
        self._process: subprocess.Popen | None = None
        self._running_node: XrayNode | None = None
        self._config_path: str = ""
        self._pid_path = self.out_dir / "xray_runtime.pid"
        self._shutdown_requested = False
        self._job_handle: int | None = _create_kill_on_close_job()
        self._cleanup_stale_processes()
        atexit.register(self.stop)
        self.active_result: XrayProbeResult | None = None
        self.last_working: list[XrayProbeResult] = []
        self.last_rejected: list[XrayProbeResult] = []
        self.discovered_nodes: list[XrayNode] = []
        # Кандидаты, прошедшие быстрый пинг (Фаза 1), но ещё не прошедшие
        # стресс-тест/полную проверку (Фаза 2). last_working содержит ТОЛЬКО
        # полностью проверенные (fully_checked=True) узлы.
        self.ping_candidates: list[XrayProbeResult] = []
        self.last_error = ""
        self.last_refresh_finished_at = 0.0
        self.active_download_kbps: float | None = None
        self.active_download_measured_at: float = 0.0
        self._round_robin_cursor = 0
        self._sticky_key: tuple[str, str, int, str] | None = None
        # Защита от реентерабельного refresh: если refresh уже выполняется
        # (например из фонового health-цикла), повторный вызов не должен
        # запускать параллельный полный пересбор подписок.
        self._refresh_running = threading.Event()
        # Счётчики последовательных неудач источника и время до «размораживания»
        # мёртвых подписок (источник не опрашивается в cooldown).
        self._source_failures: dict[str, int] = {}
        self._source_dead_until: dict[str, float] = {}
        self._load_cached_results()


    def is_running(self) -> bool:
        proc = self._process
        return bool(proc and proc.poll() is None)

    @property
    def local_tg_url(self) -> str:
        return f"tg://socks?server={self.config.socks_host}&port={int(self.config.socks_port)}"

    @property
    def local_proxy_url(self) -> str:
        return self.local_tg_url

    def start(self) -> bool:
        with self._lock:
            if self._shutdown_requested:
                return False
            if self.is_running():
                return True
            # Если есть кеш рабочих узлов — стартуем сразу, без полной перепроверки.
            if self.active_result is None and self.last_working:
                self._select_active_result(advance_round_robin=True)
            # Кеша полностью проверенных нет — пробуем лучшего кандидата по пингу,
            # чтобы стартовать как можно раньше (стресс-тест идёт фоном).
            if self.active_result is None and self.ping_candidates:
                self.active_result = self.ping_candidates[0]
                self._log(f"[xray] start from best ping candidate {self.active_result.node.title()}")
            if self.active_result is None:
                # Кеша нет — единственный случай, когда блокируем на полной проверке.
                # refresh() сам запустит лучший по пингу узел сразу после Фазы 1.
                self.refresh()
            if self.is_running():
                return True
            if self.active_result is None:
                self.last_error = "No accepted xray/sing-box nodes"
                self._log(f"[xray] start skipped: {self.last_error}")
                return False
            try:
                self._start_node(self.active_result.node, int(self.config.socks_port))
                self._emit("xray_state", running=True, endpoint=self.config.endpoint)
                return True
            except Exception as exc:
                self.last_error = str(exc)
                self._log(f"[xray] start failed: {exc}")
                self._emit("xray_state", running=False, error=str(exc))
                return False

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            proc = self._process
            if proc is not None and proc.poll() is None:
                _terminate_process_tree(proc, timeout=timeout)
            elif proc is None:
                stale_pid = self._read_pid_file()
                if stale_pid:
                    _terminate_pid_tree(stale_pid, timeout=timeout)
            self._process = None
            self._running_node = None
            self._unlink_pid_file()
            self._reset_process_job()
            if self._config_path:
                with contextlib.suppress(Exception):
                    Path(self._config_path).unlink(missing_ok=True)
                self._config_path = ""
            self._emit("xray_state", running=False)

    def shutdown(self, timeout: float = 5.0) -> None:
        self._shutdown_requested = True
        self.stop(timeout=timeout)

    def _read_pid_file(self) -> int | None:
        try:
            payload = json.loads(self._pid_path.read_text(encoding="utf-8"))
            pid = int(payload.get("pid") or 0)
            return pid if pid > 0 else None
        except Exception:
            return None

    def _write_pid_file(self, proc: subprocess.Popen, config_path: str, binary: str) -> None:
        with contextlib.suppress(Exception):
            self.out_dir.mkdir(parents=True, exist_ok=True)
            self._pid_path.write_text(
                json.dumps(
                    {
                        "pid": int(proc.pid),
                        "binary": str(binary),
                        "config": str(config_path),
                        "started_at": time.time(),
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )

    def _unlink_pid_file(self) -> None:
        with contextlib.suppress(Exception):
            self._pid_path.unlink(missing_ok=True)

    def _cleanup_stale_processes(self) -> None:
        stale_pid = self._read_pid_file()
        if stale_pid:
            _terminate_pid_tree(stale_pid, timeout=2.0)
            self._unlink_pid_file()
        _cleanup_stale_bundle_cores(self.root_dir, self.out_dir)

    def _assign_to_process_job(self, proc: subprocess.Popen) -> None:
        if self._shutdown_requested:
            _terminate_process_tree(proc, timeout=1.0)
            return
        if self._job_handle is None:
            self._job_handle = _create_kill_on_close_job()
        _assign_process_to_job(self._job_handle, proc)

    def _reset_process_job(self) -> None:
        if self._job_handle is not None:
            _close_windows_handle(self._job_handle)
        self._job_handle = _create_kill_on_close_job()

    def restart(self) -> bool:
        self.stop()
        return self.start()

    def probe_active_latency(self, timeout: float | None = None) -> float | None:
        if not self.is_running():
            return None
        probe_timeout = float(timeout if timeout is not None else self.config.probe_timeout_sec or 8.0)
        for host, target_port in TELEGRAM_DCS:
            latency = _socks_mtproto_latency(
                self.config.socks_host,
                int(self.config.socks_port),
                host,
                target_port,
                min(5.0, max(2.0, probe_timeout)),
            )
            if latency is not None:
                return latency
        return None

    def probe_active_download_speed(self, timeout: float | None = None) -> float | None:
        if not self.is_running():
            return None
        probe_timeout = float(timeout if timeout is not None else self.config.probe_timeout_sec or 8.0)
        speed = _xray_download_speed(
            self.config.socks_host,
            int(self.config.socks_port),
            min(15.0, max(8.0, probe_timeout)),
            max_bytes=XRAY_ACTIVE_SPEED_TEST_BYTES,
            sample_seconds=XRAY_ACTIVE_SPEED_TEST_SECONDS,
        )
        if speed is not None and speed > 0:
            self.active_download_kbps = float(speed)
            self.active_download_measured_at = time.time()
            if self.active_result is not None:
                self.active_result.download_kbps = max(float(self.active_result.download_kbps or 0.0), float(speed))
            return float(speed)
        return None

    def refresh(self, cancel_event: threading.Event | None = None) -> None:
        """Полная проверка в две фазы.

        Home Check уже проверил скорость. На устройстве проверяем доступ к API и DC Telegram.
        Для произвольных подписок дополнительно проверяем пропускную способность.
        """
        if self._shutdown_requested:
            raise RuntimeError("runtime_shutdown")
        if self._refresh_running.is_set():
            self._log("[xray] refresh already in progress, skipping duplicate")
            return
        self._refresh_running.set()
        self._log("[xray] fetching subscriptions")
        try:
            previous_working = list(self.last_working)
            previous_active = self.active_result
            nodes = collect_subscription_nodes(
                self._live_subscription_urls(self.config.subscription_urls),
                timeout=float(self.config.probe_timeout_sec or 8.0),
                max_servers=int(self.config.max_servers or 2000),
                log_sink=self._log,
                on_source_result=self._note_source_result,
            )
            if cancel_event and cancel_event.is_set():
                raise RuntimeError("refresh_cancelled")
            self.discovered_nodes = list(nodes)
            if not self.last_working:
                self.last_rejected = [
                    XrayProbeResult(node, False, "pending", None, 0, TELEGRAM_XRAY_PROBE_TOTAL, node.runtime)
                    for node in nodes
                ]
            self.last_error = ""
            self._log(f"[xray] parsed {len(nodes)} nodes")
            if not nodes:
                self.last_working = previous_working
                self.active_result = previous_active
                self.last_refresh_finished_at = time.time()
                self._emit(
                    "xray_refresh_complete",
                    working=len(self.last_working),
                    rejected=len(self.last_rejected),
                    total=0,
                    phase="ping",
                    candidates=0,
                    reason_counts=_reason_counts(self.last_rejected),
                )
                return

            # ---------- Фаза 1: TCP/UDP-ping предфильтр + пинг через ядро ----------
            # Система SubGenerator: сначала голый connect к (host, port) без
            # поднятия xray/sing-box — мёртвые узлы отсеиваются за секунды.
            # Дорогой SOCKS-ping с core-процессом получают только живые.
            # Это снимает нагрузку с CPU (раньше: старт-стоп процесса на каждую
            # из ~2300 нод больших подписок -> интерфейс зависал).
            tcp_timeout_phase1 = min(5.0, float(self.config.probe_timeout_sec or 8.0))
            tcp_workers_phase1 = max(1, min(32, self.config.probe_workers))
            self._log(
                f"[xray] TCP/UDP-ping prefilter: {len(nodes)} nodes, "
                f"timeout={tcp_timeout_phase1}s, workers={tcp_workers_phase1} "
                f"(TCP for plain, measure-only for TLS/Reality, UDP for hy2)"
            )
            alive_nodes_phase1: list[tuple[float, XrayNode]] = []
            tcp_dead_phase1 = 0
            tcp_completed = 0
            tcp_started_phase1 = time.monotonic()
            with ThreadPoolExecutor(max_workers=tcp_workers_phase1, thread_name_prefix="tcp-ping") as tcp_exec:
                tcp_futures = {tcp_exec.submit(_tcp_udp_ping_result, n, tcp_timeout_phase1): n for n in nodes}
                for tcp_f in as_completed(tcp_futures):
                    if cancel_event and cancel_event.is_set():
                        raise RuntimeError("refresh_cancelled")
                    n = tcp_futures[tcp_f]
                    tcp_completed += 1
                    self._emit(
                        "xray_probe_progress",
                        index=tcp_completed,
                        total=len(nodes),
                        node=n.title(),
                        phase="tcp",
                    )
                    alive, order_latency = tcp_f.result()
                    if alive:
                        alive_nodes_phase1.append((order_latency if order_latency is not None else float("inf"), n))
                    else:
                        tcp_dead_phase1 += 1
            # Сортировка (система SubGenerator): узлы с быстрым TCP-коннектом
            # проверяются первыми — лучший по пингу узел начинает работать
            # раньше, медленные и «непро pingуемые» TLS-ноды — в конце очереди.
            alive_nodes_phase1.sort(key=lambda pair: pair[0])
            alive_list_phase1 = [n for _, n in alive_nodes_phase1]
            self._log(
                f"[xray] TCP/UDP-ping done in {time.monotonic() - tcp_started_phase1:.1f}s: "
                f"{len(alive_list_phase1)} alive, {tcp_dead_phase1} dead (filtered out before core-ping)"
            )

            # TCP-мёртвые узлы сразу в rejected — они не пойдут в дорогой пинг.
            alive_keys_phase1 = {n.key for n in alive_list_phase1}
            tcp_rejected = [
                XrayProbeResult(n, False, "tcp_ping_failed", None, 0, 1, n.runtime)
                for n in nodes if n.key not in alive_keys_phase1
            ]
            nodes_for_ping = alive_list_phase1

            if not nodes_for_ping:
                self._log("[xray] TCP/UDP-ping: живых узлов не осталось")
                with self._lock:
                    self.ping_candidates = []
                    self.last_rejected = list(tcp_rejected)
                    self.last_refresh_finished_at = time.time()
                    if self.active_result is None:
                        self.last_error = _reason_summary(self.last_rejected) or "No accepted xray/sing-box nodes"
                self._export_results()
                self._emit(
                    "xray_refresh_complete",
                    working=len(self.last_working),
                    rejected=len(tcp_rejected),
                    total=len(nodes),
                    phase="ping",
                    candidates=0,
                    reason_counts={"tcp_ping_failed": len(tcp_rejected)},
                )
                return

            client_only = self.config.subscription_urls == DEFAULT_XRAY_SUBSCRIPTIONS
            ping_outcomes: list[XrayProbeResult] = list(tcp_rejected)
            completed = 0
            workers = min(8, max(1, self.config.probe_workers))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="xray-ping") as executor:
                futures = {executor.submit(self._probe_node_ping, node): node for node in nodes_for_ping}
                for future in as_completed(futures):
                    if cancel_event and cancel_event.is_set():
                        raise RuntimeError("refresh_cancelled")
                    node = futures[future]
                    completed += 1
                    self._emit("xray_probe_progress", index=completed, total=len(nodes_for_ping), node=node.title(), phase="ping")
                    outcome = future.result()
                    ping_outcomes.append(outcome)
                    if (client_only and outcome.accepted and not self.is_running()
                            and not self._shutdown_requested and not self.config.manual_upstream_url):
                        try:
                            self._start_node(node, self.config.socks_port)
                            self.active_result = outcome
                            self._emit("xray_state", running=True, endpoint=self.config.endpoint)
                        except Exception as exc:
                            self._log(f"[xray] start failed: {exc}")
                    status = "ok" if outcome.accepted else outcome.reason
                    latency = f"{outcome.latency_ms:.0f}ms" if outcome.latency_ms is not None else "-"
                    self._log(f"[xray] ping {node.protocol} {node.host}:{node.port} -> {status} {latency}")

            ping_accepted = sorted(
                (item for item in ping_outcomes if item.accepted),
                key=lambda item: (float("inf") if item.latency_ms is None else float(item.latency_ms)),
            )
            with self._lock:
                self.ping_candidates = ping_accepted
                self.last_rejected = [item for item in ping_outcomes if not item.accepted]

            self._log(
                f"[xray] phase 1 done: {len(self.ping_candidates)}/{len(nodes)} passed ping "
                f"(TCP-ping filtered {len(tcp_rejected)} dead)"
            )

            # Сразу включаем конфигурацию с лучшим пингом, пока идёт стресс-тест.
            if not client_only and self.ping_candidates and not self.is_running():
                best_ping = self.ping_candidates[0]
                self.active_result = best_ping
                self.last_error = ""
                try:
                    self._start_node(best_ping.node, int(self.config.socks_port))
                    self._emit("xray_state", running=True, endpoint=self.config.endpoint)
                    self._log(f"[xray] started best-ping node {best_ping.node.title()} ({best_ping.latency_ms:.0f}ms)")
                except Exception as exc:
                    self.last_error = str(exc)
                    self._log(f"[xray] start failed for best-ping node: {exc}")
                    self._emit("xray_state", running=False, error=str(exc))

            self._emit(
                "xray_refresh_complete",
                working=len(self.ping_candidates),
                rejected=len(self.last_rejected),
                total=len(nodes),
                phase="ping",
                candidates=len(self.ping_candidates),
                reason_counts=_reason_counts(self.last_rejected),
            )

            if not self.ping_candidates:
                self.last_working = previous_working
                self.active_result = previous_active
                self.last_refresh_finished_at = time.time()
                if self.active_result is None:
                    self.last_error = _reason_summary(self.last_rejected) or "No accepted xray/sing-box nodes"
                else:
                    self.last_error = ""
                self._export_results()
                return

            # Home Check already measured throughput. Only verify Telegram locally.
            if client_only:
                stress_outcomes = list(ping_accepted)
                for item in stress_outcomes:
                    item.fully_checked = True
            else:
                stress_outcomes: list[XrayProbeResult] = []
                completed = 0
                all_stress_nodes = [item.node for item in self.ping_candidates]
                stress_limit = max(0, int(getattr(self.config, "stress_limit", 0) or 0))
                if stress_limit > 0 and len(all_stress_nodes) > stress_limit:
                    self._log(
                        f"[xray] stress limited to top {stress_limit} of {len(all_stress_nodes)} "
                        f"ping candidates (stress_limit)"
                    )
                    stress_nodes = all_stress_nodes[:stress_limit]
                else:
                    stress_nodes = all_stress_nodes
                workers = max(1, int(self.config.probe_workers or 1))
                with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="xray-stress") as executor:
                    futures = {executor.submit(self._stress_probe_node, node): node for node in stress_nodes}
                    for future in as_completed(futures):
                        if cancel_event and cancel_event.is_set():
                            raise RuntimeError("refresh_cancelled")
                        node = futures[future]
                        completed += 1
                        self._emit(
                            "xray_stress_progress",
                            index=completed,
                            total=len(stress_nodes),
                            node=node.title(),
                            accepted=False,
                            reason="stress",
                            latency_ms=None,
                            download_kbps=None,
                            phase="client" if client_only else "stress",
                        )
                        outcome = future.result()
                        stress_outcomes.append(outcome)
                        status = "ok" if outcome.accepted else outcome.reason
                        latency = f"{outcome.latency_ms:.0f}ms" if outcome.latency_ms is not None else "-"
                        speed = f"{outcome.download_kbps:.0f}K" if outcome.download_kbps is not None else "-"
                        self._log(f"[xray] stress {node.protocol} {node.host}:{node.port} -> {status} {latency} {speed}")

            new_working = sorted(
                (item for item in stress_outcomes if item.accepted),
                key=_xray_result_sort_key,
            )
            stress_rejected = [item for item in stress_outcomes if not item.accepted]
            ping_rejected = [item for item in ping_outcomes if not item.accepted]
            new_rejected = ping_rejected + stress_rejected
            with self._lock:
                if new_working:
                    self.last_working = new_working
                    self.last_rejected = new_rejected
                    self._select_active_result(advance_round_robin=True)
                else:
                    self.last_working = previous_working
                    self.last_rejected = new_rejected
                    # Не выключаем уже запущенную ноду (например, включённую
                    # сразу после Фазы 1 по лучшему пингу), даже если стресс-тест
                    # её отклонил. previous_active сохраняется только если нода
                    # не была выбрана из ping-кандидатов.
                    if self.is_running() and self.active_result is not None:
                        self._log(
                            f"[xray] stress rejected all; keeping running node "
                            f"{self.active_result.node.title()} ({self.active_result.reason})"
                        )
                    else:
                        self.active_result = previous_active
                if not new_working and self.active_result is None:
                    self.last_error = _reason_summary(self.last_rejected) or "No accepted xray/sing-box nodes"
                else:
                    self.last_error = ""
                self.last_refresh_finished_at = time.time()
                self._export_results()
            self._emit(
                "xray_refresh_complete",
                working=len(self.last_working),
                rejected=len(self.last_rejected),
                total=len(nodes),
                phase="client" if client_only else "stress",
                candidates=len(self.ping_candidates),
                reason_counts=_reason_counts(self.last_rejected),
            )
            # Если после стресса выбранный fully-checked узел отличается от того,
            # что уже запущен (например, был включён ping-кандидат по Фазе 1) —
            # переключаемся на него.
            if new_working and self.active_result is not None:
                if self._shutdown_requested or (cancel_event and cancel_event.is_set()):
                    return
                if self.is_running():
                    running_key = getattr(self._running_node, "key", None)
                    if self.active_result.node.key == running_key:
                        return
                    if self.active_result.node.key != running_key:
                        self._log(
                            f"[xray] switching to fully-checked node "
                            f"{self.active_result.node.title()} (latency "
                            f"{self.active_result.latency_ms:.0f}ms)"
                        )
                        self.stop()
                try:
                    self._start_node(self.active_result.node, int(self.config.socks_port))
                    self._emit("xray_state", running=True, endpoint=self.config.endpoint)
                except Exception as exc:
                    self.last_error = str(exc)
                    self._log(f"[xray] start failed after stress: {exc}")
                    self._emit("xray_state", running=False, error=str(exc))
        finally:
            self._refresh_running.clear()

    def quick_sort_by_ping(self, cancel_event: threading.Event | None = None) -> int:
        if self._shutdown_requested:
            return len(self.last_working)
        if self._refresh_running.is_set():
            self._log("[xray] refresh already in progress, skipping quick sort")
            return len(self.last_working)
        self._refresh_running.set()
        try:
            with self._lock:
                # Проверяем весь найденный пул (discovered_nodes), а не только принятые ноды.
                nodes = list(self.discovered_nodes)
                if not nodes:
                    nodes = [item.node for item in self.last_working]
                    if not nodes:
                        nodes = [item.node for item in self.ping_candidates]
            if not nodes:
                # Пула нет — запускаем полный refresh (guard временно снимаем, чтобы
                # не заблокировать собственный вызов refresh()).
                self._refresh_running.clear()
                self.refresh(cancel_event=cancel_event)
                return len(self.last_working)

            self._log(f"[xray] quick ping sort for {len(nodes)} nodes")
            # TCP/UDP-ping предфильтр (система SubGenerator): мёртвые узлы
            # отсеиваются до поднятия core-процессов; живые сортируются по
            # латентности TCP-коннекта.
            tcp_timeout = min(5.0, float(self.config.probe_timeout_sec or 8.0))
            tcp_workers = max(1, min(32, self.config.probe_workers))
            self._log(
                f"[xray] TCP/UDP-ping prefilter: {len(nodes)} nodes, "
                f"timeout={tcp_timeout}s, workers={tcp_workers}"
            )
            alive_pairs: list[tuple[float, XrayNode]] = []
            tcp_dead = 0
            tcp_started = time.monotonic()
            with ThreadPoolExecutor(max_workers=tcp_workers, thread_name_prefix="tcp-ping") as tcp_executor:
                tcp_futures = {tcp_executor.submit(_tcp_udp_ping_result, node, tcp_timeout): node for node in nodes}
                for tcp_future in as_completed(tcp_futures):
                    if cancel_event and cancel_event.is_set():
                        raise RuntimeError("refresh_cancelled")
                    node = tcp_futures[tcp_future]
                    alive, order_latency = tcp_future.result()
                    if alive:
                        alive_pairs.append((order_latency if order_latency is not None else float("inf"), node))
                    else:
                        tcp_dead += 1
            alive_pairs.sort(key=lambda pair: pair[0])
            alive_nodes = [n for _, n in alive_pairs]
            self._log(
                f"[xray] TCP/UDP-ping done in {time.monotonic() - tcp_started:.1f}s: "
                f"{len(alive_nodes)} alive, {tcp_dead} dead"
            )
            if not alive_nodes:
                self._log("[xray] TCP/UDP-ping: живых узлов не осталось")
                with self._lock:
                    self.ping_candidates = []
                    self.last_rejected = [
                        XrayProbeResult(node, False, "tcp_ping_failed", None, 0, 1, node.runtime)
                        for node in nodes
                    ]
                    self.last_refresh_finished_at = time.time()
                self._emit(
                    "xray_refresh_complete",
                    working=len(self.last_working),
                    rejected=len(nodes),
                    total=len(nodes),
                    phase="ping",
                    candidates=0,
                    reason_counts={"tcp_ping_failed": len(nodes)},
                )
                return 0
            alive_keys = {n.key for n in alive_nodes}
            tcp_rejected = [
                XrayProbeResult(node, False, "tcp_ping_failed", None, 0, 1, node.runtime)
                for node in nodes if node.key not in alive_keys
            ]
            nodes = alive_nodes

            previous_active = self.active_result
            outcomes: list[XrayProbeResult] = list(tcp_rejected)
            workers = min(8, max(1, self.config.probe_workers))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="xray-ping") as executor:

                futures = {executor.submit(self._probe_node_ping, node): node for node in nodes}
                completed = 0
                for future in as_completed(futures):
                    if cancel_event and cancel_event.is_set():
                        raise RuntimeError("refresh_cancelled")
                    node = futures[future]
                    completed += 1
                    self._emit("xray_probe_progress", index=completed, total=len(nodes), node=node.title(), phase="ping")
                    outcome = future.result()
                    outcomes.append(outcome)
                    status = "ok" if outcome.accepted else outcome.reason
                    latency = f"{outcome.latency_ms:.0f}ms" if outcome.latency_ms is not None else "-"
                    self._log(f"[xray] quick {node.protocol} {node.host}:{node.port} -> {status} {latency}")

            with self._lock:
                # Быстрая ping-сортировка НЕ трогает last_working (там только
                # полностью проверенные). Она обновляет ping_candidates и при
                # необходимости переключает активную ноду на лучший пинг.
                old_rejected = [
                    item
                    for item in self.last_rejected
                    if item.reason not in ("quick_ping_failed", "tcp_ping_failed")
                ]
                new_candidates = sorted(
                    (item for item in outcomes if item.accepted),
                    key=lambda item: (float("inf") if item.latency_ms is None else float(item.latency_ms)),
                )
                self.ping_candidates = new_candidates
                self.last_rejected = old_rejected + [item for item in outcomes if not item.accepted]
                if new_candidates:
                    best = new_candidates[0]
                    if self.active_result is None or (
                        best.latency_ms is not None
                        and (self.active_result.latency_ms is None or best.latency_ms < float(self.active_result.latency_ms))
                        and best.node.key != self.active_result.node.key
                    ):
                        self.active_result = best
                        if self.is_running():
                            if self._shutdown_requested or (cancel_event and cancel_event.is_set()):
                                return len(self.last_working)
                            self.stop()
                            self._start_node(best.node, int(self.config.socks_port))
                            self._emit("xray_state", running=True, endpoint=self.config.endpoint)
                            self._log(f"[xray] switched to best-ping node {best.node.title()} ({best.latency_ms:.0f}ms)")
                else:
                    self.active_result = previous_active
                    self.last_error = _reason_summary([item for item in outcomes if not item.accepted]) or self.last_error
                self.last_refresh_finished_at = time.time()
            self._emit(
                "xray_refresh_complete",
                working=len(self.last_working),
                rejected=len(self.last_rejected),
                total=len(nodes),
                phase="ping",
                candidates=len(self.ping_candidates),
                reason_counts=_reason_counts(self.last_rejected),
            )
            return len(self.last_working)
        finally:
            self._refresh_running.clear()

    def stress_test(
        self,
        *,
        limit: int = 24,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Стресс-тест vless/vmess/trojan/ss узлов (xray/sing-box).

        Для каждого кандидата поднимает временный локальный core на свободном
        порту и прогоняет несколько раундов проверки: доступность Telegram
        (HEAD api.telegram.org + MTProto DC) и спид-тест (M-Lab NDT7 с fallback
        на speed.cloudflare.com). Узел считается стабильным, если минимум
        (rounds - 1) раундов успешны. Медиа-проверка (загрузка/выгрузка в
        Telegram) выполняется на уровне AppRuntime через with_node_process.

        Эмитит события xray_stress_started / xray_stress_progress; финальное
        xray_stress_finished эмитит AppRuntime (добавляет счётчик media_probed).
        """
        if self._shutdown_requested:
            raise RuntimeError("runtime_shutdown")
        if self._refresh_running.is_set():
            self._log("[xray] refresh in progress, skipping stress test")
            return {"total": 0, "stable": [], "rejected": 0, "error": "refresh_in_progress"}
        with self._lock:
            nodes = list(self.discovered_nodes)
            if not nodes:
                nodes = [item.node for item in self.last_working]
        if not nodes:
            return {"total": 0, "stable": [], "rejected": 0}

        nodes = nodes[: max(1, min(int(limit or 24), len(nodes)))]
        self._emit("xray_stress_started", total=len(nodes))
        self._log(f"[xray] stress test for {len(nodes)} nodes")
        outcomes: list[XrayProbeResult] = []
        completed = 0
        workers = max(1, int(self.config.probe_workers or 1))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="xray-stress") as executor:
            futures = {executor.submit(self._stress_probe_node, node): node for node in nodes}
            for future in as_completed(futures):
                if cancel_event and cancel_event.is_set():
                    raise RuntimeError("refresh_cancelled")
                node = futures[future]
                outcome = future.result()
                outcomes.append(outcome)
                completed += 1
                self._emit(
                    "xray_stress_progress",
                    index=completed,
                    total=len(nodes),
                    node=node.title(),
                    accepted=outcome.accepted,
                    reason=outcome.reason,
                    latency_ms=outcome.latency_ms,
                    download_kbps=outcome.download_kbps,
                )
                status = "ok" if outcome.accepted else outcome.reason
                latency = f"{outcome.latency_ms:.0f}ms" if outcome.latency_ms is not None else "-"
                self._log(f"[xray-stress] {node.protocol} {node.host}:{node.port} -> {status} {latency}")

        with self._lock:
            stable = sorted((item for item in outcomes if item.accepted), key=_xray_result_sort_key)
            rejected = [item for item in outcomes if not item.accepted]
            if not stable or len(rejected) * 5 >= len(outcomes) * 3:
                return {"total":len(nodes), "stable":stable, "rejected":len(rejected), "preserved":True}
            tested = {item.node.key for item in outcomes}
            self.last_working = stable + [item for item in self.last_working if item.node.key not in tested]
            self.last_rejected = rejected + [item for item in self.last_rejected if item.node.key not in tested]
            self._select_active_result(advance_round_robin=True)
            self._export_results()
        return {"total": len(nodes), "stable": stable, "rejected": len(rejected)}

    def _stress_probe_node(self, node: XrayNode) -> XrayProbeResult:
        if self._shutdown_requested:
            return XrayProbeResult(node, False, "runtime_shutdown", None, 0, 0, node.runtime)
        binary = self._binary_for_node(node)
        if not binary:
            return XrayProbeResult(node, False, f"{node.runtime} binary not found", None, 0, 0, node.runtime)
        port = _find_free_port()
        config_path = ""
        proc: subprocess.Popen | None = None
        started_at = time.monotonic()
        rounds = 3
        try:
            config_path = _write_temp_config(self._build_config(node, port))
            proc = subprocess.Popen(
                [binary, "run", "-c", config_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_subprocess_probe_flags(),  # пониженный приоритет: не конкурируем с UI
            )
            self._assign_to_process_job(proc)
            time.sleep(0.8)
            if proc.poll() is not None:
                return XrayProbeResult(node, False, "core exited", None, 0, rounds, node.runtime)
            timeout = float(self.config.probe_timeout_sec or 8.0)
            round_ok = 0
            latencies: list[float] = []
            speeds: list[float] = []
            upload_speeds: list[float] = []
            # --- Система SubGenerator (без DPI): telegram_pro + route ---
            # Стресс-тест дополняется проверкой через DC Telegram:
            # connect (tcp-ping req_pq_multi до 5 DC) + auth (req_pq -> resPQ)
            # + upload 4 МБ в api.telegram.org -> telegram_score; плюс серия
            # RTT-замеров (avg/p95/jitter/loss) до выбранного DC.
            tg = socks5_telegram_pro("127.0.0.1", port, timeout=min(5.0, timeout))
            if not tg.connect:
                return XrayProbeResult(node, False, "telegram_dc_unreachable", None, 0, rounds, node.runtime, fully_checked=True)
            if not tg.auth:
                return XrayProbeResult(
                    node, False, "mtproto_auth_failed", tg.connect_ms, 0, rounds, node.runtime,
                    dc_latency_ms=tg.connect_ms, telegram_score=tg.telegram_score,
                    tg_connect_ms=tg.connect_ms, tg_auth_ok=False,
                    tg_upload_kbps=tg.upload_kbps, fully_checked=True,
                )
            route = socks5_route_series(
                "127.0.0.1", port, dc_id=tg.dc_id, probes=6, timeout=min(4.0, timeout),
            )
            for _ in range(rounds):
                head_result = _socks_https_head_status("127.0.0.1", port, *TELEGRAM_API_HEAD_TARGET, timeout)
                if head_result is None or head_result[0] not in (200, 302):
                    continue
                dc_latency: float | None = None
                for host, target_port in TELEGRAM_DCS:
                    latency = _socks_mtproto_latency("127.0.0.1", port, host, target_port, timeout)
                    if latency is not None:
                        dc_latency = latency
                        break
                if dc_latency is None:
                    continue
                ndt7 = _mlab_ndt7_download_kbps("127.0.0.1", port, timeout)
                if ndt7 is None:
                    ndt7 = _xray_download_speed("127.0.0.1", port, timeout)
                if ndt7 is not None and ndt7 > 0:
                    speeds.append(ndt7)
                up = _xray_upload_speed("127.0.0.1", port, timeout)
                if up is not None and up > 0:
                    upload_speeds.append(up)
                latencies.append(dc_latency)
                round_ok += 1
                time.sleep(0.2)
            accepted = round_ok >= (rounds - 1)
            download_kbps = sorted(speeds)[len(speeds) // 2] if speeds else None
            upload_kbps = sorted(upload_speeds)[len(upload_speeds) // 2] if upload_speeds else None
            min_latency = min(latencies) if latencies else None
            # Отбрасываем конфиги, у которых скорость загрузки ИЛИ выгрузки
            # ниже минимального порога (2 МБ/с).
            if accepted and download_kbps is not None and download_kbps < XRAY_MIN_MEDIA_KBPS:
                accepted = False
                reason = "slow_download"
            elif accepted and upload_kbps is not None and upload_kbps < XRAY_MIN_MEDIA_KBPS:
                accepted = False
                reason = "slow_upload"
            elif accepted and tg.telegram_score < 60.0:
                # connect + auth дают ровно 60; ниже — значит что-то из них
                # не выполнено (страховка) — как в SubGenerator.
                accepted = False
                reason = "telegram_score_low"
            else:
                reason = "ready" if accepted else ("stress_unstable" if round_ok > 0 else "stress_failed")
            return XrayProbeResult(
                node,
                accepted,
                reason,
                min_latency,
                round_ok,
                rounds,
                node.runtime,
                dc_latency_ms=min_latency,
                download_kbps=download_kbps,
                upload_kbps=upload_kbps,
                telegram_score=tg.telegram_score,
                tg_connect_ms=tg.connect_ms,
                tg_auth_ok=tg.auth,
                tg_upload_kbps=tg.upload_kbps,
                route_avg_ms=route.ping_avg,
                route_p95_ms=route.ping_p95,
                route_jitter_ms=route.jitter,
                route_loss=route.loss,
                fully_checked=True,
            )
        except Exception as exc:
            return XrayProbeResult(node, False, str(exc), None, 0, rounds, node.runtime)
        finally:
            if proc is not None and proc.poll() is None:
                _terminate_process_tree(proc, timeout=max(0.2, 2.0 - (time.monotonic() - started_at)))
            if config_path:
                with contextlib.suppress(Exception):
                    Path(config_path).unlink(missing_ok=True)

    def with_node_process(self, node: XrayNode, fn: Callable[[str, int], Any]) -> Any:
        """Поднимает временный core-процесс ноды на свободном порту, вызывает
        fn(host, port), затем убивает процесс. Используется для медиа-проверки
        (upload/download в Telegram) через локальный SOCKS5 во время стресс-теста.
        """
        binary = self._binary_for_node(node)
        if not binary:
            raise RuntimeError(f"{node.runtime} binary not found")
        port = _find_free_port()
        config_path = ""
        proc: subprocess.Popen | None = None
        started_at = time.monotonic()
        try:
            config_path = _write_temp_config(self._build_config(node, port))
            proc = subprocess.Popen(
                [binary, "run", "-c", config_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_subprocess_probe_flags(),  # пониженный приоритет: не конкурируем с UI
            )
            self._assign_to_process_job(proc)
            time.sleep(0.8)
            if proc.poll() is not None:
                raise RuntimeError(f"{node.runtime} exited during startup")
            return fn("127.0.0.1", port)
        finally:
            if proc is not None and proc.poll() is None:
                _terminate_process_tree(proc, timeout=max(0.2, 2.0 - (time.monotonic() - started_at)))
            if config_path:
                with contextlib.suppress(Exception):
                    Path(config_path).unlink(missing_ok=True)

    def snapshot(self) -> dict[str, Any]:
        rows = [item.row() for item in self.last_working]
        rejected_rows = [item.row() for item in self.last_rejected]
        pool_rows = rows + rejected_rows
        active = self.active_result.row() if self.active_result else None
        running = self.is_running()
        if active:
            latency_value = active.get("latency_ms")
            latency = ""
            if latency_value is not None:
                latency_number = float(latency_value)
                latency = f" · {'<1' if latency_number < 1 else str(int(round(latency_number)))} ms"
            active_text = (
                f"{active.get('protocol')} via {active.get('runtime')} · "
                f"{active.get('host')}:{active.get('port')} · {active.get('name')}{latency}"
            )
        else:
            active_text = ""
        return {
            "mode": "xray_core",
            "running": running,
            "local_running": running,
            "local_tg_url": self.local_tg_url,
            "local_url": self.local_proxy_url,
            "endpoint": self.config.endpoint,
            "status_text": "sing-box активен" if running else (self.last_error or ("sing-box ожидает перезапуск" if self.active_result else "sing-box остановлен")),
            "best_proxy": active_text,

            "active_node": active,
            "pool_rows": pool_rows,
            "xray_rejected_rows": rejected_rows,
            "ping_candidate_rows": [item.row() for item in self.ping_candidates],
            "working_count": len(rows),
            "ping_candidate_count": len(self.ping_candidates),
            "discovered_count": len(self.discovered_nodes),
            "rejected_count": len(rejected_rows),
            "unique_count": len(pool_rows),
            "balancer_strategy": _normalize_selection_strategy(self.config.selection_strategy),
            "manual_upstream_url": self.config.manual_upstream_url,
            "last_refresh_finished_at": self.last_refresh_finished_at,
            "active_download_kbps": self.active_download_kbps,
            "active_download_measured_at": self.active_download_measured_at,
            "reason_counts": _reason_counts(self.last_rejected),
            "xray_binary_found": bool(_resolve_binary(self.config.xray_binary_path, self.root_dir, "xray")),
            "sing_box_binary_found": bool(_resolve_binary(self.config.sing_box_binary_path, self.root_dir, "sing-box")),
        }

    def update_selection(self, selection_strategy: str, manual_upstream_url: str = "", *, restart: bool = True) -> None:
        with self._lock:
            self.config.selection_strategy = _normalize_selection_strategy(selection_strategy)
            self.config.manual_upstream_url = str(manual_upstream_url or "").strip()
            if self.config.manual_upstream_url and self.last_working and self._find_working_by_url(self.config.manual_upstream_url) is None:
                raise ValueError("xray node not found in accepted list")
            previous = self.active_result.node.key if self.active_result else None
            self._select_active_result(advance_round_robin=True)
            current = self.active_result.node.key if self.active_result else None
            if restart and previous != current and self.is_running():
                self.stop()
                if self.active_result is not None:
                    self._start_node(self.active_result.node, int(self.config.socks_port))
                    self._emit("xray_state", running=True, endpoint=self.config.endpoint)

    def _find_working_by_url(self, raw_url: str) -> XrayProbeResult | None:
        raw_url = str(raw_url or "").strip()
        return next((item for item in self.last_working if item.node.raw_url == raw_url), None)

    def _best_working_result(self) -> XrayProbeResult | None:
        return min(self.last_working, key=_xray_result_sort_key) if self.last_working else None

    def _select_active_result(self, *, advance_round_robin: bool) -> XrayProbeResult | None:
        ordered = sorted(self.last_working, key=_xray_result_sort_key)
        if not ordered:
            self.active_result = None
            return None

        manual = self._find_working_by_url(self.config.manual_upstream_url)
        if manual is not None:
            self.active_result = manual
            return manual

        strategy = _normalize_selection_strategy(self.config.selection_strategy)
        if strategy == "round_robin":
            index = self._round_robin_cursor % len(ordered)
            chosen = ordered[index]
            if advance_round_robin:
                self._round_robin_cursor = (self._round_robin_cursor + 1) % max(1, len(ordered))
        elif strategy == "consistent_hash":
            session_key = f"{self.config.socks_host}:{int(self.config.socks_port)}"
            digest = hashlib.blake2b(session_key.encode("utf-8", errors="ignore"), digest_size=8).digest()
            chosen = ordered[int.from_bytes(digest, "big") % len(ordered)]
        else:
            chosen = next((item for item in ordered if item.node.key == self._sticky_key), None)
            if chosen is None:
                chosen = ordered[0]
                self._sticky_key = chosen.node.key
        self.active_result = chosen
        return chosen

    def _probe_node_ping(self, node: XrayNode) -> XrayProbeResult:
        if self._shutdown_requested:
            return XrayProbeResult(node, False, "runtime_shutdown", None, 0, 0, node.runtime)
        binary = self._binary_for_node(node)
        if not binary:
            return XrayProbeResult(node, False, f"{node.runtime} binary not found", None, 0, 0, node.runtime)
        port = _find_free_port()
        config_path = ""
        proc: subprocess.Popen | None = None
        started_at = time.monotonic()
        try:
            config_path = _write_temp_config(self._build_config(node, port))
            proc = subprocess.Popen(
                [binary, "run", "-c", config_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_subprocess_probe_flags(),  # пониженный приоритет: не конкурируем с UI
            )
            self._assign_to_process_job(proc)
            time.sleep(0.2)
            if proc.poll() is not None:
                return XrayProbeResult(node, False, "core exited", None, 0, len(GSTATIC_GENERATE_204) + len(IP_SB_IP), node.runtime)
            timeout = min(4.0, float(self.config.probe_timeout_sec) / 2)
            # A proxy must reach Telegram from this device, without a bulk transfer.
            head = _socks_https_head_status("127.0.0.1", port, *TELEGRAM_API_HEAD_TARGET, timeout)
            if not head or head[0] not in (200, 302):
                return XrayProbeResult(node, False, "telegram_api_bad_status", None, 0, 2, node.runtime)
            for host, target_port in TELEGRAM_DCS:
                latency = _socks_mtproto_latency("127.0.0.1", port, host, target_port, timeout)
                if latency is not None:
                    return XrayProbeResult(node, True, "ready", latency, 2, 2, node.runtime,
                                           api_latency_ms=head[1], dc_latency_ms=latency)
            return XrayProbeResult(node, False, "telegram_dc_unreachable", None, 1, 2, node.runtime)
        except Exception as exc:
            return XrayProbeResult(node, False, str(exc), None, 0, len(GSTATIC_GENERATE_204) + len(IP_SB_IP), node.runtime)

        finally:
            if proc is not None and proc.poll() is None:
                _terminate_process_tree(proc, timeout=max(0.2, 2.0 - (time.monotonic() - started_at)))
            if config_path:
                with contextlib.suppress(Exception):
                    Path(config_path).unlink(missing_ok=True)

    def _start_node(self, node: XrayNode, port: int) -> None:
        if self._shutdown_requested:
            raise RuntimeError("runtime_shutdown")
        binary = self._binary_for_node(node)
        if not binary:
            raise RuntimeError(f"{node.runtime} binary not found")
        self.stop()
        config_path = _write_temp_config(self._build_config(node, port))
        self._process = subprocess.Popen(
            [binary, "run", "-c", config_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_subprocess_no_window(),
        )
        self._assign_to_process_job(self._process)
        self._config_path = config_path
        self._running_node = node
        self._write_pid_file(self._process, config_path, binary)
        time.sleep(0.5)
        if self._process.poll() is not None:
            self._unlink_pid_file()
            self._running_node = None
            raise RuntimeError(f"{node.runtime} exited during startup")

    def _build_config(self, node: XrayNode, port: int) -> dict[str, Any]:
        if node.runtime == "sing-box":
            return _sing_box_config(node, "127.0.0.1", port)
        return _xray_config(node, "127.0.0.1", port)

    def _binary_for_node(self, node: XrayNode) -> str:
        if node.runtime == "sing-box":
            return _resolve_binary(self.config.sing_box_binary_path, self.root_dir, "sing-box")
        return _resolve_binary(self.config.xray_binary_path, self.root_dir, "xray")

    def _export_results(self) -> None:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        (self.out_dir / "xray_working.json").write_text(
            json.dumps([item.row() for item in self.last_working], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        (self.out_dir / "xray_rejected.json").write_text(
            json.dumps([item.row() for item in self.last_rejected], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _load_cached_results(self) -> None:
        working_path = self.out_dir / "xray_working.json"
        rejected_path = self.out_dir / "xray_rejected.json"
        # Старые кеши (созданные до введения двухфазной проверки) в
        # xray_working.json содержат все принятые записи без поля fully_checked.
        # Такие записи — только «пропингованные» кандидаты, а не полностью
        # проверенные рабочие. Раскладываем их по соответствующим спискам, иначе
        # GUI после обновления поверх покажет всех старых «рабочих».
        loaded = self._load_result_file(working_path, accepted=True)
        self.last_working = [item for item in loaded if item.fully_checked]
        self.ping_candidates = [item for item in loaded if not item.fully_checked]
        self.last_rejected = self._load_result_file(rejected_path, accepted=False)
        if self.last_working:
            self.last_refresh_finished_at = working_path.stat().st_mtime
            self._select_active_result(advance_round_robin=False)
            self._log(
                f"[xray] loaded {len(self.last_working)} cached fully-checked nodes, "
                f"{len(self.ping_candidates)} ping candidates"
            )

    def _load_result_file(self, path: Path, *, accepted: bool) -> list[XrayProbeResult]:
        if not path.exists():
            return []
        try:
            rows = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return []
        results: list[XrayProbeResult] = []
        if not isinstance(rows, list):
            return results
        for row in rows:
            if not isinstance(row, dict):
                continue
            # Пропускаем заведомо мусорные записи: падение NDT7 (UnboundLocalError
            # в _mlab_fetch_target, исправлено) ловилось except и писало reason с
            # текстом исключения, а не причину отклонения узла.
            reason = str(row.get("reason") or "")
            if reason.startswith("cannot access local variable") or "is not associated with a value" in reason:
                continue
            result = _result_from_row(row, accepted=accepted)
            if result is not None and result.node.source_url in self.config.subscription_urls:
                results.append(result)
        return sorted(results, key=_xray_result_sort_key)

    def _log(self, message: str) -> None:
        if self.log_sink is not None:
            self.log_sink(str(message))

    def _emit(self, event_name: str, **payload: Any) -> None:
        if self.event_sink is not None:
            self.event_sink(event_name, payload)

    def _live_subscription_urls(self, urls: list[str]) -> list[str]:
        """Возвращает подписки без тех, что сейчас в cooldown как «мёртвые»."""
        now = time.time()
        live: list[str] = []
        for url in urls:
            clean = str(url or "").strip()
            if not clean:
                continue
            dead_until = self._source_dead_until.get(clean, 0.0)
            if dead_until > now:
                self._log(
                    f"[xray] subscription {clean} marked dead, skipped "
                    f"({max(0.0, dead_until - now):.0f}s remaining)"
                )
                continue
            live.append(clean)
        return live

    def _note_source_result(self, source_url: str, *, ok: bool) -> None:
        """Ведёт счёт последовательных неудач источника; после N подряд — cooldown."""
        clean = str(source_url or "").strip()
        if not clean:
            return
        now = time.time()
        if ok:
            if clean in self._source_failures:
                del self._source_failures[clean]
            if clean in self._source_dead_until:
                del self._source_dead_until[clean]
            return
        failures = self._source_failures.get(clean, 0) + 1
        self._source_failures[clean] = failures
        if failures >= XRAY_DEAD_SOURCE_FAILURES:
            self._source_dead_until[clean] = now + XRAY_DEAD_SOURCE_COOLDOWN_SEC
            self._log(
                f"[xray] subscription {clean} marked dead after {failures} consecutive failures, "
                f"cooldown {XRAY_DEAD_SOURCE_COOLDOWN_SEC:.0f}s"
            )


# Максимум потоков для параллельной загрузки подписок. Fetch источника —
# сетевой (3 таймаута × 2 SSL-контекста × до 5 зеркал), поэтому узкое место
# не CPU; 16 потоков дают многократное ускорение при нескольких источниках.
XRAY_SUBSCRIPTION_FETCH_WORKERS = 16


def _collect_from_source(
    source_url: str,
    *,
    timeout: float,
    per_source_limit: int,
    log_sink: Callable[[str], None] | None,
    on_source_result: Callable[[str, bool], None] | None,
) -> list[XrayNode]:
    try:
        text = _fetch_text(source_url, timeout=timeout, log_sink=log_sink)
    except Exception:
        # Ошибка источника фиксируется через on_source_result (cooldown,
        # лог) на стороне вызывающего.
        return []

    source_nodes: list[XrayNode] = []
    source_added = 0

    for raw in _subscription_lines(text):
        try:
            node = parse_node_link(raw, source_url=source_url)
        except Exception as exc:
            if log_sink is not None:
                log_sink(
                    f"[xray] bad node skipped from {source_url}: "
                    f"{type(exc).__name__}: {exc}"
                )
            continue

        if node is None:
            continue

        source_nodes.append(node)
        source_added += 1

        if per_source_limit > 0 and source_added >= per_source_limit:
            break

    if on_source_result is not None:
        on_source_result(source_url, ok=True)

    return source_nodes

def collect_subscription_nodes(
    urls: list[str],
    *,
    timeout: float,
    max_servers: int,
    log_sink: Callable[[str], None] | None = None,
    on_source_result: Callable[[str, bool], None] | None = None,
) -> list[XrayNode]:
    nodes: dict[tuple[str, str, int, str], XrayNode] = {}
    source_urls = [str(url).strip() for url in urls if str(url).strip()]
    if not source_urls:
        return []
    per_source_limit = 0
    if max_servers > 0:
        # Не режем жёстко по источнику: при обновлении важно получить ВСЕ
        # актуальные ноды из подписок. Лимит нужен только как страховка от
        # одного гигантского источника.
        per_source_limit = max(1, int(max_servers) * 4)
    workers = max(1, min(XRAY_SUBSCRIPTION_FETCH_WORKERS, len(source_urls)))
    if workers <= 1:
        fetched = [_collect_from_source(
            source_url,
            timeout=timeout,
            per_source_limit=per_source_limit,
            log_sink=log_sink,
            on_source_result=on_source_result,
        ) for source_url in source_urls]
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="sub-fetch") as executor:
            futures = {
                executor.submit(
                    _collect_from_source,
                    source_url,
                    timeout=timeout,
                    per_source_limit=per_source_limit,
                    log_sink=log_sink,
                    on_source_result=on_source_result,
                ): source_url
                for source_url in source_urls
            }
            fetched = [future.result() for future in as_completed(futures)]
    for source_nodes in fetched:
        for node in source_nodes:
            nodes.setdefault(node.key, node)
    result = list(nodes.values())
    return result[:max_servers] if max_servers > 0 else result


def _reason_counts(results: list[XrayProbeResult]) -> dict[str, int]:
    return dict(Counter(str(item.reason or "unknown") for item in results))


def _xray_result_sort_key(item: XrayProbeResult) -> tuple[int, float, float, float, str]:
    latency = item.dc_latency_ms if item.dc_latency_ms is not None else item.latency_ms
    speed = float(item.download_kbps or 0.0)
    upload = float(item.upload_kbps or 0.0)
    speed_bucket = 0 if speed >= XRAY_GOOD_DOWNLOAD_KBPS else 1 if speed > 0 else 2
    return (
        speed_bucket,
        latency if latency is not None else 10_000_000.0,
        -speed,
        -upload,
        item.node.raw_url,
    )


def _normalize_selection_strategy(strategy: str) -> str:
    normalized = str(strategy or "").strip()
    if normalized not in {"round_robin", "consistent_hash", "sticky_session"}:
        return "sticky_session"
    return normalized


def _truthy(value: object) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "y"}


def _reason_summary(results: list[XrayProbeResult], *, limit: int = 3) -> str:
    counts = Counter(str(item.reason or "unknown") for item in results)
    if not counts:
        return ""
    parts = [f"{reason}: {count}" for reason, count in counts.most_common(limit)]
    return "No accepted nodes. " + ", ".join(parts)


def _result_from_row(row: dict[str, Any], *, accepted: bool) -> XrayProbeResult | None:
    node = parse_node_link(str(row.get("url") or ""), source_url=str(row.get("source") or "cache"))
    if node is None:
        return None
    try:
        latency = row.get("latency_ms")
        api_latency = row.get("api_latency_ms")
        dc_latency = row.get("dc_latency_ms")
        download = row.get("download_kbps")
        upload = row.get("upload_kbps")
        # Обратная совместимость: старые xray_working.json (созданные до введения
        # двухфазной проверки) не содержали поля fully_checked. Считать их
        # полностью проверенными НЕЛЬЗЯ — они прошли только быструю проверку,
        # а не полный стресс-тест. Поэтому без явного ключа fully_checked=True
        # запись считается лишь «пропингованной» (accepted, not fully_checked).
        fully_checked = bool(row.get("fully_checked", False))
        return XrayProbeResult(
            node=node,
            accepted=bool(row.get("accepted", accepted)),
            reason=str(row.get("reason") or ("ready" if accepted else "cached")),
            latency_ms=float(latency) if latency is not None else None,
            successes=int(row.get("successes") or (TELEGRAM_XRAY_PROBE_TOTAL if accepted else 0)),
            attempts=int(row.get("attempts") or TELEGRAM_XRAY_PROBE_TOTAL),
            runtime=str(row.get("runtime") or node.runtime),
            api_latency_ms=float(api_latency) if api_latency is not None else None,
            dc_latency_ms=float(dc_latency) if dc_latency is not None else None,
            download_kbps=float(download) if download is not None else None,
            upload_kbps=float(upload) if upload is not None else None,
            fully_checked=fully_checked,
        )
    except (TypeError, ValueError):
        return None


def parse_node_link(raw_url: str, *, source_url: str = "") -> XrayNode | None:
    raw_url = _sanitize_node_uri(raw_url)
    if not raw_url:
        return None
    scheme = raw_url.split(":", 1)[0].lower()
    if scheme == "vmess":
        return _parse_vmess(raw_url, source_url)
    if scheme == "ss":
        return _parse_shadowsocks(raw_url, source_url)
    if scheme in {"vless", "trojan", "hysteria", "hysteria2", "hy2"}:
        return _parse_uri_node(raw_url, source_url)
    return None


def _parse_vmess(raw_url: str, source_url: str) -> XrayNode | None:
    # Фрагмент #tag НЕ является частью base64-полезной нагрузки: без отсечения
    # декодер захватывает url-encoded имя узла, JSON ломается управляющими
    # символами и vmess-конфиги из Clash-YAML отбрасываются как «битые».
    payload = raw_url.split("://", 1)[1].split("#", 1)[0]
    decoded = _decode_base64(payload)
    try:
        data = json.loads(decoded)
    except json.JSONDecodeError:
        return None
    host = str(data.get("add") or data.get("host") or "").strip()
    port = int(data.get("port") or 0)
    uuid = str(data.get("id") or "").strip()
    if not host or not port or not uuid:
        return None
    name = str(data.get("ps") or "").strip()
    if not name:
        fragment = unquote(raw_url.split("#", 1)[1]) if "#" in raw_url else ""
        name = fragment or host
    query = {
        "security": str(data.get("tls") or data.get("security") or ""),
        "network": str(data.get("net") or "tcp"),
        "path": str(data.get("path") or ""),
        "host": str(data.get("host") or data.get("sni") or ""),
        "sni": str(data.get("sni") or ""),
        "alpn": str(data.get("alpn") or ""),
        "fp": str(data.get("fp") or ""),
    }
    return XrayNode(
        protocol="vmess",
        raw_url=raw_url,
        name=name,
        host=host,
        port=port,
        credential=uuid,
        query=query,
        source_url=source_url,
        runtime="xray",
        extra=data,
    )


def _parse_uri_node(raw_url: str, source_url: str) -> XrayNode | None:
    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return None

    protocol = parsed.scheme.lower()

    try:
        host = parsed.hostname or ""
        port = int(parsed.port or 0)
    except (ValueError, TypeError):
        return None

    credential = unquote(parsed.username or "")
    if not host or not port or not credential:
        return None

    query = {
        key: values[-1]
        for key, values in parse_qs(
            parsed.query,
            keep_blank_values=True,
        ).items()
    }

    name = unquote(parsed.fragment or "") or f"{protocol}://{host}:{port}"
    runtime = "sing-box" if protocol in SING_BOX_PROTOCOLS else "xray"

    if protocol == "hy2":
        protocol = "hysteria2"

    return XrayNode(
        protocol=protocol,
        raw_url=raw_url,
        name=name,
        host=host,
        port=port,
        credential=credential,
        query=query,
        source_url=source_url,
        runtime=runtime,
    )


def _parse_shadowsocks(raw_url: str, source_url: str) -> XrayNode | None:
    parsed = urlparse(raw_url)
    fragment = unquote(parsed.fragment or "")
    main = raw_url.split("://", 1)[1].split("#", 1)[0]
    main = main.split("?", 1)[0]

    method = ""
    password = ""
    host = parsed.hostname or ""
    port = int(parsed.port or 0)

    if "@" in main:
        userinfo = main.rsplit("@", 1)[0]
        decoded_userinfo = _decode_base64_plain(userinfo) if ":" not in userinfo else unquote(userinfo)
        if ":" not in decoded_userinfo:
            decoded_userinfo = unquote(userinfo)
        if ":" in decoded_userinfo:
            method, password = decoded_userinfo.split(":", 1)
    else:
        decoded = _decode_base64_plain(main)
        if "@" in decoded:
            userinfo, hostport = decoded.rsplit("@", 1)
            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
            host, port = _split_host_port(hostport, default_port=8388)

    if not host or not port or not method or not password:
        return None
    return XrayNode(
        protocol="shadowsocks",
        raw_url=raw_url,
        name=fragment or f"ss://{host}:{port}",
        host=host,
        port=port,
        credential=password,
        query={"method": method},
        source_url=source_url,
        runtime="xray",
    )


def _split_host_port(hostport: str, *, default_port: int) -> tuple[str, int]:
    value = str(hostport or "").strip()
    if value.startswith("[") and "]" in value:
        host, _, rest = value[1:].partition("]")
        port_text = rest[1:] if rest.startswith(":") else ""
        try:
            return host, int(port_text or default_port)
        except ValueError:
            return host, default_port
    host, sep, port_text = value.rpartition(":")
    if sep:
        try:
            return host, int(port_text or default_port)
        except ValueError:
            return host, default_port
    return value, default_port


def _subscription_lines(text: str) -> list[str]:
    """Извлечь список node-ссылок из тела подписки (система SubGenerator).

    Пробует несколько интерпретаций тела:
      1. текст как есть;
      2. URL-декодированный текст;
      3. base64 (однократно и многоуровневый, до 3 уровней);
      4. URL-декодированный base64.

    Для каждой интерпретации извлекаются узлы (текст -> JSON -> Clash YAML),
    и выбирается вариант с максимальным числом распознанных node-ссылок
    (приоритет у протоколов из NODE_SCHEMES, а не просто у числа строк).
    """
    text = str(text or "").strip()
    if not text:
        return []

    candidates: list[str] = []
    seen_text: set[str] = set()

    def add_candidate(value: str) -> None:
        value = str(value or "").strip()
        if value and value not in seen_text:
            seen_text.add(value)
            candidates.append(value)

    add_candidate(text)
    # URL-декодированный вариант.
    unquoted = text
    with contextlib.suppress(Exception):
        decoded_unquoted = unquote(text)
        if decoded_unquoted != text:
            unquoted = decoded_unquoted
            add_candidate(unquoted)
    # base64-варианты (в т.ч. URL-safe) и многоуровневые — и для исходного
    # текста, и для URL-декодированного (например %3D в url-encoded base64).
    for decoded in _decode_base64_multi(text):
        add_candidate(decoded)
    if unquoted != text:
        for decoded in _decode_base64_multi(unquoted):
            add_candidate(decoded)

    best: list[str] = []
    best_score = -1
    for candidate in candidates:
        lines = _node_lines_from_candidate(candidate)
        score = _candidate_score(lines)
        if score > best_score:
            best_score = score
            best = lines
    return best


def _node_lines_from_candidate(candidate: str) -> list[str]:
    """Извлечь node-ссылки из одной интерпретации тела подписки.

    Порядок: plain-text -> JSON (v2ray/sing-box конфиги) -> Clash YAML.
    Первый способ, давший ссылки, выигрывает (как в SubGenerator).
    """
    extracted: list[str] = []
    seen: set[str] = set()

    def remember(value: str) -> None:
        clean = _sanitize_node_uri(value)
        if clean and clean not in seen:
            seen.add(clean)
            extracted.append(clean)

    for value in _node_links_from_text(candidate):
        remember(value)
    if extracted:
        return extracted
    for value in _node_links_from_json(candidate):
        remember(value)
    if extracted:
        return extracted
    for value in _node_links_from_clash_yaml(candidate):
        remember(value)
    if extracted:
        return extracted
    lines: list[str] = []
    for line in candidate.replace("\r", "\n").split("\n"):
        value = _sanitize_node_uri(line)
        if value:
            lines.append(value)
    return lines


def _candidate_score(lines: list[str]) -> int:
    """Оценка кандидата: доминирует число строк с известными протоколами."""
    recognized = 0
    for line in lines:
        lowered = line.lower()
        if any(lowered.startswith(scheme) for scheme in NODE_SCHEMES):
            recognized += 1
    return recognized * 10000 + len(lines)


def _looks_like_readable_text(value: str) -> bool:
    """Отбросить бинарный мусор после декодирования base64."""
    if not value:
        return False
    if any(ord(ch) < 32 and ch not in "\r\n\t" for ch in value):
        return False
    return any(ch.isalnum() for ch in value)


def _decode_base64_multi(value: str, *, max_depth: int = 3) -> list[str]:
    """Декодировать base64, включая URL-encoded и многоуровневый.

    Возвращает список всех уникальных результатов декодирования
    (не более max_depth уровней вложенности).
    """
    results: list[str] = []
    seen: set[str] = set()

    def walk(current: str, depth: int) -> None:
        current = str(current or "").strip()
        if not current or depth > max_depth:
            return
        decoded = _decode_base64(current)
        if decoded and decoded != current and decoded not in seen:
            seen.add(decoded)
            results.append(decoded)
            walk(decoded, depth + 1)
            return
        plain = _decode_base64_plain(current)
        if (
            plain
            and plain != current
            and plain not in seen
            and _looks_like_readable_text(plain)
        ):
            seen.add(plain)
            results.append(plain)
            walk(plain, depth + 1)

    walk(value, 1)
    return results


def _fetch_text(
    url: str,
    *,
    timeout: float,
    log_sink: Callable[[str], None] | None = None,
) -> str:
    clean_url = str(url or "").strip()
    errors: list[str] = []
    context = ssl.create_default_context()
    for candidate_url in _subscription_candidate_urls(clean_url):
        headers = _subscription_headers(candidate_url)
        for current_timeout in _subscription_timeouts(timeout):
            try:
                req = Request(candidate_url, headers=headers)
                with urlopen(req, timeout=current_timeout, context=context) as resp:
                    encoding = str(resp.headers.get("Content-Encoding", "") or "")
                    return _decode_subscription_body(resp.read(), encoding=encoding)
            except HTTPError as exc:
                # HTTP 4xx/5xx — подписка недоступна/заблокирована.
                # Нет смысла перебирать все таймауты и SSL-контексты.
                marker = f"{urlparse(candidate_url).netloc or '?'}:HTTP_{exc.code}"
                if marker not in errors:
                    errors.append(marker)
                break
            except (URLError, TimeoutError, OSError, ssl.SSLError) as exc:
                marker = f"{urlparse(candidate_url).netloc or '?'}:{type(exc).__name__}"
                if marker not in errors:
                    errors.append(marker)
            except Exception as exc:
                marker = f"{urlparse(candidate_url).netloc or '?'}:{type(exc).__name__}"
                if marker not in errors:
                    errors.append(marker)
    if log_sink is not None and errors:
        log_sink(f"[xray] source fetch attempts failed {clean_url}: {' | '.join(errors[:5])}")
    raise RuntimeError("subscription fetch failed")


def _subscription_headers(url: str) -> dict[str, str]:
    # ВАЖНО: не задаём Host вручную. urllib сам выставляет корректный Host для
    # каждого запроса, включая редиректы (github.com -> raw.githubusercontent.com).
    # Ручной Host не обновляется при 302 и ломает редирект: GitHub отвечает 500.
    return {
        "Accept": "*/*",
        "Accept-Encoding": "gzip",
        "Connection": "close",
        "User-Agent": SUBSCRIPTION_USER_AGENT,
        "X-Device-Locale": "en",
        "X-Device-OS": "Windows",
    }



def _subscription_timeouts(timeout: float) -> list[float]:
    base = max(3.0, float(timeout or 8.0))
    values = [base, max(base, 15.0), max(base, 30.0)]
    out: list[float] = []
    for value in values:
        if value not in out:
            out.append(value)
    return out


def _subscription_candidate_urls(url: str) -> list[str]:
    target = str(url or "").strip()
    if not target:
        return []
    urls = [target]
    with contextlib.suppress(Exception):
        parsed = urlparse(target)
        host = str(parsed.netloc or "").strip().lower()
        parts = [part for part in str(parsed.path or "").split("/") if part]
        if host == "raw.githubusercontent.com" and len(parts) >= 5 and parts[2] == "refs" and parts[3] == "heads":
            owner = parts[0]
            repo = parts[1]
            branch = parts[4]
            tail = parts[5:]
            canonical_path = "/" + "/".join([owner, repo, branch] + tail)
            canonical = urlunsplit((parsed.scheme or "https", parsed.netloc, canonical_path, parsed.query or "", ""))
            if canonical not in urls:
                urls.append(canonical)
            jsd_path = "/gh/" + "/".join([owner, repo + "@" + branch] + tail)
            for cdn_host in ("cdn.jsdelivr.net", "gcore.jsdelivr.net", "fastly.jsdelivr.net"):
                cdn_url = urlunsplit(("https", cdn_host, jsd_path, parsed.query or "", ""))
                if cdn_url not in urls:
                    urls.append(cdn_url)
    return urls


def _decode_subscription_body(raw: bytes, *, encoding: str = "") -> str:
    data = bytes(raw or b"")
    if data[:2] == b"\x1f\x8b" or "gzip" in str(encoding or "").lower():
        with contextlib.suppress(Exception):
            data = gzip.decompress(data)
    return data.decode("utf-8", errors="replace")


def _node_links_from_text(text: str) -> list[str]:
    values: list[str] = []
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if any(stripped.lower().startswith(scheme) for scheme in NODE_SCHEMES):
            values.append(stripped)
            continue
        values.extend(match.group(0) for match in NODE_LINK_RE.finditer(stripped))
    if not values:
        values.extend(match.group(0) for match in NODE_LINK_RE.finditer(str(text or "")))
    return values


def _node_links_from_json(text: str) -> list[str]:
    raw = str(text or "").strip()
    if not raw or raw[0] not in "{[":
        return []
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return []
    links: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, str):
            links.extend(_node_links_from_text(value))
            return
        if isinstance(value, list):
            for item in value:
                walk(item)
            return
        if not isinstance(value, dict):
            return
        converted = _node_link_from_json_object(value)
        if converted:
            links.append(converted)
        for item in value.values():
            walk(item)

    walk(payload)
    return links


# ---------------------------------------------------------------------------
# Clash YAML-подписки (система SubGenerator).
#
# Многие подписки (например whitedns-sub/all.yaml) отдаются в формате
# Clash: YAML с секцией ``proxies:``. Каждый элемент — словарь с полями
# type/server/port/uuid/password/... Из него собирается обычная node-ссылка
# (vless://, trojan://, ss://, vmess://), которую понимает parse_node_link.
# ---------------------------------------------------------------------------


def _node_links_from_clash_yaml(text: str) -> list[str]:
    """Извлечь node-ссылки из Clash-формата YAML (секция ``proxies``)."""
    raw = str(text or "")
    if "proxies:" not in raw:
        return []
    proxies = _clash_yaml_proxies(raw)
    if not proxies:
        return []
    links: list[str] = []
    for item in proxies:
        if not isinstance(item, dict):
            continue
        link = _node_link_from_clash_proxy(item)
        if link:
            links.append(link)
    return links


def _clash_yaml_proxies(raw: str) -> list[dict[str, Any]]:
    """Список ``proxies`` из YAML: PyYAML (если установлен) + fallback.

    PyYAML недоступен (например, окружение без зависимости) — работает
    компактный line-based парсер стандартного Clash-формата (плоские
    ключи + один уровень вложенности ws-opts/grpc-opts/h2-opts/headers).
    """
    try:
        import yaml  # отложенный импорт: зависимость опциональна

        payload = yaml.safe_load(raw)
        if isinstance(payload, dict):
            proxies = payload.get("proxies")
            if isinstance(proxies, list):
                return [item for item in proxies if isinstance(item, dict)]
        return []
    except ImportError:
        return _clash_yaml_fallback_proxies(raw)
    except Exception:
        return []


def _clash_unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _clash_yaml_fallback_proxies(raw: str) -> list[dict[str, Any]]:
    """Минимальный парсер Clash YAML без PyYAML (стандартный плоский формат).

    Поддерживает структуру вида::

        proxies:
            - name: x
              type: vless
              server: 1.2.3.4
              port: "443"
              uuid: ...
              ws-opts:
                path: /ws
                headers:
                    Host: example.com

    Стек (indent, dict) отслеживает вложенные блоки ws-opts/headers/grpc-opts.
    Этого достаточно для подавляющего большинства Clash-подписок (включая
    whitedns). Сложные YAML-конструкции (якоря, многострочные скаляры)
    намеренно не поддерживаются — вернутся лишь разобранные элементы.
    """
    proxies: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    stack: list[tuple[int, dict[str, Any]]] = []
    in_proxies = False

    for raw_line in raw.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        line = raw_line.strip()

        if indent == 0:
            in_proxies = line == "proxies:"
            current = None
            stack = []
            continue
        if not in_proxies:
            continue

        if line == "-":
            current = {}
            proxies.append(current)
            stack = [(indent + 2, current)]
            continue
        if line.startswith("- "):
            current = {}
            proxies.append(current)
            stack = [(indent + 2, current)]
            line = line[2:].strip()

        if current is None or ":" not in line:
            continue
        key, _, value_text = line.partition(":")
        key = key.strip()
        value_text = _clash_unquote(value_text)
        key_indent = indent

        # Поднимаемся по стеку до контейнера, соответствующего отступу.
        while len(stack) > 1 and key_indent < stack[-1][0]:
            stack.pop()
        container = stack[-1][1]

        if not value_text:
            child: dict[str, Any] = {}
            container[key] = child
            stack.append((key_indent + 2, child))
            continue
        container[key] = _clash_inline_value(value_text)

    return proxies


def _clash_inline_value(value_text: str) -> Any:
    """Разобрать простое значение строки YAML: скаляр или inline-список."""
    if value_text.startswith("[") and value_text.endswith("]"):
        inner = value_text[1:-1].strip()
        if not inner:
            return []
        return [
            _clash_unquote(part.strip())
            for part in inner.split(",")
            if part.strip()
        ]
    return value_text


def _node_link_from_clash_proxy(item: dict[str, Any]) -> str:
    """Собрать node-ссылку из одного Clash-прокси."""
    try:
        proxy_type = str(item.get("type") or "").strip().lower()
        server = str(item.get("server") or item.get("host") or "").strip()
        port = int(item.get("port") or 0)
        name = str(item.get("name") or item.get("tag") or "").strip()
        if not proxy_type or not server or not port:
            return ""
        tag = quote(name, safe="")
        query = _clash_query(item)

        if proxy_type in ("vless",):
            uuid = str(item.get("uuid") or "").strip()
            if not uuid:
                return ""
            url = f"vless://{quote(uuid, safe='')}@{server}:{port}"
            if query:
                url += "?" + query
            if tag:
                url += "#" + tag
            return url

        if proxy_type in ("trojan",):
            password = str(item.get("password") or "").strip()
            if not password:
                return ""
            url = f"trojan://{quote(password, safe='')}@{server}:{port}"
            if query:
                url += "?" + query
            if tag:
                url += "#" + tag
            return url

        if proxy_type in ("ss", "shadowsocks"):
            method = str(item.get("cipher") or item.get("method") or "").strip()
            password = str(item.get("password") or "").strip()
            if not method or not password:
                return ""
            userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
            url = f"ss://{userinfo}@{server}:{port}"
            if tag:
                url += "#" + tag
            return url

        if proxy_type == "vmess":
            payload: dict[str, Any] = {
                "v": "2",
                "ps": name,
                "add": server,
                "port": str(port),
                "id": str(item.get("uuid") or ""),
                "aid": str(item.get("alterId") or item.get("aid") or "0"),
                "scy": str(item.get("cipher") or item.get("security") or "auto"),
                "net": str(item.get("network") or "tcp"),
                "type": "none",
                "tls": "" if not item.get("tls") else "tls",
            }
            host = ""
            ws_opts = item.get("ws-opts")
            if isinstance(ws_opts, dict):
                if ws_opts.get("path"):
                    payload["path"] = str(ws_opts.get("path"))
                headers = ws_opts.get("headers")
                if isinstance(headers, dict) and (headers.get("Host") or headers.get("host")):
                    host = str(headers.get("Host") or headers.get("host"))
            else:
                if item.get("ws-path"):
                    payload["path"] = str(item.get("ws-path"))
            headers = item.get("headers")
            if not host and isinstance(headers, dict):
                host = str(headers.get("Host") or headers.get("host") or "")
            if host:
                payload["host"] = host
            sni = str(item.get("servername") or item.get("sni") or "").strip()
            if sni:
                payload["sni"] = sni
            encoded = base64.urlsafe_b64encode(
                json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            url = f"vmess://{encoded}"
            if tag:
                url += "#" + tag
            return url

        return ""
    except Exception:
        return ""


def _clash_query(item: dict[str, Any]) -> str:
    """Собрать query-строку из транспортных полей Clash-прокси."""
    params: dict[str, str] = {}
    network = str(item.get("network") or "").strip().lower()
    if network and network != "tcp":
        params["type"] = network
    tls = item.get("tls")
    tls_enabled = False
    if isinstance(tls, bool):
        tls_enabled = tls
    elif tls is not None:
        tls_enabled = str(tls).strip().lower() in {"true", "1", "yes", "on"}
    if tls_enabled:
        params["security"] = "tls"
    sni = str(item.get("servername") or item.get("sni") or "").strip()
    if sni:
        params["sni"] = sni
    alpn = item.get("alpn")
    if alpn:
        params["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
    fp = str(item.get("client-fingerprint") or "").strip()
    if fp:
        params["fp"] = fp
    if item.get("skip-cert-verify") is True:
        params["allowInsecure"] = "1"
    ws_opts = item.get("ws-opts")
    if isinstance(ws_opts, dict):
        if ws_opts.get("path"):
            params["path"] = str(ws_opts.get("path"))
        headers = ws_opts.get("headers")
        if isinstance(headers, dict) and (headers.get("Host") or headers.get("host")):
            params["host"] = str(headers.get("Host") or headers.get("host"))
    else:
        if item.get("ws-path"):
            params["path"] = str(item.get("ws-path"))
        ws_headers = item.get("ws-headers")
        if isinstance(ws_headers, dict) and (ws_headers.get("Host") or ws_headers.get("host")):
            params["host"] = str(ws_headers.get("Host") or ws_headers.get("host"))
    grpc_opts = item.get("grpc-opts")
    if isinstance(grpc_opts, dict):
        if grpc_opts.get("grpc-service-name"):
            params["serviceName"] = str(grpc_opts.get("grpc-service-name"))
        if grpc_opts.get("grpc-mode"):
            params["mode"] = str(grpc_opts.get("grpc-mode"))
    h2_opts = item.get("h2-opts")
    if isinstance(h2_opts, dict):
        if h2_opts.get("path"):
            params["path"] = str(h2_opts.get("path"))
        if h2_opts.get("host"):
            params["host"] = str(h2_opts.get("host"))
    return "&".join(f"{quote(str(k), safe='')}={quote(str(v), safe='/@:')}" for k, v in params.items() if v)


def _node_link_from_json_object(item: dict[str, Any]) -> str:
    protocol = str(item.get("protocol") or item.get("type") or "").strip().lower()
    if not protocol:
        return ""
    if protocol == "shadowsocks":
        return _shadowsocks_link_from_json(item)
    if protocol in {"vless", "trojan"}:
        return _standard_link_from_json(item, protocol)
    return ""


def _standard_link_from_json(item: dict[str, Any], protocol: str) -> str:
    try:
        credential = ""
        server = str(item.get("server") or item.get("address") or "").strip()
        port = int(item.get("server_port") or item.get("port") or 0)
        if protocol == "trojan":
            credential = str(item.get("password") or "").strip()
        else:
            credential = str(item.get("uuid") or item.get("id") or item.get("user") or "").strip()
        settings = item.get("settings") if isinstance(item.get("settings"), dict) else {}
        if not server:
            server = str(settings.get("address") or settings.get("server") or "").strip()
        if not port:
            port = int(settings.get("port") or 0)
        if protocol == "trojan" and not credential:
            credential = str(settings.get("password") or "").strip()
        elif not credential:
            credential = str(settings.get("id") or settings.get("uuid") or "").strip()
        if (not server or not port or not credential):
            for vnext in settings.get("vnext") or []:
                if not isinstance(vnext, dict):
                    continue
                server = str(vnext.get("address") or vnext.get("server") or server or "").strip()
                port = int(vnext.get("port") or port or 0)
                users = vnext.get("users") or []
                if users and isinstance(users[0], dict):
                    credential = str(users[0].get("id") or users[0].get("uuid") or credential or "").strip()
                break
            if protocol == "trojan" and (not server or not port or not credential):
                for server_item in settings.get("servers") or []:
                    if not isinstance(server_item, dict):
                        continue
                    server = str(server_item.get("address") or server_item.get("server") or server or "").strip()
                    port = int(server_item.get("port") or port or 0)
                    credential = str(server_item.get("password") or credential or "").strip()
                    break
        if not server or not port or not credential:
            return ""
        query = _query_from_json_transport(item)
        tag = quote(str(item.get("tag") or item.get("name") or ""), safe="")
        url = f"{protocol}://{quote(credential, safe='')}@{server}:{port}"
        if query:
            url += "?" + query
        if tag:
            url += "#" + tag
        return url
    except Exception:
        return ""


def _query_from_json_transport(item: dict[str, Any]) -> str:
    params: dict[str, str] = {}
    stream = item.get("streamSettings") if isinstance(item.get("streamSettings"), dict) else {}
    if stream:
        network = stream.get("network") or stream.get("method")
        if network:
            params["type"] = str(network)
        if stream.get("security"):
            params["security"] = str(stream.get("security") or "")
        tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
        if tls:
            if tls.get("serverName"):
                params["sni"] = str(tls.get("serverName") or "")
            if tls.get("fingerprint"):
                params["fp"] = str(tls.get("fingerprint") or "")
            if tls.get("alpn"):
                alpn = tls.get("alpn")
                params["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
            if tls.get("pinnedPeerCertSha256"):
                params["pcs"] = str(tls.get("pinnedPeerCertSha256") or "")
            if tls.get("verifyPeerCertByName"):
                params["vcn"] = str(tls.get("verifyPeerCertByName") or "")
        reality = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
        if reality:
            params["security"] = "reality"
            for source, target in [
                ("serverName", "sni"),
                ("fingerprint", "fp"),
                ("publicKey", "pbk"),
                ("shortId", "sid"),
                ("spiderX", "spx"),
            ]:
                if reality.get(source):
                    params[target] = str(reality.get(source) or "")
        ws = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
        if ws:
            if ws.get("path"):
                params["path"] = str(ws.get("path") or "")
            if ws.get("host"):
                params["host"] = str(ws.get("host") or "")
            else:
                headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
                if headers.get("Host") or headers.get("host"):
                    params["host"] = str(headers.get("Host") or headers.get("host") or "")
        grpc = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
        if grpc:
            if grpc.get("serviceName"):
                params["serviceName"] = str(grpc.get("serviceName") or "")
            if grpc.get("authority"):
                params["authority"] = str(grpc.get("authority") or "")
            if grpc.get("multiMode") is True:
                params["mode"] = "multi"
        for settings_key in ("xhttpSettings", "splithttpSettings", "httpupgradeSettings"):
            transport_settings = stream.get(settings_key) if isinstance(stream.get(settings_key), dict) else {}
            if transport_settings:
                if transport_settings.get("path"):
                    params["path"] = str(transport_settings.get("path") or "")
                if transport_settings.get("host"):
                    params["host"] = str(transport_settings.get("host") or "")
                if transport_settings.get("mode"):
                    params["mode"] = str(transport_settings.get("mode") or "")
    tls = item.get("tls") if isinstance(item.get("tls"), dict) else {}
    if tls:
        if tls.get("enabled") is True or str(tls.get("enabled") or "").lower() == "true":
            params["security"] = "tls"
        if tls.get("server_name") or tls.get("sni"):
            params["sni"] = str(tls.get("server_name") or tls.get("sni") or "")
        if tls.get("alpn"):
            alpn = tls.get("alpn")
            params["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
    transport = item.get("transport") if isinstance(item.get("transport"), dict) else {}
    if transport:
        if transport.get("type") or transport.get("network"):
            params["type"] = str(transport.get("type") or transport.get("network") or "")
        if transport.get("path"):
            params["path"] = str(transport.get("path") or "")
        headers = transport.get("headers") if isinstance(transport.get("headers"), dict) else {}
        if headers.get("Host") or headers.get("host"):
            params["host"] = str(headers.get("Host") or headers.get("host") or "")
    return "&".join(f"{quote(str(k), safe='')}={quote(str(v), safe='/@:')}" for k, v in params.items() if v)


def _shadowsocks_link_from_json(item: dict[str, Any]) -> str:
    try:
        server = str(item.get("server") or item.get("address") or "").strip()
        port = int(item.get("server_port") or item.get("port") or 0)
        method = str(item.get("method") or "").strip()
        password = str(item.get("password") or "").strip()
        settings = item.get("settings") if isinstance(item.get("settings"), dict) else {}
        if not server:
            server = str(settings.get("address") or settings.get("server") or "").strip()
        if not port:
            port = int(settings.get("port") or 0)
        if not method:
            method = str(settings.get("method") or "").strip()
        if not password:
            password = str(settings.get("password") or "").strip()
        if (not server or not port or not method or not password):
            for server_item in settings.get("servers") or []:
                if not isinstance(server_item, dict):
                    continue
                server = str(server_item.get("address") or server_item.get("server") or server or "").strip()
                port = int(server_item.get("port") or port or 0)
                method = str(server_item.get("method") or method or "").strip()
                password = str(server_item.get("password") or password or "").strip()
                break
        if not server or not port or not method or not password:
            return ""
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
        tag = quote(str(item.get("tag") or item.get("name") or ""), safe="")
        url = f"ss://{userinfo}@{server}:{port}"
        if tag:
            url += "#" + tag
        return url
    except Exception:
        return ""


def _sanitize_node_uri(raw_uri: object) -> str:
    try:
        value = html.unescape(str(raw_uri or ""))
    except Exception:
        return ""
    value = value.replace("\r", "").replace("\n", "").strip()
    if not value:
        return ""
    lowered = value.lower()
    indices = [lowered.find(scheme) for scheme in NODE_SCHEMES if lowered.find(scheme) >= 0]
    if indices:
        value = value[min(indices):]
    value = re.sub(r"[\s\)\]>,\.;]+$", "", value)
    if "#" in value and not value.lower().startswith("vmess://"):
        base, fragment = value.split("#", 1)
        with contextlib.suppress(Exception):
            fragment = quote(unquote(fragment), safe="")
        value = base + "#" + fragment
    return value


def _node_dedup_text(raw_uri: str) -> str:
    value = _sanitize_node_uri(raw_uri)
    if not value:
        return ""
    if value.lower().startswith("vmess://"):
        decoded = _decode_base64_plain(value[8:].split("#", 1)[0])
        with contextlib.suppress(Exception):
            payload = json.loads(decoded)
            return "vmess://" + json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return value
    if "#" in value:
        value = value.split("#", 1)[0]
    parsed = urlsplit(value)
    if not parsed.scheme:
        return value
    query = ""
    if parsed.query:
        items = parse_qs(parsed.query, keep_blank_values=True)
        parts: list[str] = []
        for key in sorted(items):
            for item in sorted(items[key]):
                parts.append(f"{quote(str(key), safe='')}={quote(str(item), safe='/@:')}")
        query = "&".join(parts)
    host = (parsed.hostname or "").lower()
    netloc = host
    if parsed.port:
        netloc = f"{host}:{parsed.port}"
    if parsed.username:
        userinfo = quote(unquote(parsed.username), safe=":")
        netloc = f"{userinfo}@{netloc}"
    path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme.lower(), netloc, path, query, ""))


def _decode_base64(value: str) -> str:
    compact = "".join(str(value or "").strip().split())
    if not compact:
        return ""
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        with contextlib.suppress(Exception):
            padded = compact + "=" * (-len(compact) % 4)
            decoded = decoder(padded.encode("ascii"))
            text = decoded.decode("utf-8", errors="replace")
            stripped = text.lstrip()
            if "://" in text or "\n" in text or stripped.startswith(("{", "[")):
                return text
    return value


def _decode_base64_plain(value: str) -> str:
    compact = "".join(str(value or "").strip().split())
    if not compact:
        return ""
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        with contextlib.suppress(Exception):
            padded = compact + "=" * (-len(compact) % 4)
            return decoder(padded.encode("ascii")).decode("utf-8", errors="replace")
    return value


def _xray_config(node: XrayNode, listen_host: str, listen_port: int) -> dict[str, Any]:
    outbound = _xray_outbound(node)
    return {
        "log": {"loglevel": "warning", "access": "", "error": ""},
        "dns": {
            "servers": ["https+local://1.1.1.1/dns-query", "8.8.8.8", "localhost"],
            "queryStrategy": "UseIPv4",
            "disableFallback": False,
        },
        "inbounds": [
            {
                "listen": listen_host,
                "port": listen_port,
                "protocol": "socks",
                "settings": {"udp": True, "auth": "noauth"},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic", "fakedns"],
                    "routeOnly": True,
                },
            }
        ],
        "outbounds": [
            outbound,
            {
                "protocol": "blackhole",
                "tag": "block",
                "settings": {"response": {"type": "none"}},
            },
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "outboundTag": "block",
                    "ip": ["127.0.0.0/8", "::1/128"],
                }
            ],
        },
    }


def _xray_outbound(node: XrayNode) -> dict[str, Any]:
    q = node.query
    stream = _xray_stream_settings(q)
    if node.protocol == "vless":
        settings = {
            "address": node.host,
            "port": node.port,
            "id": node.credential,
            "encryption": q.get("encryption") or "none",
        }
        if q.get("flow"):
            settings["flow"] = q["flow"]
        return {
            "protocol": "vless",
            "tag": "proxy",
            "settings": settings,
            "streamSettings": stream,
        }
    if node.protocol == "vmess":
        return {
            "protocol": "vmess",
            "tag": "proxy",
            "settings": {
                "address": node.host,
                "port": node.port,
                "id": node.credential,
                "security": node.extra.get("scy") or "auto",
            },
            "streamSettings": stream,
        }
    if node.protocol == "trojan":
        return {
            "protocol": "trojan",
            "tag": "proxy",
            "settings": {"address": node.host, "port": node.port, "password": node.credential},
            "streamSettings": stream,
        }
    if node.protocol == "shadowsocks":
        return {
            "protocol": "shadowsocks",
            "tag": "proxy",
            "settings": {
                "address": node.host,
                "port": node.port,
                "method": node.query.get("method") or "aes-256-gcm",
                "password": node.credential,
            },
        }
    raise ValueError(f"Unsupported xray protocol: {node.protocol}")


def _xray_stream_settings(query: dict[str, str]) -> dict[str, Any]:
    network = (query.get("type") or query.get("network") or query.get("net") or "tcp").strip()
    if network == "h2":
        network = "http"
    security = query.get("security") or query.get("tls") or ""
    stream: dict[str, Any] = {"network": network}
    if query.get("packetEncoding"):
        stream["packetEncoding"] = query["packetEncoding"]
    if security and security != "none":
        stream["security"] = security
    sni = query.get("sni") or query.get("serverName") or query.get("host") or ""
    if security == "tls":
        tls: dict[str, Any] = {}
        if sni:
            tls["serverName"] = sni
        pinned = str(query.get("pcs") or query.get("pinnedPeerCertSha256") or query.get("pinSHA256") or "").strip()
        if pinned:
            tls["pinnedPeerCertSha256"] = pinned
        verify_name = str(query.get("vcn") or query.get("verifyPeerCertByName") or "").strip()
        if verify_name:
            tls["verifyPeerCertByName"] = verify_name
        tls["fingerprint"] = query.get("fp") or query.get("fingerprint") or "chrome"
        if query.get("alpn"):
            tls["alpn"] = [item.strip() for item in str(query.get("alpn") or "").split(",") if item.strip()]
        stream["tlsSettings"] = tls
    elif security == "reality":
        reality: dict[str, Any] = {}
        if sni:
            reality["serverName"] = sni
        reality["fingerprint"] = query.get("fp") or query.get("fingerprint") or "chrome"
        for source, target in [("pbk", "publicKey"), ("publicKey", "publicKey"), ("sid", "shortId"), ("fp", "fingerprint"), ("fingerprint", "fingerprint"), ("spx", "spiderX")]:
            if query.get(source):
                reality[target] = query[source]
        stream["realitySettings"] = reality
    if network == "ws":
        ws: dict[str, Any] = {}
        if query.get("path"):
            ws["path"] = query["path"]
        if query.get("host"):
            ws["host"] = query["host"]
        stream["wsSettings"] = ws
    elif network == "tcp":
        header_type = query.get("headerType") or query.get("header") or ""
        if header_type and header_type != "none":
            tcp: dict[str, Any] = {"header": {"type": header_type}}
            if header_type == "http":
                request: dict[str, Any] = {}
                if query.get("host"):
                    request["headers"] = {"Host": [item.strip() for item in query["host"].split(",") if item.strip()]}
                if query.get("path"):
                    request["path"] = [item.strip() for item in query["path"].split(",") if item.strip()]
                if request:
                    tcp["header"]["request"] = request
            stream["tcpSettings"] = tcp
    elif network == "http":
        http: dict[str, Any] = {}
        if query.get("host"):
            http["host"] = [item.strip() for item in query["host"].split(",") if item.strip()]
        if query.get("path"):
            http["path"] = query["path"]
        stream["httpSettings"] = http
    elif network == "grpc":
        service = query.get("serviceName") or query.get("service") or ""
        stream["grpcSettings"] = {"serviceName": service}
        if (query.get("mode") or "").lower() == "multi":
            stream["grpcSettings"]["multiMode"] = True
        if query.get("authority"):
            stream["grpcSettings"]["authority"] = query["authority"]
    elif network == "httpupgrade":
        httpupgrade: dict[str, Any] = {}
        if query.get("path"):
            httpupgrade["path"] = query["path"]
        if query.get("host"):
            httpupgrade["host"] = query["host"]
        stream["httpupgradeSettings"] = httpupgrade
    elif network == "xhttp":
        xhttp: dict[str, Any] = {}
        if query.get("path"):
            xhttp["path"] = query["path"]
        if query.get("host"):
            xhttp["host"] = query["host"]
        if query.get("mode"):
            xhttp["mode"] = query["mode"]
        stream["xhttpSettings"] = xhttp
    elif network == "splithttp":
        xhttp: dict[str, Any] = {}
        if query.get("path"):
            xhttp["path"] = query["path"]
        if query.get("host"):
            xhttp["host"] = query["host"]
        if query.get("mode"):
            xhttp["mode"] = query["mode"]
        stream["splithttpSettings"] = xhttp
    elif network == "kcp":
        kcp: dict[str, Any] = {
            "mtu": int(query.get("mtu") or 1350),
            "tti": int(query.get("tti") or 50),
            "uplinkCapacity": int(query.get("uplinkCapacity") or query.get("up") or 12),
            "downlinkCapacity": int(query.get("downlinkCapacity") or query.get("down") or 100),
            "congestion": _truthy(query.get("congestion")),
            "readBufferSize": int(query.get("readBufferSize") or 2),
            "writeBufferSize": int(query.get("writeBufferSize") or 2),
            "header": {"type": query.get("headerType") or query.get("header") or "none"},
        }
        if query.get("seed"):
            kcp["seed"] = query["seed"]
        stream["kcpSettings"] = kcp
    elif network == "quic":
        stream["quicSettings"] = {
            "security": query.get("quicSecurity") or query.get("securityType") or query.get("host") or "none",
            "key": query.get("key") or query.get("path") or "",
            "header": {"type": query.get("headerType") or query.get("header") or "none"},
        }
    return stream


def _sing_box_config(node: XrayNode, listen_host: str, listen_port: int) -> dict[str, Any]:
    outbound: dict[str, Any] = {
        "type": node.protocol,
        "tag": "proxy",
        "server": node.host,
        "server_port": node.port,
    }
    if node.protocol == "hysteria":
        outbound["auth_str"] = node.credential
        outbound["up_mbps"] = int(node.query.get("upmbps") or node.query.get("up_mbps") or node.query.get("up") or 100)
        outbound["down_mbps"] = int(node.query.get("downmbps") or node.query.get("down_mbps") or node.query.get("down") or 100)
    else:
        outbound["password"] = node.credential
    sni = node.query.get("sni") or node.query.get("peer") or node.query.get("host") or ""
    tls = {"enabled": True, **({"server_name": sni} if sni else {})}
    if _truthy(node.query.get("insecure") or node.query.get("allowInsecure") or node.query.get("allow_insecure")):
        tls["insecure"] = True
    if node.query.get("alpn"):
        tls["alpn"] = [item.strip() for item in node.query["alpn"].split(",") if item.strip()]
    tls["utls"] = {
        "enabled": True,
        "fingerprint": node.query.get("fp") or node.query.get("fingerprint") or "chrome",
    }
    outbound["tls"] = tls
    if node.query.get("obfs"):
        obfs_type = node.query.get("obfs")
        if obfs_type == "1":
            obfs_type = "salamander"
        outbound["obfs"] = {"type": obfs_type, "password": node.query.get("obfs-password") or node.query.get("obfsPassword") or node.query.get("obfs_password") or ""}
    return {
        "log": {"level": "warn", "disabled": False},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": listen_host,
                "listen_port": listen_port,
            }
        ],
        "outbounds": [outbound],
        "route": {"final": "proxy"},
    }


def _write_temp_config(config: dict[str, Any]) -> str:
    handle = tempfile.NamedTemporaryFile("w", prefix="mtproxy-autoswitch-core-", suffix=".json", delete=False, encoding="utf-8")
    with handle:
        json.dump(config, handle, ensure_ascii=False, indent=2)
    return handle.name


if os.name == "nt":
    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]


def _create_kill_on_close_job() -> int | None:
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            handle,
            9,  # JobObjectExtendedLimitInformation
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(handle)
            return None
        return int(handle)
    except Exception:
        return None


def _assign_process_to_job(job_handle: int | None, proc: subprocess.Popen) -> None:
    if os.name != "nt" or not job_handle:
        return
    process_handle = int(getattr(proc, "_handle", 0) or 0)
    if process_handle <= 0:
        return
    with contextlib.suppress(Exception):
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject(wintypes.HANDLE(job_handle), wintypes.HANDLE(process_handle))


def _close_windows_handle(handle: int | None) -> None:
    if os.name != "nt" or not handle:
        return
    with contextlib.suppress(Exception):
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(wintypes.HANDLE(handle))


def _terminate_process_tree(proc: subprocess.Popen, *, timeout: float = 5.0) -> None:
    if proc.poll() is not None:
        return
    with contextlib.suppress(Exception):
        proc.terminate()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=max(0.1, timeout))
    if proc.poll() is None:
        _terminate_pid_tree(int(proc.pid), timeout=max(1.0, timeout))
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=1.0)


def _terminate_pid_tree(pid: int, *, timeout: float = 5.0) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        with contextlib.suppress(Exception):
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=max(1.0, timeout),
                creationflags=_subprocess_no_window(),
                check=False,
            )
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, 15)
    deadline = time.monotonic() + max(0.1, timeout)
    while time.monotonic() < deadline:
        if not _pid_exists(pid):
            return
        time.sleep(0.05)
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, 9)


def _pid_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            output = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
                creationflags=_subprocess_no_window(),
                check=False,
            ).stdout
            return str(pid) in output
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _cleanup_stale_bundle_cores(root_dir: Path, out_dir: Path) -> None:
    if os.name != "nt":
        return
    roots = [root_dir.resolve()]
    bundle_root = Path(str(getattr(sys, "_MEIPASS", "") or ""))
    if bundle_root:
        with contextlib.suppress(Exception):
            roots.append(bundle_root.resolve())
    module_root = Path(__file__).resolve().parent
    with contextlib.suppress(Exception):
        roots.append(module_root.resolve())
    root_literals = []
    for root in roots:
        text = str(root)
        if text and text not in root_literals:
            root_literals.append(text)
    if not root_literals:
        return
    ps_roots = "@(" + ",".join("'" + item.replace("'", "''") + "'" for item in root_literals) + ")"
    script = f"""
$roots = {ps_roots}
Get-CimInstance Win32_Process |
  Where-Object {{
    $exe = $_.ExecutablePath
    ($_.Name -in @('xray.exe','sing-box.exe')) -and
    ($_.CommandLine -match ' run -c ') -and
    ($_.CommandLine -match 'mtproxy-autoswitch-core-|tmp[a-z0-9]+\\.json') -and
    ($roots | Where-Object {{ $exe -like ($_.TrimEnd('\\') + '\\*') }})
  }} |
  ForEach-Object {{ taskkill /PID $_.ProcessId /T /F | Out-Null }}
"""
    with contextlib.suppress(Exception):
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4.0,
            creationflags=_subprocess_no_window(),
            check=False,
        )


def _resolve_binary(override_path: str, root_dir: Path, name: str) -> str:
    candidates: list[Path] = []
    if override_path:
        candidates.append(Path(override_path))
    exe = f"{name}.exe" if os.name == "nt" else name
    bundle_root = Path(str(getattr(sys, "_MEIPASS", "") or ""))
    if bundle_root:
        candidates.extend([bundle_root / "bin" / exe, bundle_root / exe])
    module_root = Path(__file__).resolve().parent
    candidates.extend(
        [
            root_dir / "bin" / exe,
            root_dir / exe,
            module_root / "bin" / exe,
            module_root / exe,
            Path(exe),
        ]
    )
    for path in candidates:
        if path.exists():
            return str(path.resolve())
    found = shutil.which(exe)
    if found:
        return found
    return ""


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# ---------------------------------------------------------------------------
# TCP/UDP-ping предфильтр (система SubGenerator).
#
# Голый connect к (host, port) БЕЗ поднятия xray.exe/sing-box.exe. Раньше
# каждая нода проверялась отдельным core-процессом: на больших подписках
# (AetrisVPN + whitedns + mifa ≈ 2300 нод) это тысячи старт-стопов
# subprocess — CPU уходит в 100% и интерфейс зависает. TCP-ping — это
# просто сокеты: на 10000 узлов ~30 секунд (256 потоков × 2-5 с timeout).
# Отсеивает 60-70% мёртвых нод до дорогих проверок с ядром.
# ---------------------------------------------------------------------------

# Протоколы, которые работают по UDP (hysteria/hy2). Для них TCP-ping
# бесполезен — сервер слушает UDP, TCP-порт может быть закрыт у живого узла.
UDP_PROTOCOLS = frozenset({"hysteria", "hysteria2", "hy2"})


def _tcp_ping_node(node: "XrayNode", timeout: float = 2.0) -> float | None:
    """Быстрый TCP-ping: connect к (host, port) без поднятия ядра.

    Возвращает latency в мс или None, если connect не удался за timeout.
    Не проверяет протокол — только доступность порта. Этого достаточно
    для отсеивания большинства мёртвых узлов до дорогих проверок.
    """
    host = node.host
    port = int(node.port)
    started = time.perf_counter()
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        return (time.perf_counter() - started) * 1000.0
    except Exception:
        return None
    finally:
        if sock is not None:
            with contextlib.suppress(Exception):
                sock.close()


def _udp_ping_node(node: "XrayNode", timeout: float = 3.0) -> float | None:
    """UDP-ping для hysteria/hy2 узлов.

    Отправляет несколько QUIC-like проб и ждёт любого ответа. Если сервер
    ответил хоть чем-то за timeout — узел жив. Полноценный QUIC-handshake
    здесь не нужен: ложноположительные отсеет следующая проверка с ядром.
    """
    host = node.host
    port = int(node.port)
    started = time.perf_counter()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        probes = [
            # Минимальный QUIC Initial (Long Header, type=0xC0, DCID=8 байт) —
            # quic-go (hysteria) часто отвечает Retry или Initial.
            bytes([0xC0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x40, 0x00])
            + b"\x01\x02\x03\x04\x05\x06\x07\x08"
            + b"\x00" * 20,
            # Пустой UDP-пакет.
            b"",
            # Случайные байты.
            os.urandom(32),
        ]
        for probe in probes:
            try:
                sock.sendto(probe, (host, port))
            except Exception:
                continue
            try:
                data, _ = sock.recvfrom(2048)
                if data:
                    return (time.perf_counter() - started) * 1000.0
            except Exception:
                continue
        return None
    except Exception:
        return None
    finally:
        if sock is not None:
            with contextlib.suppress(Exception):
                sock.close()


def _node_has_tls_or_reality(node: "XrayNode") -> bool:
    """Узел с security=tls/reality: голый TCP-ping к нему ненадёжен
    (DPI может резать TCP без TLS-SNI) — пропускаем предфильтр, считаем
    живым и проверяем полноценно через ядро."""
    url = str(node.raw_url or "").lower()
    return "security=reality" in url or "security=tls" in url


def _tcp_udp_ping_node(node: "XrayNode", timeout: float = 2.0) -> float | None:
    """Универсальный предфильтр: TCP для TCP-протоколов, UDP для UDP-протоколов.

    Для vless/vmess/trojan/ss — TCP-ping. Для hysteria/hy2 — UDP-ping.
    Узлы с TLS/Reality пропускают TCP-ping (возвращается 0.0 = живой).
    Возвращает latency_ms или None (узел мёртв).
    """
    if node.protocol in UDP_PROTOCOLS:
        return _udp_ping_node(node, timeout=max(timeout, 3.0))
    if _node_has_tls_or_reality(node):
        return 0.0
    return _tcp_ping_node(node, timeout=timeout)


def _tcp_udp_ping_result(node: "XrayNode", timeout: float = 2.0) -> tuple[bool, float | None]:
    """Предфильтр + сортировка (система SubGenerator, адаптация).

    Возвращает (alive, order_latency_ms):
    - plain TCP-ноды: alive по результату connect, латентность для сортировки;
    - TLS/Reality-ноды: НЕ отфильтровываются (голый TCP ненадёжен за DPI),
      но латентность измеряется и используется для сортировки — узлы с
      быстрым коннектом проверяются первыми (connect не прошёл -> в конец,
      но всё равно проверяются);
    - hysteria/hy2: alive по UDP-ответу, латентность для сортировки.
    """
    if node.protocol in UDP_PROTOCOLS:
        latency = _udp_ping_node(node, timeout=max(timeout, 3.0))
        return latency is not None, latency
    latency = _tcp_ping_node(node, timeout=timeout)
    if _node_has_tls_or_reality(node):
        return True, latency
    return latency is not None, latency


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _socks_open_connection(socks_host: str, socks_port: int, target_host: str, target_port: int, timeout: float) -> socket.socket | None:
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if _recv_exact(sock, 2) != b"\x05\x00":
            sock.close()
            return None
        host_bytes = target_host.encode("idna")
        request = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + int(target_port).to_bytes(2, "big")
        sock.sendall(request)
        header = _recv_exact(sock, 4)
        if len(header) < 4 or header[1] != 0:
            sock.close()
            return None
        atyp = header[3]
        if atyp == 1:
            _recv_exact(sock, 4)
        elif atyp == 3:
            length = _recv_exact(sock, 1)
            if not length:
                sock.close()
                return None
            _recv_exact(sock, length[0])
        elif atyp == 4:
            _recv_exact(sock, 16)
        _recv_exact(sock, 2)
        return sock
    except Exception:
        if sock is not None:
            with contextlib.suppress(Exception):
                sock.close()
        return None


def _socks_https_head_status(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    server_name: str,
    timeout: float,
    path: str = "/",
) -> tuple[int, float] | None:
    """HEAD-запрос через SOCKS+SSL. Возвращает (http_status, latency_ms) или None.

    Ожидаем HTTP/2 200 или 302 (стандартный ответ api.telegram.org на HEAD /).
    """
    started = time.perf_counter()
    raw_sock: socket.socket | None = None
    try:
        raw_sock = _socks_open_connection(socks_host, socks_port, target_host, target_port, timeout)
        if raw_sock is None:
            return None
        raw_sock.settimeout(timeout)
        context = ssl.create_default_context()
        with context.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
            raw_sock = None
            request = (
                f"HEAD {path} HTTP/1.1\r\n"
                f"Host: {server_name}\r\n"
                f"User-Agent: MTProxyAutoSwitch/1.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(request)
            response = b""
            while b"\r\n" not in response:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if len(response) > 65536:
                    break
            if not response.startswith(b"HTTP/"):
                return None
            line = response.split(b"\r\n", 1)[0]
            parts = line.split(b" ", 2)
            try:
                status = int(parts[1])
            except (IndexError, ValueError):
                return None
            return status, (time.perf_counter() - started) * 1000.0
    except Exception:
        return None
    finally:
        if raw_sock is not None:
            with contextlib.suppress(Exception):
                raw_sock.close()


def _socks_https_latency(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    server_name: str,
    timeout: float,
    path: str = "/",
) -> float | None:
    started = time.perf_counter()
    raw_sock: socket.socket | None = None
    try:
        raw_sock = _socks_open_connection(socks_host, socks_port, target_host, target_port, timeout)
        if raw_sock is None:
            return None
        raw_sock.settimeout(timeout)
        context = ssl.create_default_context()
        with context.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
            raw_sock = None
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {server_name}\r\n"
                f"User-Agent: MTProxyAutoSwitch/1.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(request)
            response = tls_sock.recv(32)
            if not response.startswith(b"HTTP/"):
                return None
            return (time.perf_counter() - started) * 1000.0
    except Exception:
        return None
    finally:
        if raw_sock is not None:
            with contextlib.suppress(Exception):
                raw_sock.close()


# ---------------------------------------------------------------------------
# M-Lab NDT7: WebSocket-клиент на чистом socket (без внешних зависимостей).
# ---------------------------------------------------------------------------

def _ws_build_frame(opcode: int, payload: bytes) -> bytes:
    """Собрать клиентский WebSocket-кадр (RFC 6455, маскированный)."""
    mask_key = secrets.token_bytes(4)
    length = len(payload)
    header = bytearray([0x80 | opcode])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack(">H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack(">Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


def _ws_read_frame(sock: socket.socket) -> tuple[int, bytes]:
    """Прочитать один серверный WebSocket-кадр (без маски)."""
    head = _recv_exact(sock, 2)
    if len(head) < 2:
        return 0x8, b""
    fin_op = head[0]
    opcode = fin_op & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", _recv_exact(sock, 8))[0]
    mask_key = _recv_exact(sock, 4) if masked else b""
    payload = _recv_exact(sock, length)
    if masked and mask_key and len(mask_key) == 4:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


_mlab_cached_url: str | None = None
_mlab_cache_until: float = 0.0


def _mlab_fetch_target(timeout: float = 8.0) -> str | None:
    """Запросить M-Lab Locate API и вернуть wss:// URL ближайшего NDT7-сервера.

    Результат кешируется на 10 минут — не дёргаем locate API при каждой ноде.
    """
    global _mlab_cached_url, _mlab_cache_until
    now = time.monotonic()
    if _mlab_cache_until > now:
        return _mlab_cached_url
    try:
        req = Request(
            M_LAB_LOCATE_URL,
            headers={"User-Agent": "MTProxyAutoSwitch/1.0", "Accept": "application/json"},
        )
        with urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            _mlab_cache_until = now + 60.0
            return None
        results = data.get("results") or []
        for item in results:
            if not isinstance(item, dict):
                continue
            urls = item.get("urls") or []
            for u in urls:
                text = str(u or "")
                if text.startswith("wss://") and ("/ndt/v7" in text or "ndt" in text):
                    _mlab_cached_url = text
                    _mlab_cache_until = now + 600.0
                    return text
        _mlab_cache_until = now + 60.0
        return None
    except Exception:
        # Любая ошибка (сеть, парсинг, UnboundLocalError) — не должна валить
        # стресс-тест. Fallback на speed.cloudflare.com сработает.
        _mlab_cache_until = now + 60.0
        return None


def _ws_url_to_target(ws_url: str) -> tuple[str, int, str] | None:
    """Разобрать wss://host:port/path на (host, port, path)."""
    try:
        parts = urlparse(ws_url)
        host = parts.hostname or ""
        port = parts.port or 443
        path = parts.path or "/ndt/v7/download"
        if not host:
            return None
        return host, int(port), path
    except Exception:
        return None


def _mlab_ndt7_download_kbps(
    socks_host: str,
    socks_port: int,
    timeout: float = M_LAB_NDT7_TIMEOUT_SEC,
    sample_seconds: float = M_LAB_NDT7_SAMPLE_SEC,
) -> float | None:
    """Прогнать NDT7 download-тест через SOCKS-прокси и вернуть скорость в кбит/с.

    Если locate не вернул URL или канал недоступен — возвращаем None (без фатала).
    """
    ws_url = _mlab_fetch_target(timeout=min(8.0, timeout))
    if not ws_url:
        return None
    target = _ws_url_to_target(ws_url)
    if target is None:
        return None
    host, port, path = target
    raw: socket.socket | None = None
    tls: socket.socket | None = None
    try:
        raw = _socks_open_connection(socks_host, socks_port, host, port, timeout)
        if raw is None:
            return None
        raw.settimeout(timeout)
        context = ssl.create_default_context()
        tls = context.wrap_socket(raw, server_hostname=host)
        raw = None
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: net.measurementlab.ndt.v7\r\n"
            f"\r\n"
        ).encode("ascii")
        tls.sendall(request)
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = tls.recv(4096)
            if not chunk:
                break
            response += chunk
            if len(response) > 65536:
                break
        if not response.startswith(b"HTTP/1.1 101"):
            return None

        # NDT7: клиент отправляет текстовое сообщение {"msg":"hello"} на download-канал,
        # сервер затем шлёт тестовый поток бинарных кадров.
        hello = b'{"msg":"hello"}'
        tls.sendall(_ws_build_frame(0x1, hello))
        total = 0
        started: float | None = None
        deadline = time.perf_counter() + timeout
        sample_deadline: float | None = None
        while time.perf_counter() < deadline:
            opcode, payload = _ws_read_frame(tls)
            if opcode in (0x8, 0xA):
                break
            if opcode == 0x9:
                try:
                    tls.sendall(_ws_build_frame(0xA, payload))
                except Exception:
                    pass
                continue
            if opcode in (0x1, 0x2):
                if started is None:
                    started = time.perf_counter()
                    sample_deadline = started + max(0.5, float(sample_seconds))
                total += len(payload)
                if sample_deadline is not None and time.perf_counter() >= sample_deadline:
                    break
        if started is None or total <= 0:
            return None
        elapsed = max(0.001, time.perf_counter() - started)
        return (total * 8.0 / 1000.0) / elapsed
    except Exception:
        return None
    finally:
        if tls is not None:
            with contextlib.suppress(Exception):
                tls.close()
        if raw is not None:
            with contextlib.suppress(Exception):
                raw.close()



def _xray_download_speed(
    socks_host: str,
    socks_port: int,
    timeout: float,
    *,
    max_bytes: int = XRAY_PROBE_SPEED_TEST_BYTES,
    sample_seconds: float = XRAY_PROBE_SPEED_TEST_SECONDS,
) -> float | None:
    return _socks_https_download_kbps(
        socks_host,
        socks_port,
        XRAY_SPEED_TEST_HOST,
        443,
        XRAY_SPEED_TEST_HOST,
        XRAY_SPEED_TEST_PATH,
        max_bytes,
        min(max(2.0, timeout), max(2.0, float(sample_seconds) + 4.0)),
        sample_seconds=sample_seconds,
    )


def _xray_upload_speed(
    socks_host: str,
    socks_port: int,
    timeout: float,
    *,
    max_bytes: int = XRAY_PROBE_SPEED_TEST_BYTES,
    sample_seconds: float = XRAY_PROBE_SPEED_TEST_SECONDS,
) -> float | None:
    """Прогнать upload-тест через speed.cloudflare.com (POST /__up) через SOCKS-прокси."""
    return _socks_https_upload_kbps(
        socks_host,
        socks_port,
        XRAY_SPEED_TEST_HOST,
        443,
        XRAY_SPEED_TEST_HOST,
        XRAY_SPEED_UPLOAD_PATH,
        max_bytes,
        min(max(2.0, timeout), max(2.0, float(sample_seconds) + 4.0)),
        sample_seconds=sample_seconds,
    )


def _socks_https_upload_kbps(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    server_name: str,
    path: str,
    max_bytes: int,
    timeout: float,
    *,
    sample_seconds: float,
) -> float | None:
    """POST-загрузка через SOCKS+SSL. Шлём max_bytes байт, меряем скорость.

    Cloudflare /__up принимает произвольное тело и отвечает 200. Возвращает КБ/с.
    """
    raw_sock: socket.socket | None = None
    try:
        raw_sock = _socks_open_connection(socks_host, socks_port, target_host, target_port, timeout)
        if raw_sock is None:
            return None
        raw_sock.settimeout(timeout)
        context = ssl.create_default_context()
        with context.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
            raw_sock = None
            request = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {server_name}\r\n"
                f"User-Agent: MTProxyAutoSwitch/1.0\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {max_bytes}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(request)
            started = time.perf_counter()
            chunk = b"\x00" * 65536
            sent = 0
            sample_deadline = started + max(0.5, float(sample_seconds))
            while sent < max_bytes and time.perf_counter() < sample_deadline:
                tls_sock.sendall(chunk)
                sent += len(chunk)
            elapsed = max(0.001, time.perf_counter() - started)
            # Ждём ответ (не обязательно), сбрасываем в 0.
            with contextlib.suppress(Exception):
                tls_sock.settimeout(1.0)
                tls_sock.recv(4096)
            return (sent / 1024.0) / elapsed
    except Exception:
        return None
    finally:
        if raw_sock is not None:
            with contextlib.suppress(Exception):
                raw_sock.close()


def _socks_https_download_kbps(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    server_name: str,
    path: str,
    max_bytes: int,
    timeout: float,
    *,
    sample_seconds: float,
) -> float | None:
    raw_sock: socket.socket | None = None
    try:
        raw_sock = _socks_open_connection(socks_host, socks_port, target_host, target_port, timeout)
        if raw_sock is None:
            return None
        raw_sock.settimeout(timeout)
        context = ssl.create_default_context()
        with context.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
            raw_sock = None
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {server_name}\r\n"
                f"User-Agent: MTProxyAutoSwitch/1.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(request)
            buffer = b""
            body_bytes = 0
            started: float | None = None
            deadline = time.perf_counter() + timeout
            sample_deadline: float | None = None
            while body_bytes < max_bytes and time.perf_counter() < deadline:
                chunk = tls_sock.recv(min(65536, max_bytes - body_bytes + 4096))
                if not chunk:
                    break
                if started is None:
                    buffer += chunk
                    header_end = buffer.find(b"\r\n\r\n")
                    if header_end < 0:
                        continue
                    headers = buffer[:header_end]
                    if not headers.startswith(b"HTTP/"):
                        return None
                    status = headers.split(b" ", 2)[1:2]
                    if not status or not status[0].startswith(b"2"):
                        return None
                    body = buffer[header_end + 4 :]
                    body_bytes += len(body)
                    started = time.perf_counter()
                    sample_deadline = started + max(0.5, float(sample_seconds))
                    buffer = b""
                else:
                    body_bytes += len(chunk)
                if sample_deadline is not None and time.perf_counter() >= sample_deadline:
                    break
            if started is None or body_bytes <= 0:
                return None
            elapsed = max(0.001, time.perf_counter() - started)
            return (body_bytes / 1024.0) / elapsed
    except Exception:
        return None
    finally:
        if raw_sock is not None:
            with contextlib.suppress(Exception):
                raw_sock.close()


def _encode_abridged_packet(data: bytes) -> bytes:
    length = len(data) >> 2
    if length < 127:
        return struct.pack("B", length) + data
    return b"\x7f" + int(length).to_bytes(3, "little") + data


def _read_abridged_packet(sock: socket.socket) -> bytes:
    first = _recv_exact(sock, 1)
    if not first:
        return b""
    length = first[0]
    if length >= 127:
        extra = _recv_exact(sock, 3)
        if len(extra) < 3:
            return b""
        length = int.from_bytes(extra + b"\0", "little")
    return _recv_exact(sock, length << 2)


def _socks_mtproto_latency(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    timeout: float,
) -> float | None:
    started = time.perf_counter()
    sock = _socks_open_connection(socks_host, socks_port, target_host, target_port, timeout)
    if sock is None:
        return None
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\xef")
        nonce = secrets.randbits(127)
        nonce_bytes = nonce.to_bytes(16, "little", signed=True)
        body = struct.pack("<I", 0xBE7E8EF1) + nonce_bytes
        message_id = int(time.time() * (2**32)) & ~3
        payload = struct.pack("<q", 0) + struct.pack("<q", message_id) + struct.pack("<i", len(body)) + body
        sock.sendall(_encode_abridged_packet(payload))
        response = _read_abridged_packet(sock)
        if len(response) < 40 or response[:8] != b"\0" * 8:
            return None
        body_len = struct.unpack("<i", response[16:20])[0]
        if body_len <= 0 or 20 + body_len > len(response):
            return None
        response_body = response[20 : 20 + body_len]
        if nonce_bytes not in response_body:
            return None
        return (time.perf_counter() - started) * 1000.0
    except Exception:
        return None
    finally:
        with contextlib.suppress(Exception):
            sock.close()


def _subprocess_no_window() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


# Пониженный приоритет для ПРОБНЫХ core-процессов (ping/стресс-тест).
# Пока идёт проверка подписок, параллельно стартуют десятки xray.exe /
# sing-box.exe — на нормальном приоритете они конкурируют с GUI-потоком
# за CPU, и окно приложения «замирает». BELOW_NORMAL_PRIORITY_CLASS
# оставляет интерфейсу и активному (рабочему) туннелю приоритет.
BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
IDLE_PRIORITY_CLASS = 0x00000040


def _subprocess_probe_flags() -> int:
    """creationflags для пробных core-процессов: без окна + пониженный приоритет."""
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) | (
        BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 0
    )
