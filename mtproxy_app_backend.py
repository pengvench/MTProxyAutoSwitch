from __future__ import annotations

import contextlib
import ctypes
import json
import os
import shutil
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from mtproxy_collector import (
    CYB_PORTAL_SOURCE_URL,
    CollectorConfig,
    CollectorRunResult,
    DEFAULT_DEAD_CACHE_TTL_HOURS,
    DEFAULT_SOURCES,
    MTPROXYTG_MIRROR_GROUP,
    MTPROXYTG_MIRRORS,
    ProbeOutcome,
    ProbeSettings,
    ProxyRecord,
    build_report,
    dead_cache_key,
    is_telegram_web_preview_source,
    load_dead_cache,
    outcome_sort_key,
    parse_proxy_link,
    probe_all,
    run_collection,
    run_async,
    save_dead_cache,
    scan_text,
    update_dead_cache,
)
from mtproxy_local_proxy import LocalMTProxyServer, ProxyPool
from mtproxy_tg_ws.stats import stats as tg_ws_stats
from mtproxy_tg_ws_runtime import TgWsProxyRuntimeConfig, TgWsProxyServer
from mtproxy_xray_runtime import (
    DEFAULT_XRAY_SUBSCRIPTIONS,
    XrayCoreRuntime,
    XrayRuntimeConfig,
    is_legacy_xray_subscription,
)


def runtime_root() -> Path:
    if getattr(sys, "frozen", False):
        executable_path = Path(sys.executable).resolve()
        if sys.platform == "darwin":
            app_bundle = _macos_app_bundle_path(executable_path)
            if app_bundle is not None:
                bundle_parent = app_bundle.parent
                if any((bundle_parent / name).exists() for name in ("config.json", ".env", "list")):
                    return bundle_parent
                if os.access(bundle_parent, os.W_OK):
                    return bundle_parent
                support_dir = Path.home() / "Library" / "Application Support" / _runtime_app_dir_name()
                support_dir.mkdir(parents=True, exist_ok=True)
                return support_dir
        return executable_path.parent
    return Path(__file__).resolve().parent


def _macos_app_bundle_path(executable_path: Path) -> Path | None:
    macos_dir = executable_path.parent
    if macos_dir.name != "MacOS":
        return None
    contents_dir = macos_dir.parent
    if contents_dir.name != "Contents":
        return None
    app_bundle = contents_dir.parent
    if app_bundle.suffix != ".app":
        return None
    return app_bundle


def _runtime_app_dir_name() -> str:
    return "MTProxyAutoSwitch"


def persistent_state_root(install_dir: Path) -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        root = base / _runtime_app_dir_name()
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support" / _runtime_app_dir_name()
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
        root = base / _runtime_app_dir_name()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe_int(value: object, default: int = 0) -> int:
    text = "".join(ch for ch in str(value or "") if ch.isdigit())
    try:
        return int(text or default)
    except (TypeError, ValueError):
        return int(default)


DEFAULT_MAX_PROXIES = 500
DEFAULT_FAST_LIST_LIMIT = 24
XRAY_QUICK_SWITCH_LATENCY_MS = 240.0
XRAY_FULL_REFRESH_LATENCY_MS = 300.0
XRAY_HEALTH_INTERVAL_SEC = 45.0
XRAY_QUICK_SWITCH_COOLDOWN_SEC = 120.0
XRAY_AUTO_REFRESH_COOLDOWN_SEC = 900.0
XRAY_QUICK_SWITCH_CONFIRM_STREAK = 2
XRAY_FULL_REFRESH_CONFIRM_STREAK = 14
XRAY_FULL_REFRESH_CONFIRM_SEC = 600.0
XRAY_HEALTH_FAIL_RESTART_STREAK = 2
XRAY_SPEED_SAMPLE_INTERVAL_SEC = 90.0
MTPROXY_QUICK_SWITCH_LATENCY_MS = 240.0
MTPROXY_FULL_REFRESH_LATENCY_MS = 300.0
MTPROXY_HEALTH_INTERVAL_SEC = 45.0
MTPROXY_QUICK_SWITCH_COOLDOWN_SEC = 120.0
MTPROXY_AUTO_REFRESH_COOLDOWN_SEC = 900.0
DAILY_FULL_REFRESH_INTERVAL_SEC = 24.0 * 3600.0

# --- Дроссель высокочастотных событий прогресса ---
# События проверки (probe_result и т.п.) приходят по одному на КАЖДЫЙ
# прокси/ноду (сотни за один refresh). Каждое пересекает границу потока
# через queued-сигнал Qt и ставится в очередь GUI — очередь растёт быстрее,
# чем разгребается, и интерфейс зависает. Пропускаем такие события в UI
# не чаще PROGRESS_EVENT_MIN_INTERVAL секунд; внутренняя обработка
# (_handle_internal_event) по-прежнему видит КАЖДОЕ событие.
PROGRESS_EVENT_MIN_INTERVAL = 0.2
CHATTY_PROGRESS_EVENTS = frozenset(
    {
        "probe_result",
        "xray_probe_progress",
        "xray_stress_progress",
        "mtproxy_import_probe_result",
        "mtproxy_stress_probe_result",
        "local_upstream_selected",
        "local_media_activity",
        "local_session_closed",
    }
)

MTPROXY_QUICK_SWITCH_CONFIRM_STREAK = 2
MTPROXY_FULL_REFRESH_CONFIRM_STREAK = 14
MTPROXY_FULL_REFRESH_CONFIRM_SEC = 600.0
FAST_LIST_FILE_NAME = "fast_list.txt"
TG_PARSED_FILE_NAME = "tg_parsed_proxy.txt"
def new_local_secret() -> str:
    return os.urandom(16).hex()
BALANCER_STRATEGIES = {
    "round_robin",
    "consistent_hash",
    "sticky_session",
}
APP_MODES = {
    "mtproxy_picker",
    "xray_core",
    "tg_ws_proxy",
}
REMOVED_WEB_SOURCES = {
    "local:telegram-proxy-collector",
    "telegram-proxy-collector",
    "telegram proxy collector",
    "https://mtpro.xyz/socks5-ru",
    # Страницы t.me/s/ (веб-превью Telegram-каналов) больше не парсятся.
    # ВАЖНО: только нижний регистр — сравнение идёт через .lower().
    "https://t.me/s/mtpro_xyz",
    "https://t.me/s/proxyfree_ru",
    "https://t.me/s/proxymtproto",
    "https://t.me/s/urlsources/5",
    "https://t.me/s/urlsources/6",
    "https://t.me/s/tproxyru",
    "https://t.me/s/nowhitelistblock",
    "https://t.me/s/proxyfreemtproto",
    "https://t.me/s/vpn4everyone/10",
    "https://t.me/s/freeinternet_bymygalaru/16",
    "https://t.me/s/accarmtproto",
}


@dataclass
class AppConfig:
    active_mode: str = "mtproxy_picker"
    sources: list[str] = field(default_factory=lambda: list(DEFAULT_SOURCES))
    out_dir: str = "list"
    duration: float = 35.0
    interval: float = 3.0
    timeout: float = 8.0
    # 32 параллельных проверки — как в SubGenerator (нормальная скорость
    # на больших списках). Регулируется в GUI: «Параллельность».
    workers: int = 32
    fetch_timeout: float = 15.0
    max_latency_ms: float = 300.0
    min_success_rate: float = 0.7
    max_high_latency_ratio: float = 0.6
    high_latency_streak: int = 3
    max_proxies: int = DEFAULT_MAX_PROXIES
    # Дедупликация между запусками: пропуск недавно отклонённых прокси.
    dead_cache_enabled: bool = True
    dead_cache_ttl_hours: float = DEFAULT_DEAD_CACHE_TTL_HOURS
    # Проверки через DC Telegram (система SubGenerator: tcp-ping req_pq_multi
    # + req_pq auth через все типы секретов, включая FakeTLS-ee).
    dc_check_enabled: bool = True
    ping_probes: int = 6
    # Медиа-проверка: загрузка языкового пакета через MTProto без логина.
    media_check_enabled: bool = True
    media_timeout: float = 10.0
    media_min_kbps: float = 128.0
    # Пробинг SOCKS5-записей через DC Telegram + upload в api.telegram.org.
    socks5_probe_enabled: bool = True
    fast_list_limit: int = DEFAULT_FAST_LIST_LIMIT
    local_host: str = "127.0.0.1"
    local_port: int = 1443
    local_secret: str = field(default_factory=new_local_secret)
    balancer_strategy: str = "sticky_session"
    manual_upstream_url: str = ""
    auto_start_local: bool = True
    autostart_enabled: bool = False
    start_minimized_to_tray: bool = False
    close_behavior: str = "ask"
    live_probe_interval_sec: int = 20
    live_probe_duration_sec: float = 4.0
    live_probe_top_n: int = 12
    appearance: str = "auto"
    auto_update_enabled: bool = True
    xray_subscription_urls: list[str] = field(default_factory=lambda: list(DEFAULT_XRAY_SUBSCRIPTIONS))
    xray_socks_host: str = "127.0.0.1"
    xray_socks_port: int = 10808
    xray_probe_workers: int = 32
    xray_probe_timeout_sec: float = 8.0
    xray_max_servers: int = 2000
    # Сколько лучших по пингу кандидатов проходят ПОЛНУЮ проверку
    # (telegram_pro + route + спид-тест). 0 — без лимита.
    xray_stress_limit: int = 40
    xray_binary_path: str = ""
    sing_box_binary_path: str = ""
    xray_manual_upstream_url: str = ""
    tg_ws_host: str = "127.0.0.1"
    tg_ws_port: int = 1443
    tg_ws_secret: str = field(default_factory=new_local_secret)
    tg_ws_dc_ip: list[str] = field(default_factory=lambda: ["2:149.154.167.220", "4:149.154.167.220"])
    tg_ws_buf_kb: int = 256
    tg_ws_pool_size: int = 4
    tg_ws_cfproxy_enabled: bool = True
    tg_ws_cfproxy_priority: bool = True
    tg_ws_cfproxy_user_domain: str = ""
    tg_ws_cfproxy_worker_domain: str = ""
    tg_ws_force_test_dc: bool = False
    tg_ws_fake_tls_domain: str = ""
    tg_ws_cfproxy_h2_media: bool = True
    tg_ws_disable_secure: bool = False
    tg_ws_proxy_protocol: bool = False


LIST_DIR_NAME = "list"
LIST_FILE_NAME = "proxy_list.txt"
FAST_LIST_FILE_NAME = "fast_list.txt"
REJECTED_FILE_NAME = "rejected_list.txt"
ALL_FILE_NAME = "all_list.txt"
SOCKS5_FILE_NAME = "socks5_list.txt"
SOCKS5_ALL_FILE_NAME = "socks5_all_list.txt"
SOCKS5_REJECTED_FILE_NAME = "socks5_rejected_list.txt"
REPORT_FILE_NAME = "report.json"
SOURCE_AUDIT_FILE_NAME = "source_audit.txt"
LEGACY_OUT_DIR_NAME = "mtproxy_output"
LEGACY_WORKING_FILE_NAME = "mtproxy_working.txt"
LEGACY_REJECTED_FILE_NAME = "mtproxy_rejected.txt"
LEGACY_ALL_FILE_NAME = "mtproxy_all.txt"
LEGACY_SOCKS5_FILE_NAME = "socks5_all.txt"
LEGACY_REPORT_FILE_NAME = "mtproxy_report.json"
CONFIG_FILE_NAME = "config.json"
DATA_DIR_NAME = "data"
# Логин в Telegram полностью удалён (парсинг TG-источников больше не
# выполняется) — ключи конфига и файлы авторизации вычищаются при загрузке.
TELEGRAM_LEGACY_CONFIG_KEYS = (
    "telegram_api_id",
    "telegram_api_hash",
    "telegram_api_proxy_enabled",
    "telegram_api_proxy_url",
    "telegram_phone",
    "telegram_session_file",
    "deep_media_enabled",
    "deep_media_top_n",
    "rf_whitelist_check_enabled",
)
FILE_ATTRIBUTE_HIDDEN = 0x02
RECOMMENDED_WEB_SOURCE_ADDITIONS = [
    *DEFAULT_SOURCES,
    # cyb-portal: MTProto + FakeTLS + SOCKS5 (все 3 списка стягиваются
    # с https://cyb-portal.com/api/mtproxy?type=mtproto|fakettls|socks5)
    CYB_PORTAL_SOURCE_URL,
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-proxies-collector/main/proxies/ip/mtproto",
    "https://raw.githubusercontent.com/4IceG/Personal-proxies/master/zap-mtproto",
    "https://raw.githubusercontent.com/themrb/mtproto-proxy-data/main/all_proxies.txt",
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/all",
]


def is_public_release() -> bool:
    return True


def mass_failure(outcomes: list[ProbeOutcome]) -> bool:
    return not outcomes or sum(item.successes <= 0 for item in outcomes) * 5 >= len(outcomes) * 3


class AppRuntime:
    def __init__(
        self,
        *,
        log_sink: Any | None = None,
        event_sink: Any | None = None,
    ) -> None:
        self.install_dir = runtime_root()
        self.root_dir = self.install_dir
        self.state_root = persistent_state_root(self.install_dir)
        self._migrate_legacy_state()
        self.state_dir = self.state_root / DATA_DIR_NAME
        self.state_dir.mkdir(parents=True, exist_ok=True)
        _hide_windows_path(self.state_dir)
        self.config_path = self.state_root / CONFIG_FILE_NAME
        self.config = self._load_config()
        self.pool = ProxyPool()
        self.log_sink = log_sink
        self.event_sink = event_sink
        self._shutdown_requested = False
        self.local_server = LocalMTProxyServer(
            self.pool,
            host=self.config.local_host,
            port=self.config.local_port,
            secret=self.config.local_secret,
            selection_strategy=self.config.balancer_strategy,
            log_sink=self._log,
            event_sink=self._emit,
        )
        self.tg_ws_server = self._build_tg_ws_server()
        self.xray_runtime = self._build_xray_runtime()
        self.last_result: CollectorRunResult | None = None
        self.last_outcomes: list[ProbeOutcome] = []
        self.last_working: list[ProbeOutcome] = []
        self.last_rejected: list[ProbeOutcome] = []
        self.last_export: dict[str, str] = {}
        self.last_refresh_started_at: float = 0.0
        self.last_refresh_finished_at: float = 0.0
        self.last_refresh_stats: dict[str, int] = {}
        self.seed_source: str = ""
        self.seed_loaded_at: float = 0.0
        self._snapshot_cache: dict[str, Any] | None = None
        self._snapshot_cached_at: float = 0.0
        self._last_quick_probe_at: float = 0.0
        self._last_mtproxy_health_at: float = 0.0
        self._last_mtproxy_quick_sort_at: float = 0.0
        self._last_mtproxy_auto_refresh_at: float = 0.0
        self._mtproxy_high_latency_streak: int = 0
        self._mtproxy_full_refresh_candidate_since: float = 0.0
        self._emit_rate: dict[str, float] = {}
        self._emit_rate_lock = threading.Lock()
        self._refresh_in_progress = threading.Event()
        with contextlib.suppress(Exception):
            stale_cache_path = self.state_dir / "proxy_list_persist.txt"
            if stale_cache_path.exists():
                stale_cache_path.unlink()
        self._load_initial_pool()
        self._apply_manual_override_from_config()
        self.live_probe_stop = threading.Event()
        self._last_focused_probe_at: float = 0.0
        self._last_broad_probe_at: float = 0.0
        self._last_media_activity_at: float = 0.0
        self._last_heavy_upload_at: float = 0.0
        self._last_xray_health_at: float = 0.0
        self._last_xray_quick_sort_at: float = 0.0
        self._last_xray_auto_refresh_at: float = 0.0
        self._last_xray_speed_sample_at: float = 0.0
        self._xray_high_latency_streak: int = 0
        self._xray_full_refresh_candidate_since: float = 0.0
        self._xray_health_fail_streak: int = 0
        self._xray_restart_attempted_at: float = 0.0
        self._health_cycle_lock = threading.RLock()
        self.live_probe_thread = threading.Thread(target=self._live_probe_loop, daemon=True, name="mtproxy-live-probe")
        self.live_probe_thread.start()
        # Старт активного режима выполняется в фоновом потоке, чтобы не блокировать
        # GUI-поток при инициализации (refresh подписок sing-box и проба узлов —
        # длительные сетевые операции). Окно приложения должно отобразиться сразу.
        self._startup_thread = threading.Thread(
            target=self._start_active_mode_background,
            daemon=True,
            name="mtproxy-start-active-mode",
        )
        self._startup_thread.start()


    def _build_tg_ws_server(self) -> TgWsProxyServer:
        cfg = TgWsProxyRuntimeConfig(
            host=self.config.tg_ws_host,
            port=int(self.config.tg_ws_port),
            secret=self.config.tg_ws_secret,
            dc_ip=list(self.config.tg_ws_dc_ip or []),
            buf_kb=int(self.config.tg_ws_buf_kb or 256),
            pool_size=int(self.config.tg_ws_pool_size or 4),
            cfproxy_enabled=bool(self.config.tg_ws_cfproxy_enabled),
            cfproxy_priority=bool(self.config.tg_ws_cfproxy_priority),
            cfproxy_user_domain=str(self.config.tg_ws_cfproxy_user_domain or ""),
            cfproxy_worker_domain=str(self.config.tg_ws_cfproxy_worker_domain or ""),
            force_test_dc=bool(self.config.tg_ws_force_test_dc),
            fake_tls_domain=str(self.config.tg_ws_fake_tls_domain or ""),
            cfproxy_h2_media=bool(self.config.tg_ws_cfproxy_h2_media),
            disable_secure=bool(self.config.tg_ws_disable_secure),
            proxy_protocol=bool(self.config.tg_ws_proxy_protocol),
        )
        return TgWsProxyServer(cfg, log_sink=self._log, event_sink=self._emit)

    def _build_xray_runtime(self) -> XrayCoreRuntime:
        cfg = XrayRuntimeConfig(
            subscription_urls=list(self.config.xray_subscription_urls or []),
            socks_host=self.config.xray_socks_host,
            socks_port=int(self.config.xray_socks_port),
            probe_workers=int(self.config.xray_probe_workers or 32),
            probe_timeout_sec=float(self.config.xray_probe_timeout_sec or 8.0),
            max_servers=int(self.config.xray_max_servers or 2000),
            stress_limit=max(0, int(getattr(self.config, "xray_stress_limit", 40) or 0)),
            xray_binary_path=str(self.config.xray_binary_path or ""),
            sing_box_binary_path=str(self.config.sing_box_binary_path or ""),
            selection_strategy=str(self.config.balancer_strategy or "sticky_session"),
            manual_upstream_url=str(self.config.xray_manual_upstream_url or ""),
        )
        return XrayCoreRuntime(
            cfg,
            root_dir=self.install_dir,
            out_dir=self._out_dir_path(),
            log_sink=self._log,
            event_sink=self._emit,
        )

    def _user_list_roots(self) -> list[Path]:
        roots = [self.state_root]
        if self.state_root != self.install_dir:
            roots.append(self.install_dir)
        return roots

    def _out_dir_path(self) -> Path:
        return (self.state_root / self.config.out_dir).resolve()

    def _out_dir_candidates(self) -> list[Path]:
        dirs: list[Path] = []
        seen: set[str] = set()
        for root in self._user_list_roots():
            path = (root / self.config.out_dir).resolve()
            marker = str(path)
            if marker in seen:
                continue
            seen.add(marker)
            dirs.append(path)
        return dirs

    def _list_file_candidates(self, *names: str) -> list[Path]:
        paths: list[Path] = []
        seen: set[str] = set()
        for out_dir in self._out_dir_candidates():
            for name in names:
                path = out_dir / name
                marker = str(path)
                if marker in seen:
                    continue
                seen.add(marker)
                paths.append(path)
        return paths

    def daily_full_refresh_due_seconds(self) -> float | None:
        """Секунд до суточного полного сбора базы прокси.

        None — суточный сбор неприменим (режим не mtproxy_picker либо завершение).
        База — результаты последней полной проверки (файлы списков + tg-кеш).
        """
        if self._shutdown_requested or self.config.active_mode != "mtproxy_picker":
            return None
        base_mtime = self._daily_refresh_base_mtime()
        if base_mtime is None:
            return 0.0
        return max(0.0, DAILY_FULL_REFRESH_INTERVAL_SEC - (time.time() - base_mtime))

    def _daily_refresh_base_mtime(self) -> float | None:
        newest: float | None = None
        for path in self._list_file_candidates(
            FAST_LIST_FILE_NAME,
            TG_PARSED_FILE_NAME,
            REPORT_FILE_NAME,
            LIST_FILE_NAME,
            LEGACY_WORKING_FILE_NAME,
        ):
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            if newest is None or mtime > newest:
                newest = mtime
        return newest

    def shutdown(self, *, fast: bool = False) -> None:
        """Остановка рантайма.

        fast=True используется при выходе в режиме обновления приложения:
        join потоков сокращается до 0.5с — скрипт обновления ждёт нашего
        выхода (до 30 секунд), но чем быстрее закроемся, тем быстрее
        начнётся установка новой версии.
        """
        self._shutdown_requested = True
        self._refresh_in_progress.clear()
        self.live_probe_stop.set()
        with contextlib.suppress(Exception):
            self.stop_local_server()
        with contextlib.suppress(Exception):
            self.tg_ws_server.stop()
        with contextlib.suppress(Exception):
            self.xray_runtime.shutdown()
        if self.config.active_mode == "mtproxy_picker" and self.last_working:
            with contextlib.suppress(Exception):
                self._persist_current_mtproxy_lists()
        if self.live_probe_thread.is_alive():
            self.live_probe_thread.join(timeout=0.5 if fast else 3.0)

    def save_config(self) -> None:
        payload = self._config_payload(self.config)
        self.config_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    @staticmethod
    def _config_payload(config: AppConfig) -> dict[str, Any]:
        payload = asdict(config)
        payload.pop("fast_list_limit", None)
        return payload

    def _migrate_legacy_state(self) -> None:
        if self.state_root == self.install_dir:
            return
        self.state_root.mkdir(parents=True, exist_ok=True)
        for name in (CONFIG_FILE_NAME, LIST_DIR_NAME, LEGACY_OUT_DIR_NAME, "app_state"):
            source_path = self.install_dir / name
            target_path = self.state_root / name
            if not source_path.exists() or target_path.exists():
                continue
            with contextlib.suppress(Exception):
                if source_path.is_dir():
                    shutil.copytree(source_path, target_path)
                else:
                    shutil.copy2(source_path, target_path)

    @staticmethod
    def _normalize_config(config: AppConfig) -> AppConfig:
        normalized = AppConfig(**asdict(config))
        if str(normalized.active_mode or "").strip() not in APP_MODES:
            normalized.active_mode = "mtproxy_picker"
        # t.me/s/<канал> — веб-превью Telegram: из источников вычищаем
        # (парсинг этих страниц полностью удалён).
        cleaned_sources = [
            str(source).strip()
            for source in (normalized.sources or [])
            if str(source).strip()
            and str(source).strip().lower() not in REMOVED_WEB_SOURCES
            and not is_telegram_web_preview_source(str(source).strip())
        ]
        if cleaned_sources != list(normalized.sources or []):
            normalized.sources = cleaned_sources
        if int(normalized.max_proxies or 0) <= 0:
            normalized.max_proxies = DEFAULT_MAX_PROXIES
        # Dead-cache (дедупликация между запусками): TTL в разумных рамках.
        try:
            normalized.dead_cache_ttl_hours = max(0.0, float(normalized.dead_cache_ttl_hours or DEFAULT_DEAD_CACHE_TTL_HOURS))
        except (TypeError, ValueError):
            normalized.dead_cache_ttl_hours = DEFAULT_DEAD_CACHE_TTL_HOURS
        # Проверки через DC Telegram + медиа: рамки значений.
        try:
            normalized.ping_probes = max(2, min(16, int(normalized.ping_probes or 6)))
        except (TypeError, ValueError):
            normalized.ping_probes = 6
        try:
            normalized.media_timeout = max(2.0, min(60.0, float(normalized.media_timeout or 10.0)))
        except (TypeError, ValueError):
            normalized.media_timeout = 10.0
        try:
            normalized.media_min_kbps = max(0.0, min(4096.0, float(normalized.media_min_kbps or 128.0)))
        except (TypeError, ValueError):
            normalized.media_min_kbps = 128.0
        if int(normalized.fast_list_limit or 0) <= 0:
            normalized.fast_list_limit = DEFAULT_FAST_LIST_LIMIT
        if str(normalized.balancer_strategy or "").strip() not in BALANCER_STRATEGIES:
            normalized.balancer_strategy = "sticky_session"
        normalized.manual_upstream_url = str(normalized.manual_upstream_url or "").strip()
        normalized.xray_manual_upstream_url = str(normalized.xray_manual_upstream_url or "").strip()
        value = str(normalized.local_secret or "").strip().lower()
        try:
            raw = bytes.fromhex(value)
            if len(raw) != 16 and not (len(raw) >= 17 and raw[0] in (0xdd,0xee)):
                raise ValueError
            normalized.local_secret = raw.hex()
        except ValueError:
            normalized.local_secret = new_local_secret()
        if not normalized.xray_subscription_urls:
            normalized.xray_subscription_urls = list(DEFAULT_XRAY_SUBSCRIPTIONS)
        else:
            # Миграция: удаляем вытесненные подписки, добавляем новые дефолтные
            normalized.xray_subscription_urls = [
                s for s in normalized.xray_subscription_urls
                if not is_legacy_xray_subscription(str(s))
            ]
            for source in DEFAULT_XRAY_SUBSCRIPTIONS:
                if source not in normalized.xray_subscription_urls:
                    normalized.xray_subscription_urls.append(source)
        normalized.xray_socks_host = str(normalized.xray_socks_host or "127.0.0.1").strip() or "127.0.0.1"
        normalized.xray_socks_port = max(1, min(65535, int(normalized.xray_socks_port or 10808)))
        # 32 воркера (как в SubGenerator): ping-фаза x2, стресс-фаза — без
        # множителя; ниже 8 не опускаем, чтобы проверка не ползла.
        normalized.xray_probe_workers = max(8, int(normalized.xray_probe_workers or 32))
        normalized.xray_probe_timeout_sec = max(2.0, float(normalized.xray_probe_timeout_sec or 8.0))
        normalized.xray_max_servers = max(1, int(normalized.xray_max_servers or 2000))
        normalized.xray_stress_limit = max(0, int(getattr(normalized, "xray_stress_limit", 40) or 0))
        normalized.tg_ws_host = str(normalized.tg_ws_host or "127.0.0.1").strip() or "127.0.0.1"
        normalized.tg_ws_port = max(1, min(65535, int(normalized.tg_ws_port or 1443)))
        normalized.tg_ws_secret = str(normalized.tg_ws_secret or "").strip().lower()
        try:
            bytes.fromhex(normalized.tg_ws_secret)
            if len(normalized.tg_ws_secret) != 32:
                raise ValueError
        except ValueError:
            normalized.tg_ws_secret = new_local_secret()
        if not normalized.tg_ws_dc_ip:
            normalized.tg_ws_dc_ip = ["2:149.154.167.220", "4:149.154.167.220"]
        normalized.tg_ws_buf_kb = max(4, int(normalized.tg_ws_buf_kb or 256))
        normalized.tg_ws_pool_size = max(0, int(normalized.tg_ws_pool_size or 4))
        normalized.tg_ws_cfproxy_user_domain = str(normalized.tg_ws_cfproxy_user_domain or "").strip()
        normalized.tg_ws_cfproxy_worker_domain = str(normalized.tg_ws_cfproxy_worker_domain or "").strip()
        normalized.tg_ws_force_test_dc = bool(normalized.tg_ws_force_test_dc)
        normalized.tg_ws_fake_tls_domain = str(normalized.tg_ws_fake_tls_domain or "").strip()
        return normalized

    @staticmethod
    def _local_server_signature(config: AppConfig) -> tuple[object, ...]:
        return (
            config.local_host,
            int(config.local_port),
            config.local_secret,
        )

    @staticmethod
    def _tg_ws_signature(config: AppConfig) -> tuple[object, ...]:
        return (
            config.tg_ws_host,
            int(config.tg_ws_port),
            config.tg_ws_secret,
            tuple(config.tg_ws_dc_ip or []),
            int(config.tg_ws_buf_kb),
            int(config.tg_ws_pool_size),
            bool(config.tg_ws_cfproxy_enabled),
            bool(config.tg_ws_cfproxy_priority),
            config.tg_ws_cfproxy_user_domain,
            config.tg_ws_cfproxy_worker_domain,
            bool(config.tg_ws_force_test_dc),
            config.tg_ws_fake_tls_domain,
            bool(config.tg_ws_cfproxy_h2_media),
            bool(config.tg_ws_disable_secure),
            bool(config.tg_ws_proxy_protocol),
        )

    @staticmethod
    def _xray_signature(config: AppConfig) -> tuple[object, ...]:
        return (
            tuple(config.xray_subscription_urls or []),
            config.xray_socks_host,
            int(config.xray_socks_port),
            int(config.xray_probe_workers),
            float(config.xray_probe_timeout_sec),
            int(config.xray_max_servers),
            int(getattr(config, "xray_stress_limit", 40) or 0),
            config.xray_binary_path,
            config.sing_box_binary_path,
        )

    def apply_config(self, config: AppConfig) -> bool:
        normalized = self._normalize_config(config)
        current = self._normalize_config(self.config)
        if normalized == current:
            self.config = normalized
            self._apply_manual_override_from_config()
            return False

        restart_local_server = self._local_server_signature(normalized) != self._local_server_signature(current)
        restart_tg_ws = self._tg_ws_signature(normalized) != self._tg_ws_signature(current)
        restart_xray = self._xray_signature(normalized) != self._xray_signature(current)
        active_mode_changed = normalized.active_mode != current.active_mode
        xray_selection_changed = (
            normalized.balancer_strategy != current.balancer_strategy
            or normalized.xray_manual_upstream_url != current.xray_manual_upstream_url
        )
        restart_active_runtime = active_mode_changed
        self.config = normalized
        self.save_config()
        was_running = self.local_server.is_running()
        if restart_local_server:
            if was_running:
                self.stop_local_server()
            self.local_server = LocalMTProxyServer(
                self.pool,
                host=self.config.local_host,
                port=self.config.local_port,
                secret=self.config.local_secret,
                selection_strategy=self.config.balancer_strategy,
                log_sink=self._log,
                event_sink=self._emit,
            )
            if was_running and self.config.active_mode == "mtproxy_picker":
                restart_active_runtime = True
        else:
            self.local_server.set_selection_strategy(self.config.balancer_strategy)
        if restart_tg_ws:
            was_tg_ws = self.tg_ws_server.is_running()
            self.tg_ws_server.stop()
            self.tg_ws_server = self._build_tg_ws_server()
            if was_tg_ws and self.config.active_mode == "tg_ws_proxy":
                restart_active_runtime = True
        if restart_xray:
            was_xray = self.xray_runtime.is_running()
            self.xray_runtime.stop()
            self.xray_runtime = self._build_xray_runtime()
            if was_xray and self.config.active_mode == "xray_core":
                restart_active_runtime = True
        else:
            try:
                self.xray_runtime.update_selection(
                    self.config.balancer_strategy,
                    self.config.xray_manual_upstream_url,
                    restart=False,
                )
            except ValueError:
                self.config.xray_manual_upstream_url = ""
                self.xray_runtime.update_selection(self.config.balancer_strategy, "", restart=False)
                self.save_config()
            if xray_selection_changed and self.config.active_mode == "xray_core" and self.xray_runtime.is_running():
                restart_active_runtime = True
        self._apply_manual_override_from_config()
        if restart_active_runtime:
            self.start_active_mode()
        return True

    def stop_all_modes(self) -> None:
        with contextlib.suppress(Exception):
            self.stop_local_server()
        with contextlib.suppress(Exception):
            self.tg_ws_server.stop()
        with contextlib.suppress(Exception):
            self.xray_runtime.stop()

    def stop_active_mode(self) -> None:
        if self.config.active_mode == "tg_ws_proxy":
            self.tg_ws_server.stop()
        elif self.config.active_mode == "xray_core":
            self.xray_runtime.stop()
        else:
            self.stop_local_server()

    def _start_active_mode_background(self) -> None:
        """Фоновый старт активного режима при инициализации.

        Вызывается в отдельном daemon-потоке, чтобы длительные сетевые операции
        (refresh подписок sing-box, проба узлов) не блокировали GUI-поток.
        """
        try:
            self.start_active_mode(initial=True)
        except Exception as exc:
            self._log(f"[mode] background start failed: {exc}")

    def start_active_mode(self, *, initial: bool = False) -> bool:
        if self._shutdown_requested:
            return False
        mode = self.config.active_mode if self.config.active_mode in APP_MODES else "mtproxy_picker"
        self.stop_all_modes()


        if mode == "tg_ws_proxy":
            self.tg_ws_server.start()
            return self.tg_ws_server.is_running()
        if mode == "xray_core":
            # Если есть кеш рабочих узлов ИЛИ пропингованных кандидатов — стартуем
            # сразу, а проверку подписок запускаем в фоне (не блокируем включение прокси).
            if self.xray_runtime.last_working or self.xray_runtime.ping_candidates:
                started = self.xray_runtime.start()
                self._spawn_xray_background_refresh("startup_cached")
                return started
            self._refresh_xray_before_start()
            return self.xray_runtime.start()

        if self.pool.count() > 0:
            return self.start_local_server(
                raise_on_verify_failure=False,
                pre_probe=not initial,
                verify=not initial,
            )
        self._log("[mode] mtproxy picker waiting for working pool")
        return False

    def restart_active_mode(self) -> bool:
        if self._shutdown_requested:
            return False
        mode = self.config.active_mode
        self.stop_all_modes()
        if mode == "tg_ws_proxy":
            self.tg_ws_server.start()
            return self.tg_ws_server.is_running()
        if mode == "xray_core":
            # При рестарте тоже стартуем из кеша сразу, проверку — в фоне.
            if self.xray_runtime.last_working or self.xray_runtime.ping_candidates:
                started = self.xray_runtime.start()
                self._spawn_xray_background_refresh("restart_cached")
                return started
            self._refresh_xray_before_start()
            return self.xray_runtime.start()
        return self.start_active_mode()

    def _spawn_xray_background_refresh(self, reason: str) -> None:
        """Запускает фоновую перепроверку подписок, не блокируя старт core."""
        thread = threading.Thread(
            target=self._run_xray_background_refresh,
            kwargs={"reason": reason},
            name="xray-bg-refresh",
            daemon=True,
        )
        thread.start()

    def _refresh_xray_before_start(self, cancel_event: threading.Event | None = None) -> None:
        self._refresh_in_progress.set()
        self.last_refresh_started_at = time.time()
        try:
            self._log("[mode] refreshing sing-box subscriptions before start")
            self.xray_runtime.refresh(cancel_event=cancel_event)
            self.last_refresh_finished_at = time.time()
        finally:
            self._refresh_in_progress.clear()

    def set_active_mode(self, mode: str) -> None:
        if self._shutdown_requested:
            return
        if mode not in APP_MODES:
            raise ValueError(f"Unknown mode: {mode}")
        if self.config.active_mode == mode:
            self.start_active_mode()
            return
        self.config.active_mode = mode
        self.save_config()
        self.start_active_mode()

    def refresh_active_mode(self, cancel_event: threading.Event | None = None, *, manual: bool = True, fast: bool = False) -> None:
        if self._shutdown_requested:
            return
        if self.config.active_mode == "xray_core":
            if fast:
                self.quick_sort_active_mode(cancel_event=cancel_event)
                return
            self._refresh_in_progress.set()
            self.last_refresh_started_at = time.time()
            try:
                self.xray_runtime.refresh(cancel_event=cancel_event)
                self.last_refresh_finished_at = time.time()
            finally:
                self._refresh_in_progress.clear()
            return
        if self.config.active_mode == "tg_ws_proxy":
            self.restart_active_mode()
            return
        self.run_refresh(cancel_event=cancel_event, manual=manual, fast=fast)

    def quick_sort_active_mode(self, cancel_event: threading.Event | None = None) -> int:
        if self.config.active_mode == "xray_core":
            self._refresh_in_progress.set()
            try:
                return self.xray_runtime.quick_sort_by_ping(cancel_event=cancel_event)
            finally:
                self._refresh_in_progress.clear()
        if self.config.active_mode == "tg_ws_proxy":
            self.restart_active_mode()
            return 1 if self.tg_ws_server.is_running() else 0
        return self.quick_probe_pool(limit=self.pool.count(), reason="manual")

    def start_local_server(
        self,
        *,
        raise_on_verify_failure: bool = True,
        pre_probe: bool = True,
        verify: bool = True,
    ) -> bool:
        if self.pool.count() <= 0:
            self._log("[local] start skipped: no working proxies")
            return False
        try:
            if pre_probe:
                self.quick_probe_pool(limit=min(self.config.live_probe_top_n, max(4, self.pool.count())), reason="startup")
            self.local_server.start()
            if verify:
                self._verify_local_server()
            return True
        except Exception as exc:
            self.local_server.stop()
            self._log(f"[local] start self-test failed: {exc}")
            self._emit(
                "local_server_state",
                running=False,
                host=self.config.local_host,
                port=self.config.local_port,
                error=str(exc),
            )
            if raise_on_verify_failure:
                raise
            return False

    def stop_local_server(self) -> None:
        self.local_server.stop()

    def _restart_local_server_if_running(self, *, reason: str) -> None:
        if not self.local_server.is_running():
            return
        self._log(f"[local] restarting frontend ({reason})")
        self.local_server.stop()
        self.local_server.start()
        self._verify_local_server()

    def _verify_local_server(self) -> None:
        local_proxy = parse_proxy_link(self.local_server.local_proxy_url, "local", "local")
        if local_proxy is None:
            raise RuntimeError("local_proxy_url_invalid")
        settings = ProbeSettings(
            duration=5.0,
            interval=0.8,
            timeout=max(5.0, min(float(self.config.timeout or 8.0), 8.0)),
            max_latency_ms=max(2000.0, float(self.config.max_latency_ms or 0) * 4.0),
            min_success_rate=0.25,
            max_high_latency_ratio=1.0,
            high_latency_streak=max(5, int(self.config.high_latency_streak or 0)),
            unreachable_failures=3,
        )
        failures: list[str] = []
        for attempt in range(1, 3):
            outcome = run_async(
                probe_all(
                    proxies=[local_proxy],
                    settings=settings,
                    concurrency=1,
                    verbose=False,
                    log_sink=self._log,
                    event_sink=None,
                )
            )[0]
            if outcome.accepted:
                suffix = f" attempt={attempt}" if attempt > 1 else ""
                self._log(
                    f"[local] self-test ok {outcome.successes}/{outcome.attempts} "
                    f"avg={int(round(outcome.avg_latency_ms or 0))}ms{suffix}"
                )
                return
            failures.append(f"{outcome.reason}:{outcome.successes}/{outcome.attempts}")
            time.sleep(0.35)
        raise RuntimeError(f"local_proxy_self_test_failed:{';'.join(failures)}")

    def _active_media_transfer_pressure(self) -> dict[str, int]:
        pressure = self.pool.media_pressure()
        return {
            "active_media": int(pressure.get("active_media", 0)),
            "active_heavy": int(pressure.get("active_heavy", 0)),
            "recent_media": int(pressure.get("recent_media", 0)),
        }

    def _wait_for_media_idle(
        self,
        *,
        reason: str,
        cancel_event: threading.Event | None = None,
        max_wait_seconds: float | None = None,
    ) -> bool:
        waiting_announced = False
        started_at = time.monotonic()
        while self.local_server.is_running():
            pressure = self._active_media_transfer_pressure()
            if pressure["active_media"] <= 0 and pressure["active_heavy"] <= 0:
                if waiting_announced:
                    self._emit("runtime_refresh_resumed", reason=reason)
                return True
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("refresh_cancelled")
            if not waiting_announced:
                self._log(
                    f"[runtime] waiting for media session to finish before {reason} "
                    f"(active_media={pressure['active_media']} active_heavy={pressure['active_heavy']})"
                )
                self._emit("runtime_refresh_waiting", reason=reason, **pressure)
                waiting_announced = True
            if max_wait_seconds is not None and (time.monotonic() - started_at) >= max_wait_seconds:
                self._log(
                    f"[runtime] media wait timed out before {reason}; continuing refresh "
                    f"(active_media={pressure['active_media']} active_heavy={pressure['active_heavy']})"
                )
                self._emit("runtime_refresh_wait_timeout", reason=reason, **pressure)
                return False
            time.sleep(0.5)
        return True

    @staticmethod
    def _raise_if_cancelled(cancel_event: threading.Event | None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("refresh_cancelled")

    def run_refresh(self, *, cancel_event: threading.Event | None = None, manual: bool = True, fast: bool = False) -> None:
        self._refresh_in_progress.set()
        previous_working = list(self.last_working)
        exported_this_run = False
        try:
            self.last_refresh_started_at = time.time()
            config = CollectorConfig(
                sources=list(self.config.sources),
                out_dir=self._out_dir_path(),
                duration=min(6.0, float(self.config.duration or 35.0)) if fast else self.config.duration,
                interval=1.5 if fast else self.config.interval,
                timeout=self.config.timeout,
                workers=self.config.workers,
                max_latency_ms=self.config.max_latency_ms,
                min_success_rate=self.config.min_success_rate,
                max_high_latency_ratio=self.config.max_high_latency_ratio,
                high_latency_streak=self.config.high_latency_streak,
                max_proxies=self.config.max_proxies,
                fetch_timeout=self.config.fetch_timeout,
                dead_cache_enabled=bool(self.config.dead_cache_enabled),
                dead_cache_ttl_hours=float(self.config.dead_cache_ttl_hours or DEFAULT_DEAD_CACHE_TTL_HOURS),
                dc_check_enabled=bool(self.config.dc_check_enabled),
                ping_probes=int(self.config.ping_probes or 6),
                media_enabled=bool(self.config.media_check_enabled),
                media_timeout=float(self.config.media_timeout or 10.0),
                media_min_kbps=float(self.config.media_min_kbps or 128.0),
                socks5_probe_enabled=bool(self.config.socks5_probe_enabled),
                verbose=True,
            )

            if fast:
                self._log("[runtime] fast refresh: fetching list sources and rechecking cached pool")
            else:
                self._log("[runtime] refreshing proxy pool")
            base_result = run_collection(
                config,
                log_sink=self._log,
                event_sink=self._emit,
                write_output=False,
                cancel_event=cancel_event,
            )
            self._raise_if_cancelled(cancel_event)
            combined_outcomes = list(base_result.outcomes)
            known_keys = {item.proxy.key for item in combined_outcomes}
            best_upstream = next((item.proxy for item in sorted(base_result.working, key=self._working_priority_key)), None)

            # Промежуточный экспорт: отфильтрованные списки веб-источников пишутся
            # на диск сразу после сбора и проверки, ДО известных прокси и deep media.
            # Если дальнейшие этапы зависнут/упадут/будут отменены — папка list уже
            # заполнена рабочими списками (фикс «пустая папка list»).
            with contextlib.suppress(Exception):
                self._export_combined_results(
                    base_result,
                    list(base_result.outcomes),
                    list(base_result.working),
                    list(base_result.rejected),
                )
                exported_this_run = True
                self._log(
                    "[runtime] intermediate lists exported: "
                    f"working={len(base_result.working)} unique={len(base_result.outcomes)}"
                )

            known_proxies = [
                proxy
                for proxy in self._load_known_working_proxy_records()
                if proxy.key not in known_keys
            ]
            dead_cache_skipped_known = 0
            # Дедупликация между запусками распространяется и на known-recheck:
            # «известные» прокси, недавно отклонённые (в dead-cache), не
            # проверяются повторно — иначе огромный массив мёртвых прокси из
            # старых списков гонялся бы через сеть при каждом обновлении.
            dead_cache_ttl_seconds = 0.0
            if self.config.dead_cache_enabled:
                dead_cache_ttl_seconds = (
                    max(0.0, float(self.config.dead_cache_ttl_hours or DEFAULT_DEAD_CACHE_TTL_HOURS)) * 3600.0
                )
            if known_proxies and dead_cache_ttl_seconds > 0:
                dead_cache = load_dead_cache(self._out_dir_path())
                now_ts = time.time()
                fresh_dead = {key for key, ts in dead_cache.items() if now_ts - ts < dead_cache_ttl_seconds}
                if fresh_dead:
                    before_known = len(known_proxies)
                    known_proxies = [
                        proxy
                        for proxy in known_proxies
                        if dead_cache_key(proxy) not in fresh_dead
                    ]
                    dead_cache_skipped_known = before_known - len(known_proxies)
                    if dead_cache_skipped_known:
                        self._log(
                            f"[runtime] dead-cache: skipping {dead_cache_skipped_known} known proxies rejected earlier"
                        )
            if not known_proxies and fast:
                self._log("[runtime] fast refresh: cached pool is empty (sources still fetched)")
            if known_proxies:
                self._log(
                    f"[runtime] rechecking {len(known_proxies)} known proxies from existing lists"
                    + (" (fast)" if fast else "")
                )
                known_outcomes = run_async(
                    probe_all(
                        proxies=known_proxies,
                        settings=self._known_proxy_probe_settings(fast=fast),
                        concurrency=max(1, min(max(self.config.workers, 32), 48)),
                        verbose=False,
                        log_sink=self._log,
                        event_sink=None,
                        cancel_event=cancel_event,
                    )
                )
                combined_outcomes.extend(known_outcomes)
                known_keys.update(item.proxy.key for item in known_outcomes)
                known_working = [item for item in known_outcomes if item.accepted]
                # Отклонённые known-прокси тоже попадают в dead-cache —
                # при следующем обновлении они не будут проверяться заново.
                if self.config.dead_cache_enabled and known_outcomes:
                    with contextlib.suppress(Exception):
                        known_cache = load_dead_cache(self._out_dir_path())
                        known_cache = update_dead_cache(
                            known_cache,
                            known_outcomes,
                            dead_cache_ttl_seconds,
                        )
                        save_dead_cache(self._out_dir_path(), known_cache)
                self._log(
                    f"[runtime] known-list recheck complete: "
                    f"{len(known_working)} working / {len(known_outcomes)}"
                )
                if best_upstream is None and known_working:
                    best_upstream = next((item.proxy for item in sorted(known_working, key=self._working_priority_key)), None)

            self._raise_if_cancelled(cancel_event)

            combined_working = sorted((item for item in combined_outcomes if item.accepted), key=outcome_sort_key)
            combined_rejected = sorted(
                (item for item in combined_outcomes if not item.accepted),
                key=lambda item: (item.reason, outcome_sort_key(item)),
            )
            basic_working_count = len(combined_working)

            media_filtered_count = 0
            final_by_key = {item.proxy.key: item for item in combined_outcomes}
            for item in combined_rejected:
                final_by_key[item.proxy.key] = item
            for item in combined_working:
                final_by_key[item.proxy.key] = item
            combined_outcomes = list(final_by_key.values())
            self._raise_if_cancelled(cancel_event)
            fresh_working_count = len(combined_working)
            kept_previous = False
            if not combined_working and previous_working:
                combined_working = list(previous_working)
                kept_previous = True
                self._log(
                    f"[runtime] refresh accepted 0 proxies; keeping previous working pool ({len(combined_working)})"
                )
            self.last_result = base_result
            self.last_outcomes = combined_outcomes
            self.last_working = combined_working
            self.last_rejected = combined_rejected
            self._wait_for_media_idle(reason="apply_results", cancel_event=cancel_event, max_wait_seconds=2.0)
            self.pool.replace_outcomes(combined_working)
            self._invalidate_snapshot_cache()
            self._apply_manual_override_from_config()

            self._raise_if_cancelled(cancel_event)
            self._export_combined_results(base_result, combined_outcomes, combined_working, combined_rejected)
            exported_this_run = True
            self.last_refresh_finished_at = time.time()
            unique_count = len({item.proxy.key for item in combined_outcomes})
            self.last_refresh_stats = {
                "working": len(combined_working),
                "fresh_working": fresh_working_count,
                "basic_working": basic_working_count,
                "media_filtered": media_filtered_count,
                "unique": unique_count,
                "rejected": len(combined_rejected),
                "kept_previous": int(kept_previous),
                "fast": int(fast),
                "dead_cache_skipped": int(getattr(base_result, "dead_cache_skipped", 0) or 0) + int(dead_cache_skipped_known),
            }

            self._raise_if_cancelled(cancel_event)
            if self.config.active_mode == "mtproxy_picker" and combined_working:
                self.start_local_server(raise_on_verify_failure=False)

            self._emit(
                "runtime_refresh_complete",
                working=len(combined_working),
                fresh_working=fresh_working_count,
                basic_working=basic_working_count,
                media_filtered=media_filtered_count,
                rejected=len(combined_rejected),
                unique=unique_count,
                kept_previous=kept_previous,
                dead_cache_skipped=int(getattr(base_result, "dead_cache_skipped", 0) or 0) + int(dead_cache_skipped_known),
            )
        except Exception:
            # Отмена/ошибка обновления не должна оставлять папку list пустой:
            # сохраняем последний собранный рабочий пул (если он есть), чтобы
            # списки оставались доступными для импорта.
            if not exported_this_run:
                with contextlib.suppress(Exception):
                    if self.last_working or self.last_outcomes:
                        self._persist_current_mtproxy_lists()
                        self._log("[runtime] refresh failed; kept previous lists on disk")
            raise
        finally:
            self._refresh_in_progress.clear()

    def snapshot(self) -> dict[str, Any]:
        if self.config.active_mode == "xray_core":
            snapshot = self.xray_runtime.snapshot()
            snapshot.update(
                {
                    "active_mode": self.config.active_mode,
                    "background_refreshing": self._refresh_in_progress.is_set(),
                    "exports": {
                        "xray_working": str((self._out_dir_path() / "xray_working.json").resolve()),
                        "xray_rejected": str((self._out_dir_path() / "xray_rejected.json").resolve()),
                    },
                }
            )
            return snapshot
        if self.config.active_mode == "tg_ws_proxy":
            running = self.tg_ws_server.is_running()
            return {
                "mode": "tg_ws_proxy",
                "active_mode": self.config.active_mode,
                "running": running,
                "local_running": running,
                "local_url": self.tg_ws_server.local_proxy_url,
                "local_tg_url": self.tg_ws_server.local_tg_url,
                "endpoint": self.tg_ws_server.config.endpoint,
                "best_proxy": "",
                "status_text": "Локальный прокси активен" if running else (self.tg_ws_server.last_error or "Локальный прокси остановлен"),
                "pool_rows": [],
                "working_count": 0,
                "rejected_count": 0,
                "unique_count": 0,
                "bytes_up": int(getattr(tg_ws_stats, "bytes_up", 0) or 0),
                "bytes_down": int(getattr(tg_ws_stats, "bytes_down", 0) or 0),
                "connections_active": int(getattr(tg_ws_stats, "connections_active", 0) or 0),
                "ping_ms": float(getattr(tg_ws_stats, "ping_ms", 0.0) or 0.0),

                "balancer_strategy": self.config.balancer_strategy,
                "manual_upstream_url": "",
                "last_refresh_started_at": self.last_refresh_started_at,
                "last_refresh_finished_at": self.last_refresh_finished_at,
                "exports": {},
                "seed_source": self.seed_source,
                "seed_loaded_at": self.seed_loaded_at,
            }
        # mtproxy_picker: тяжёлые операции (полные сортировки пула) кэшируются,
        # чтобы GUI-таймер (1 сек) не вызывал их каждый тик и не подвешивал UI.
        now = time.monotonic()
        cached = self._snapshot_cache
        if cached is not None and (now - self._snapshot_cached_at) < 2.0:
            cached["background_refreshing"] = self._refresh_in_progress.is_set()
            return cached
        working_rows = self.pool.snapshot()
        current_best = self.pool.best()
        health_report = self.pool.get_health_report()
        snapshot = {
            "mode": "mtproxy_picker",
            "active_mode": self.config.active_mode,
            "running": self.local_server.is_running(),
            "endpoint": f"{self.config.local_host}:{self.config.local_port}",
            "status_text": "Local MTProto proxy active" if self.local_server.is_running() else "Local MTProto proxy stopped",
            "working_count": len(self.last_working),
            "rejected_count": len(self.last_rejected),
            "unique_count": len({item.proxy.key for item in self.last_outcomes}),
            "pool_rows": working_rows,
            "health_report": health_report,
            "leaderboard": health_report[: DEFAULT_FAST_LIST_LIMIT],
            "local_running": self.local_server.is_running(),
            "local_url": self.local_server.local_proxy_url,
            "local_tg_url": self.local_server.local_proxy_tg_url,
            "best_proxy": current_best.proxy.url if current_best is not None else "",
            "balancer_strategy": self.config.balancer_strategy,
            "manual_upstream_url": self.config.manual_upstream_url,
            "last_refresh_started_at": self.last_refresh_started_at,
            "last_refresh_finished_at": self.last_refresh_finished_at,
            "last_refresh_stats": dict(self.last_refresh_stats),
            "background_refreshing": self._refresh_in_progress.is_set(),
            "exports": dict(self.last_export),
            "seed_source": self.seed_source,
            "seed_loaded_at": self.seed_loaded_at,
        }
        self._snapshot_cache = snapshot
        self._snapshot_cached_at = now
        return snapshot

    def _invalidate_snapshot_cache(self) -> None:
        """Сбрасывает кэш snapshot при изменении состояния пула.

        snapshot() кэширует результат на 2 сек, чтобы GUI-таймер (1 сек) не
        вызывал тяжёлые полные сортировки пула каждый тик. Любая операция,
        меняющая пул (refresh, спидтест, импорт, удаление, live-probe),
        должна сбрасывать кэш, иначе UI покажет устаревшие данные.
        """
        self._snapshot_cache = None

    def _probe_settings(self) -> ProbeSettings:
        return ProbeSettings(
            duration=self.config.duration,
            interval=self.config.interval,
            timeout=self.config.timeout,
            max_latency_ms=self.config.max_latency_ms,
            min_success_rate=self.config.min_success_rate,
            max_high_latency_ratio=self.config.max_high_latency_ratio,
            high_latency_streak=self.config.high_latency_streak,
            unreachable_failures=3,
        )

    def _known_proxy_probe_settings(self, *, fast: bool = False) -> ProbeSettings:
        common = dict(
            dc_check_enabled=bool(self.config.dc_check_enabled),
            ping_probes=max(3, min(6, int(self.config.ping_probes or 6))),
            # Для повторной проверки известных прокси медиа-проверка
            # необязательна (они уже в рабочем пуле) — экономим время.
            media_enabled=False,
        )
        if fast:
            return ProbeSettings(
                duration=4.0,
                interval=0.8,
                timeout=max(3.0, min(4.0, float(self.config.timeout or 8.0))),
                max_latency_ms=max(1500.0, float(self.config.max_latency_ms or 300.0) * 5.0),
                min_success_rate=0.25,
                max_high_latency_ratio=1.0,
                high_latency_streak=6,
                unreachable_failures=2,
                **common,
            )
        return ProbeSettings(
            duration=max(5.0, min(9.0, float(self.config.timeout or 8.0) + 1.0)),
            interval=1.0,
            timeout=max(4.0, min(6.0, float(self.config.timeout or 8.0))),
            max_latency_ms=max(1500.0, float(self.config.max_latency_ms or 300.0) * 5.0),
            min_success_rate=0.25,
            max_high_latency_ratio=1.0,
            high_latency_streak=6,
            unreachable_failures=2,
            **common,
        )

    def _import_probe_settings(self) -> ProbeSettings:
        return ProbeSettings(
            duration=max(6.0, min(12.0, float(self.config.duration or 35.0))),
            interval=1.0,
            timeout=max(4.0, min(8.0, float(self.config.timeout or 8.0))),
            max_latency_ms=max(450.0, float(self.config.max_latency_ms or 300.0) * 1.5),
            min_success_rate=0.5,
            max_high_latency_ratio=1.0,
            high_latency_streak=max(3, int(self.config.high_latency_streak or 3)),
            unreachable_failures=2,
            dc_check_enabled=bool(self.config.dc_check_enabled),
            ping_probes=max(3, min(6, int(self.config.ping_probes or 6))),
            media_enabled=False,
        )

    def _live_probe_loop(self) -> None:
        while not self.live_probe_stop.wait(timeout=5.0):
            try:
                if self.config.active_mode == "xray_core":
                    self._run_xray_health_cycle()
                    continue
                if self.pool.count() <= 0:
                    continue
                self._run_background_health_cycle()
            except Exception as exc:
                self._log(f"[live] probe loop error: {exc}")

    def _run_xray_health_cycle(self) -> None:
        if self._shutdown_requested:
            return
        if self.config.active_mode != "xray_core":
            return
        if self._refresh_in_progress.is_set():
            return
        now = time.time()
        if (now - self._last_xray_health_at) < XRAY_HEALTH_INTERVAL_SEC:
            return
        self._last_xray_health_at = now
        if not self._health_cycle_lock.acquire(blocking=False):
            return
        try:
            if self._refresh_in_progress.is_set() or self.config.active_mode != "xray_core":
                return
            if not self.xray_runtime.is_running():
                if self.xray_runtime.active_result is not None and (now - self._xray_restart_attempted_at) >= 20.0:
                    self._xray_restart_attempted_at = now
                    self._log("[sing-box] core is not running, restarting active node")
                    if self._shutdown_requested:
                        return
                    self.xray_runtime.start()
                return
            latency = self.xray_runtime.probe_active_latency(timeout=min(5.0, float(self.config.xray_probe_timeout_sec or 8.0)))
            if latency is None:
                self._xray_health_fail_streak += 1
                self._xray_high_latency_streak = 0
                self._xray_full_refresh_candidate_since = 0.0
                self._log(
                    "[sing-box] active node health probe failed, "
                    f"streak={self._xray_health_fail_streak}/{XRAY_HEALTH_FAIL_RESTART_STREAK}"
                )
                self._emit(
                    "xray_health_degraded",
                    reason="health_failed",
                    fail_streak=self._xray_health_fail_streak,
                    required_streak=XRAY_HEALTH_FAIL_RESTART_STREAK,
                )
                if (
                    self._xray_health_fail_streak >= XRAY_HEALTH_FAIL_RESTART_STREAK
                    and (now - self._xray_restart_attempted_at) >= XRAY_QUICK_SWITCH_COOLDOWN_SEC
                ):
                    self._xray_restart_attempted_at = now
                    self._emit("xray_core_restart_started", fail_streak=self._xray_health_fail_streak)
                    self._log("[sing-box] active tunnel is unhealthy, restarting local core")
                    self.xray_runtime.restart()
                    self._xray_health_fail_streak = 0
                return
            self._xray_health_fail_streak = 0
            self._emit(
                "xray_health",
                latency_ms=latency,
                threshold_ms=XRAY_QUICK_SWITCH_LATENCY_MS,
                full_threshold_ms=XRAY_FULL_REFRESH_LATENCY_MS,
            )
            if self.config.xray_subscription_urls != DEFAULT_XRAY_SUBSCRIPTIONS and (now - self._last_xray_speed_sample_at) >= XRAY_SPEED_SAMPLE_INTERVAL_SEC:
                self._last_xray_speed_sample_at = now
                speed = self.xray_runtime.probe_active_download_speed(
                    timeout=max(6.0, float(self.config.xray_probe_timeout_sec or 8.0))
                )
                if speed is not None:
                    self._emit("xray_speed_sample", download_kbps=speed)
            if latency < XRAY_QUICK_SWITCH_LATENCY_MS:
                self._xray_high_latency_streak = 0
                self._xray_full_refresh_candidate_since = 0.0
                return
            self._xray_high_latency_streak += 1
            full_latency_candidate = latency >= XRAY_FULL_REFRESH_LATENCY_MS
            held_for_sec = 0.0
            if full_latency_candidate:
                if self._xray_full_refresh_candidate_since <= 0:
                    self._xray_full_refresh_candidate_since = now
                held_for_sec = max(0.0, now - self._xray_full_refresh_candidate_since)
            else:
                self._xray_full_refresh_candidate_since = 0.0
            required_streak = XRAY_FULL_REFRESH_CONFIRM_STREAK if full_latency_candidate else XRAY_QUICK_SWITCH_CONFIRM_STREAK
            required_sec = XRAY_FULL_REFRESH_CONFIRM_SEC if full_latency_candidate else 0.0
            self._log(
                f"[sing-box] high latency {latency:.0f} ms, "
                f"streak={self._xray_high_latency_streak}/{required_streak}, "
                f"held={held_for_sec:.0f}/{required_sec:.0f}s"
            )
            self._emit(
                "xray_high_latency_observed",
                latency_ms=latency,
                threshold_ms=XRAY_FULL_REFRESH_LATENCY_MS if full_latency_candidate else XRAY_QUICK_SWITCH_LATENCY_MS,
                streak=self._xray_high_latency_streak,
                required_streak=required_streak,
                held_for_sec=held_for_sec,
                required_sec=required_sec,
            )
            if self._xray_high_latency_streak < XRAY_QUICK_SWITCH_CONFIRM_STREAK:
                return
            # Высокий пинг (в т.ч. >= 300 мс) лечится быстрым пинг-сортированием
            # кандидатов, а не полным пересбором подписок. Полный refresh при
            # авто-переключении по латентности больше не запускается — он остаётся
            # только для ручного обновления или при отсутствии рабочих нод.
            best_cached_latency = self._run_xray_quick_sort_if_due(now, latency=latency)
            if best_cached_latency is not None and best_cached_latency < XRAY_FULL_REFRESH_LATENCY_MS:
                self._xray_full_refresh_candidate_since = 0.0
                self._xray_high_latency_streak = 0
        finally:
            self._health_cycle_lock.release()

    def _best_cached_xray_latency(self) -> float | None:
        latencies: list[float] = []
        # Полностью проверенные (приоритет) + пропингованные кандидаты.
        sources = [
            *(getattr(self.xray_runtime, "last_working", []) or []),
            *(getattr(self.xray_runtime, "ping_candidates", []) or []),
        ]
        for item in sources:
            value = getattr(item, "latency_ms", None)
            if value is None:
                continue
            with contextlib.suppress(TypeError, ValueError):
                if float(value) > 0:
                    latencies.append(float(value))
        return min(latencies) if latencies else None

    def _run_xray_quick_sort_if_due(self, now: float, *, latency: float) -> float | None:
        if self._shutdown_requested:
            return self._best_cached_xray_latency()
        if (now - self._last_xray_quick_sort_at) < XRAY_QUICK_SWITCH_COOLDOWN_SEC:
            return self._best_cached_xray_latency()
        if not self.xray_runtime.last_working and not self.xray_runtime.ping_candidates:
            self._run_xray_full_refresh_if_due(now, reason="no_cached_nodes")
            return None
        self._last_xray_quick_sort_at = now
        self._emit(
            "xray_background_quick_sort_started",
            latency_ms=latency,
            threshold_ms=XRAY_QUICK_SWITCH_LATENCY_MS,
        )
        self._refresh_in_progress.set()
        self.last_refresh_started_at = time.time()
        try:
            self._log(f"[sing-box] background quick ping-sort started ({latency:.0f} ms)")
            self.xray_runtime.quick_sort_by_ping(cancel_event=self.live_probe_stop)
        except Exception as exc:
            self._log(f"[sing-box] background quick ping-sort failed: {exc}")
            self._emit("xray_background_refresh_failed", error=str(exc))
        finally:
            self.last_refresh_finished_at = time.time()
            self._refresh_in_progress.clear()
        return self._best_cached_xray_latency()

    def _run_xray_full_refresh_if_due(
        self,
        now: float,
        *,
        reason: str,
        latency: float | None = None,
        streak: int = 0,
        held_for_sec: float = 0.0,
        fail_streak: int = 0,
    ) -> None:
        if self._shutdown_requested:
            return
        if (now - self._last_xray_auto_refresh_at) < XRAY_AUTO_REFRESH_COOLDOWN_SEC:
            return
        self._last_xray_auto_refresh_at = now
        self._xray_high_latency_streak = 0
        self._xray_full_refresh_candidate_since = 0.0
        self._xray_health_fail_streak = 0
        self._run_xray_background_refresh(
            reason=reason,
            latency_ms=latency,
            streak=streak,
            held_for_sec=held_for_sec,
            fail_streak=fail_streak,
        )

    def _run_xray_background_refresh(
        self,
        *,
        reason: str,
        latency_ms: float | None = None,
        streak: int = 0,
        held_for_sec: float = 0.0,
        fail_streak: int = 0,
    ) -> None:
        if self._shutdown_requested:
            return
        if self._refresh_in_progress.is_set():
            return
        self._refresh_in_progress.set()
        self.last_refresh_started_at = time.time()
        self._emit(
            "xray_background_refresh_started",
            reason=reason,
            threshold_ms=XRAY_FULL_REFRESH_LATENCY_MS,
            latency_ms=latency_ms,
            streak=streak,
            held_for_sec=held_for_sec,
            fail_streak=fail_streak,
        )
        try:
            self._log(f"[sing-box] background refresh started ({reason})")
            self.xray_runtime.refresh(cancel_event=self.live_probe_stop)
        except Exception as exc:
            self._log(f"[sing-box] background refresh failed: {exc}")
            self._emit("xray_background_refresh_failed", error=str(exc))
        finally:
            self.last_refresh_finished_at = time.time()
            self._refresh_in_progress.clear()

    def _run_background_health_cycle(self) -> None:
        if not self._health_cycle_lock.acquire(blocking=False):
            return
        try:
            if self._refresh_in_progress.is_set():
                return
            if self._run_mtproxy_latency_guard():
                return
            pressure = self._active_media_transfer_pressure()
            if pressure["active_media"] > 0 or pressure["active_heavy"] > 0:
                return
            now = time.time()
            prefer_media = (
                pressure["active_media"] > 0
                or pressure["active_heavy"] > 0
                or (now - self._last_media_activity_at) <= 60.0
            )
            focused_interval = 35.0 if self.local_server.is_running() else 75.0
            if prefer_media and self.local_server.is_running():
                focused_interval = 24.0
            if pressure["active_heavy"] > 0:
                focused_interval = 12.0
            if (now - self._last_focused_probe_at) >= focused_interval:
                self._run_live_probe_once(focused=True, prefer_media=prefer_media)
                self._last_focused_probe_at = now

            # Широкий замер пула (top-N целиком) — заметно реже сфокусированного:
            # он дороже и нужен только для периодической переоценки латентности.
            # broad_interval раньше не был определён (NameError глушился
            # except в _live_probe_loop) — широкий замер фактически не работал.
            broad_interval = 300.0 if self.local_server.is_running() else 600.0
            if (now - self._last_broad_probe_at) >= broad_interval:
                self._run_live_probe_once(
                    focused=False,
                    prefer_media=prefer_media and pressure["recent_media"] > 0,
                )
                self._last_broad_probe_at = now

        finally:
            self._health_cycle_lock.release()

    def _run_mtproxy_latency_guard(self) -> bool:
        if self.config.active_mode != "mtproxy_picker" or not self.local_server.is_running():
            return False
        now = time.time()
        if (now - self._last_mtproxy_health_at) < MTPROXY_HEALTH_INTERVAL_SEC:
            return False
        self._last_mtproxy_health_at = now
        best = self.pool.best()
        if best is None:
            return False
        latency = best.telegram_ping_ms
        if latency is None:
            return False
        self._emit(
            "mtproxy_health",
            latency_ms=latency,
            threshold_ms=MTPROXY_QUICK_SWITCH_LATENCY_MS,
            full_threshold_ms=MTPROXY_FULL_REFRESH_LATENCY_MS,
        )
        if latency < MTPROXY_QUICK_SWITCH_LATENCY_MS:
            self._mtproxy_high_latency_streak = 0
            self._mtproxy_full_refresh_candidate_since = 0.0
            return False

        self._mtproxy_high_latency_streak += 1
        full_latency_candidate = latency >= MTPROXY_FULL_REFRESH_LATENCY_MS
        held_for_sec = 0.0
        if full_latency_candidate:
            if self._mtproxy_full_refresh_candidate_since <= 0:
                self._mtproxy_full_refresh_candidate_since = now
            held_for_sec = max(0.0, now - self._mtproxy_full_refresh_candidate_since)
        else:
            self._mtproxy_full_refresh_candidate_since = 0.0
        required_streak = MTPROXY_FULL_REFRESH_CONFIRM_STREAK if full_latency_candidate else MTPROXY_QUICK_SWITCH_CONFIRM_STREAK
        required_sec = MTPROXY_FULL_REFRESH_CONFIRM_SEC if full_latency_candidate else 0.0
        self._log(
            f"[mtproxy] high latency {latency:.0f} ms, "
            f"streak={self._mtproxy_high_latency_streak}/{required_streak}, "
            f"held={held_for_sec:.0f}/{required_sec:.0f}s"
        )
        self._emit(
            "mtproxy_high_latency_observed",
            latency_ms=latency,
            threshold_ms=MTPROXY_FULL_REFRESH_LATENCY_MS if full_latency_candidate else MTPROXY_QUICK_SWITCH_LATENCY_MS,
            streak=self._mtproxy_high_latency_streak,
            required_streak=required_streak,
            held_for_sec=held_for_sec,
            required_sec=required_sec,
        )
        if self._mtproxy_high_latency_streak < MTPROXY_QUICK_SWITCH_CONFIRM_STREAK:
            return False

        best_cached_latency = self._run_mtproxy_quick_sort_if_due(now, latency=latency)
        if best_cached_latency is not None and best_cached_latency < MTPROXY_FULL_REFRESH_LATENCY_MS:
            self._mtproxy_high_latency_streak = 0
            self._mtproxy_full_refresh_candidate_since = 0.0
            return True

        if (
            full_latency_candidate
            and self._mtproxy_high_latency_streak >= MTPROXY_FULL_REFRESH_CONFIRM_STREAK
            and held_for_sec >= MTPROXY_FULL_REFRESH_CONFIRM_SEC
            and (best_cached_latency is None or best_cached_latency >= MTPROXY_FULL_REFRESH_LATENCY_MS)
        ):
            self._run_mtproxy_full_refresh_if_due(
                now,
                reason=f"latency_{latency:.0f}ms",
                latency=latency,
                streak=self._mtproxy_high_latency_streak,
                held_for_sec=held_for_sec,
            )
            return True
        return False

    def _best_cached_mtproxy_latency(self) -> float | None:
        candidates = self.pool.select_candidates(is_media=False, limit=max(1, min(16, self.pool.count())))
        latencies: list[float] = []
        for item in candidates:
            value = item.telegram_ping_ms
            if value is None:
                continue
            with contextlib.suppress(TypeError, ValueError):
                if float(value) > 0:
                    latencies.append(float(value))
        best = self.pool.best()
        if best is not None and best.telegram_ping_ms is not None:
            with contextlib.suppress(TypeError, ValueError):
                if float(best.telegram_ping_ms) > 0:
                    latencies.append(float(best.telegram_ping_ms))
        return min(latencies) if latencies else None

    def _run_mtproxy_quick_sort_if_due(self, now: float, *, latency: float) -> float | None:
        if self._shutdown_requested:
            return self._best_cached_mtproxy_latency()
        if (now - self._last_mtproxy_quick_sort_at) < MTPROXY_QUICK_SWITCH_COOLDOWN_SEC:
            return self._best_cached_mtproxy_latency()
        if self.pool.count() <= 0:
            self._run_mtproxy_full_refresh_if_due(now, reason="no_cached_proxies")
            return None
        self._last_mtproxy_quick_sort_at = now
        self._log(f"[mtproxy] high latency {latency:.0f} ms, quick ping-sort")
        self._emit("mtproxy_background_quick_sort_started", latency_ms=latency, threshold_ms=MTPROXY_QUICK_SWITCH_LATENCY_MS)
        self.quick_probe_pool(limit=max(self.config.live_probe_top_n, 12), reason="latency_guard")
        return self._best_cached_mtproxy_latency()

    def _run_mtproxy_full_refresh_if_due(
        self,
        now: float,
        *,
        reason: str,
        latency: float | None = None,
        streak: int = 0,
        held_for_sec: float = 0.0,
    ) -> None:
        if self._shutdown_requested:
            return
        if (now - self._last_mtproxy_auto_refresh_at) < MTPROXY_AUTO_REFRESH_COOLDOWN_SEC:
            return
        self._last_mtproxy_auto_refresh_at = now
        self._mtproxy_high_latency_streak = 0
        self._mtproxy_full_refresh_candidate_since = 0.0
        self._emit(
            "mtproxy_background_refresh_started",
            reason=reason,
            threshold_ms=MTPROXY_FULL_REFRESH_LATENCY_MS,
            latency_ms=latency,
            streak=streak,
            held_for_sec=held_for_sec,
        )
        self._log(f"[mtproxy] sustained high latency, background web refresh ({reason})")
        self.run_refresh(manual=False)

    def _run_live_probe_once(self, *, focused: bool, prefer_media: bool = False) -> None:
        if self._refresh_in_progress.is_set():
            return
        if focused:
            candidates = self.pool.select_monitor_targets(limit=3 if prefer_media else 2, prefer_media=prefer_media)
        elif prefer_media:
            candidates = self.pool.select_turbo_media_candidates(limit=max(2, min(5, self.config.live_probe_top_n)))
        else:
            candidates = self.pool.select_candidates(is_media=False, limit=max(1, min(4, self.config.live_probe_top_n)))
        if not candidates:
            return

        settings = ProbeSettings(
            duration=min(3.5, max(2.0, float(self.config.live_probe_duration_sec if not focused else 2.5))),
            interval=0.7,
            timeout=min(6.0, self.config.timeout),
            max_latency_ms=self.config.max_latency_ms,
            min_success_rate=0.34,
            max_high_latency_ratio=1.0,
            high_latency_streak=5,
            unreachable_failures=2,
        )
        outcomes = run_async(
            probe_all(
                proxies=[item.proxy for item in candidates],
                settings=settings,
                concurrency=max(1, min((3 if focused and prefer_media else 2 if focused else 4), len(candidates))),
                verbose=False,
                log_sink=self._log,
                event_sink=None,
            )
        )
        for outcome in outcomes:
            ok = outcome.successes > 0
            cooldown_reason = self.pool.update_live_probe(
                outcome.proxy.key,
                outcome.avg_latency_ms,
                ok,
                outcome.reason,
                max_latency_ms=float(self.config.max_latency_ms or 300.0),
                high_latency_streak_limit=1 if prefer_media and focused else 2 if focused else 3,
                failure_limit=1 if prefer_media and focused else 2 if focused else 3,
                cooldown_seconds=180.0 if focused else 120.0,
            )
            if cooldown_reason:
                self._log(f"[live] demoted {outcome.proxy.host}:{outcome.proxy.port} -> {cooldown_reason}")
                self._emit(
                    "proxy_cooldown",
                    host=outcome.proxy.host,
                    port=outcome.proxy.port,
                    reason=cooldown_reason,
                )
        self._emit("live_probe_updated", count=len(outcomes), focused=focused, prefer_media=prefer_media)

    def _handle_internal_event(self, event_name: str, payload: dict[str, Any]) -> None:
        now = time.time()
        if event_name == "local_upstream_selected" and bool(payload.get("is_media")):
            self._last_media_activity_at = now
            return
        if event_name == "local_media_activity":
            self._last_media_activity_at = now
            if bool(payload.get("heavy_upload")):
                self._last_heavy_upload_at = now
            return
        if event_name == "local_session_closed" and (bool(payload.get("is_media")) or bool(payload.get("heavy_upload"))):
            self._last_media_activity_at = now
            if bool(payload.get("heavy_upload")):
                self._last_heavy_upload_at = now

    def _export_combined_results(
        self,
        base_result: CollectorRunResult,
        all_outcomes: list[ProbeOutcome],
        working: list[ProbeOutcome],
        rejected: list[ProbeOutcome],
    ) -> None:
        out_dir = self._out_dir_path()
        out_dir.mkdir(parents=True, exist_ok=True)
        all_txt_path = out_dir / ALL_FILE_NAME
        working_txt_path = out_dir / LIST_FILE_NAME
        fast_txt_path = out_dir / FAST_LIST_FILE_NAME
        rejected_txt_path = out_dir / REJECTED_FILE_NAME
        report_json_path = out_dir / REPORT_FILE_NAME
        source_audit_path = out_dir / SOURCE_AUDIT_FILE_NAME
        socks5_all_txt_path = out_dir / SOCKS5_ALL_FILE_NAME
        socks5_working_txt_path = out_dir / SOCKS5_FILE_NAME
        socks5_rejected_txt_path = out_dir / SOCKS5_REJECTED_FILE_NAME

        fast_urls = [item.proxy.url for item in self._select_fast_candidates(working)]
        self._write_url_list(all_txt_path, [item.proxy.url for item in all_outcomes])
        self._write_url_list(working_txt_path, [item.proxy.url for item in working])
        self._write_url_list(fast_txt_path, fast_urls)
        self._write_url_list(rejected_txt_path, [item.proxy.url for item in rejected])
        # SOCKS5: все найденные — socks5_all_list.txt; прошедшие проверку через
        # DC Telegram (connect + req_pq auth + upload) — socks5_list.txt.
        self._write_url_list(socks5_all_txt_path, [record.url for record in base_result.socks5])
        socks5_probes = list(getattr(base_result, "socks5_probes", []) or [])
        if socks5_probes:
            socks5_accepted = sorted(
                ((record, result) for record, result in socks5_probes if result.accepted),
                key=lambda item: (-item[1].telegram_score, -float(item[1].upload_kbps or 0), item[0].url),
            )
            self._write_url_list(
                socks5_working_txt_path,
                [record.url for record, _result in socks5_accepted],
            )
            self._write_url_list(
                socks5_rejected_txt_path,
                [record.url for record, result in socks5_probes if not result.accepted],
            )
        elif base_result.socks5:
            # Пробинг выключен — прежнее поведение (все ссылки как рабочие-кандидаты).
            self._write_url_list(socks5_working_txt_path, [record.url for record in base_result.socks5])

        report = build_report(
            base_result.source_summaries,
            [item.proxy for item in all_outcomes],
            base_result.socks5,
            all_outcomes,
            base_result.config,
            socks5_probes=socks5_probes,
        )
        report["notes"].append("Local app runtime may further reprioritize proxies using live media/session telemetry.")
        source_audit = self._build_source_audit(base_result.source_summaries, all_outcomes)
        report["source_audit"] = source_audit
        report["proxies"] = self._augment_report_proxy_rows(report["proxies"])
        self._write_json_file(report_json_path, report)
        self._atomic_write(source_audit_path, self._format_source_audit(source_audit))

        self.last_export = {
            "all_txt_path": str(all_txt_path),
            "working_txt_path": str(working_txt_path),
            "fast_txt_path": str(fast_txt_path),
            "rejected_txt_path": str(rejected_txt_path),
            "socks5_txt_path": str(socks5_working_txt_path),
            "socks5_all_txt_path": str(socks5_all_txt_path),
            "socks5_rejected_txt_path": str(socks5_rejected_txt_path),
            "report_json_path": str(report_json_path),
            "source_audit_path": str(source_audit_path),
        }
        self._emit(
            "files_written",
            out_dir=str(out_dir),
            all_txt_path=str(all_txt_path),
            working_txt_path=str(working_txt_path),
            fast_txt_path=str(fast_txt_path),
            rejected_txt_path=str(rejected_txt_path),
            socks5_txt_path=str(socks5_working_txt_path),
            socks5_all_txt_path=str(socks5_all_txt_path),
            socks5_rejected_txt_path=str(socks5_rejected_txt_path),
            report_json_path=str(report_json_path),
            source_audit_path=str(source_audit_path),
        )

    def _build_source_audit(self, source_summaries: list[Any], outcomes: list[ProbeOutcome]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for summary in source_summaries:
            source_url = str(summary.source_url)
            source_outcomes = [item for item in outcomes if source_url in item.proxy.sources]
            reason_counts: dict[str, int] = {}
            for outcome in source_outcomes:
                reason_counts[outcome.reason] = reason_counts.get(outcome.reason, 0) + 1
            rows.append(
                {
                    "source_url": source_url,
                    "fetched_count": len(summary.fetched_urls),
                    "fetched_urls": list(summary.fetched_urls),
                    "errors": list(summary.errors),
                    "error_count": len(summary.errors),
                    "mtproxy_found": int(getattr(summary, "mtproxy_found", 0)),
                    "mtproxy_new": int(getattr(summary, "mtproxy_new", 0)),
                    "mtproxy_duplicate": int(getattr(summary, "mtproxy_duplicate", 0)),
                    "socks5_found": int(getattr(summary, "socks5_found", 0)),
                    "socks5_new": int(getattr(summary, "socks5_new", 0)),
                    "socks5_duplicate": int(getattr(summary, "socks5_duplicate", 0)),
                    "script_urls_found": int(getattr(summary, "script_urls_found", 0)),
                    "data_urls_found": int(getattr(summary, "data_urls_found", 0)),
                    "probed_unique": len(source_outcomes),
                    "working": sum(1 for item in source_outcomes if item.accepted),
                    "rejected": sum(1 for item in source_outcomes if not item.accepted),
                    "reasons": dict(sorted(reason_counts.items())),
                }
            )
        rows.sort(key=lambda item: (int(item["working"]), int(item["mtproxy_new"]), int(item["mtproxy_found"])), reverse=True)
        return rows

    @staticmethod
    def _format_source_audit(rows: list[dict[str, Any]]) -> str:
        lines = [
            "MTProxy AutoSwitch source audit",
            f"generated_at={time.strftime('%Y-%m-%d %H:%M:%S')}",
            "",
        ]
        totals = {
            "found": sum(int(row.get("mtproxy_found") or 0) for row in rows),
            "new": sum(int(row.get("mtproxy_new") or 0) for row in rows),
            "duplicate": sum(int(row.get("mtproxy_duplicate") or 0) for row in rows),
            "probed": sum(int(row.get("probed_unique") or 0) for row in rows),
            "working": sum(int(row.get("working") or 0) for row in rows),
            "rejected": sum(int(row.get("rejected") or 0) for row in rows),
            "errors": sum(int(row.get("error_count") or 0) for row in rows),
        }
        lines.append(
            "TOTAL "
            f"found={totals['found']} new={totals['new']} duplicate={totals['duplicate']} "
            f"probed_refs={totals['probed']} working_refs={totals['working']} "
            f"rejected_refs={totals['rejected']} errors={totals['errors']}"
        )
        lines.append("")
        for index, row in enumerate(rows, start=1):
            reasons = ", ".join(f"{key}:{value}" for key, value in dict(row.get("reasons") or {}).items()) or "-"
            lines.append(f"[{index}] {row.get('source_url')}")
            lines.append(
                "    "
                f"fetched={row.get('fetched_count')} errors={row.get('error_count')} "
                f"mtproxy_found={row.get('mtproxy_found')} new={row.get('mtproxy_new')} "
                f"duplicate={row.get('mtproxy_duplicate')} probed_refs={row.get('probed_unique')} "
                f"working_refs={row.get('working')} rejected_refs={row.get('rejected')}"
            )
            lines.append(
                "    "
                f"socks5_found={row.get('socks5_found')} scripts={row.get('script_urls_found')} "
                f"data_urls={row.get('data_urls_found')} reasons={reasons}"
            )
            errors = list(row.get("errors") or [])
            if errors:
                for error in errors[:5]:
                    lines.append(f"    error: {error}")
                if len(errors) > 5:
                    lines.append(f"    ... {len(errors) - 5} more errors")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def _select_fast_candidates(self, working: list[ProbeOutcome]) -> list[ProbeOutcome]:
        limit = max(1, int(self.config.fast_list_limit or DEFAULT_FAST_LIST_LIMIT))
        if not working:
            return []
        ordered = sorted(working, key=self._working_priority_key)
        latency_cap = max(float(self.config.max_latency_ms or 300.0) * 0.85, 180.0)
        success_floor = max(float(self.config.min_success_rate or 0.7), 0.85)
        ratio_cap = min(float(self.config.max_high_latency_ratio or 0.6), 0.35)

        selected: list[ProbeOutcome] = []
        selected_keys: set[tuple[str, int, str]] = set()
        selected_hosts: set[str] = set()

        def try_append(outcome: ProbeOutcome, *, unique_host: bool) -> None:
            if len(selected) >= limit or outcome.proxy.key in selected_keys:
                return
            if unique_host and outcome.proxy.host in selected_hosts:
                return
            selected.append(outcome)
            selected_keys.add(outcome.proxy.key)
            selected_hosts.add(outcome.proxy.host)

        preferred = [
            outcome
            for outcome in ordered
            if outcome.success_rate >= success_floor
            and outcome.high_latency_ratio <= ratio_cap
            and (outcome.avg_latency_ms is None or outcome.avg_latency_ms <= latency_cap)
        ]
        for outcome in preferred:
            try_append(outcome, unique_host=True)
        for outcome in preferred:
            try_append(outcome, unique_host=False)
        for outcome in ordered:
            try_append(outcome, unique_host=True)
        for outcome in ordered:
            try_append(outcome, unique_host=False)
        return selected[:limit]

    def _augment_report_proxy_rows(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        pool_rows = {row["url"]: row for row in self.pool.snapshot()}
        for row in rows:
            extra = pool_rows.get(row["url"])
            if extra is None:
                continue
            row["live_latency_ms"] = extra["live_latency_ms"]
            row["media_score"] = extra["media_score"]
            row["deep_media_score"] = extra["deep_media_score"]
            row["deep_media_note"] = extra["deep_media_note"]
        return rows

    def _apply_manual_override_from_config(self) -> None:
        raw_url = str(getattr(self.config, "manual_upstream_url", "") or "").strip()
        if not raw_url:
            self.pool.set_manual_override(None)
            return
        proxy = parse_proxy_link(raw_url, "config", "config")
        if proxy is None:
            self.pool.set_manual_override(None)
            return
        self.pool.set_manual_override(proxy.key)

    def select_manual_upstream(self, proxy_url: str) -> None:
        proxy = parse_proxy_link(str(proxy_url or "").strip(), "manual_select", "manual_select")
        if proxy is None:
            raise ValueError("invalid proxy url")
        if self.pool.snapshot_by_key(proxy.key) is None:
            raise ValueError("proxy not found in current pool")
        self.config.manual_upstream_url = proxy.url
        self.save_config()
        self._apply_manual_override_from_config()
        self._restart_local_server_if_running(reason="manual upstream selected")
        self._emit("manual_upstream_changed", url=self.config.manual_upstream_url)

    def clear_manual_upstream(self) -> None:
        if self.config.manual_upstream_url:
            self.config.manual_upstream_url = ""
            self.save_config()
        self.pool.set_manual_override(None)
        self._restart_local_server_if_running(reason="auto balance selected")
        self._emit("manual_upstream_changed", url="")

    def select_xray_upstream(self, node_url: str) -> None:
        raw_url = str(node_url or "").strip()
        if not raw_url:
            raise ValueError("invalid xray node url")
        self.xray_runtime.update_selection(self.config.balancer_strategy, raw_url, restart=self.config.active_mode == "xray_core")
        self.config.xray_manual_upstream_url = raw_url
        self.save_config()
        self._emit("xray_upstream_changed", url=raw_url)

    def clear_xray_upstream(self) -> None:
        if self.config.xray_manual_upstream_url:
            self.config.xray_manual_upstream_url = ""
            self.save_config()
        self.xray_runtime.update_selection(self.config.balancer_strategy, "", restart=self.config.active_mode == "xray_core")
        self._emit("xray_upstream_changed", url="")

    def sort_mtproxy_pool(self, *, limit: int | None = None) -> int:
        if self.config.active_mode != "mtproxy_picker":
            return self.quick_sort_active_mode()
        checked = self.quick_probe_pool(limit=limit or self.pool.count(), reason="manual_sort")
        self._sync_last_working_from_pool_order()
        self._persist_current_mtproxy_lists()
        self._emit("mtproxy_sort_finished", checked=checked)
        return checked

    def import_mtproxy_urls_from_text(self, text: str) -> dict[str, int]:
        if self.config.active_mode != "mtproxy_picker":
            raise RuntimeError("mtproxy_import_requires_mtproxy_mode")
        raw_text = str(text or "").strip()
        artifacts = scan_text(raw_text, "clipboard", "clipboard")
        parsed: dict[tuple[str, int, str], ProxyRecord] = {}
        for proxy in artifacts.proxies:
            parsed.setdefault(proxy.key, proxy)
        if not parsed:
            self._emit("mtproxy_import_finished", parsed=0, new=0, accepted=0, rejected=0)
            return {"parsed": 0, "new": 0, "accepted": 0, "rejected": 0}

        pool_keys = {tuple(row.get("key")) for row in self.pool.snapshot() if row.get("key")}
        candidates = [proxy for key, proxy in parsed.items() if key not in pool_keys]
        if not candidates:
            self._emit("mtproxy_import_finished", parsed=len(parsed), new=0, accepted=0, rejected=0)
            return {"parsed": len(parsed), "new": 0, "accepted": 0, "rejected": 0}

        self._emit("mtproxy_import_started", parsed=len(parsed), new=len(candidates))
        outcomes = run_async(
            probe_all(
                proxies=candidates,
                settings=self._import_probe_settings(),
                concurrency=max(1, min(32, len(candidates), int(self.config.workers or 1))),
                verbose=False,
                log_sink=self._log,
                event_sink=lambda name, payload: self._emit(f"mtproxy_import_{name}", payload),
            )
        )
        accepted = sorted((item for item in outcomes if item.accepted), key=outcome_sort_key)
        rejected = sorted((item for item in outcomes if not item.accepted), key=lambda item: (item.reason, outcome_sort_key(item)))
        outcome_keys = {item.proxy.key for item in outcomes}
        accepted_keys = {item.proxy.key for item in accepted}

        self.last_working = sorted(
            [item for item in self.last_working if item.proxy.key not in accepted_keys] + accepted,
            key=self._working_priority_key,
        )
        self.last_rejected = sorted(
            [item for item in self.last_rejected if item.proxy.key not in outcome_keys] + rejected,
            key=lambda item: (item.reason, outcome_sort_key(item)),
        )
        self.last_outcomes = [item for item in self.last_outcomes if item.proxy.key not in outcome_keys] + outcomes
        self.pool.replace_outcomes(self.last_working)
        self._invalidate_snapshot_cache()
        self._apply_manual_override_from_config()
        self._persist_current_mtproxy_lists()
        self._emit(
            "mtproxy_import_finished",
            parsed=len(parsed),
            new=len(candidates),
            accepted=len(accepted),
            rejected=len(rejected),
        )
        return {
            "parsed": len(parsed),
            "new": len(candidates),
            "accepted": len(accepted),
            "rejected": len(rejected),
        }

    def import_proxies(self, text: str) -> dict[str, int]:
        """Alias for import_mtproxy_urls_from_text (import proxy list from text)."""
        return self.import_mtproxy_urls_from_text(text)

    def delete_unavailable_mtproxies(self) -> dict[str, int]:
        if self.config.active_mode != "mtproxy_picker":
            raise RuntimeError("mtproxy_delete_requires_mtproxy_mode")
        rejected_keys = {item.proxy.key for item in self.last_rejected}
        cooldown_keys = self.pool.cooldown_keys()
        delete_keys = rejected_keys | cooldown_keys
        if not delete_keys:
            self._emit("mtproxy_delete_finished", removed=0)
            return {"removed": 0}

        manual_proxy = parse_proxy_link(self.config.manual_upstream_url, "manual", "manual") if self.config.manual_upstream_url else None
        if manual_proxy is not None and manual_proxy.key in delete_keys:
            self.config.manual_upstream_url = ""
            self.save_config()

        removed_from_pool = self.pool.drop_unavailable()
        removed_from_pool += self.pool.remove_keys(delete_keys)
        self._invalidate_snapshot_cache()
        self.last_working = [item for item in self.last_working if item.proxy.key not in delete_keys]
        self.last_rejected = [item for item in self.last_rejected if item.proxy.key not in delete_keys]
        self.last_outcomes = [item for item in self.last_outcomes if item.proxy.key not in delete_keys]
        self._persist_current_mtproxy_lists()
        self._emit("mtproxy_delete_finished", removed=len(delete_keys), removed_from_pool=removed_from_pool)
        return {"removed": len(delete_keys), "removed_from_pool": removed_from_pool}

    def delete_unavailable_proxies(self) -> dict[str, int]:
        """Alias for delete_unavailable_mtproxies."""
        return self.delete_unavailable_mtproxies()

    def pool_health_report(self) -> list[dict[str, Any]]:
        """Return a health report table for the current proxy pool."""
        return self.pool.get_health_report()

    def pool_leaderboard(self, *, limit: int = 10) -> list[dict[str, Any]]:
        """Return the top-N most stable proxies (leaderboard)."""
        return self.pool.get_health_report()[: max(1, int(limit))]

    def pool_priority_list(self) -> list[dict[str, Any]]:
        """Return the full pool ordered by selection priority."""
        states = self.pool.get_priority_list()
        rows_by_key = {row["key"]: row for row in self.pool.get_health_report()}
        return [dict(rows_by_key[state.key]) for state in states if state.key in rows_by_key]

    def stress_test_mtproxy_pool(self, *, limit: int = 24) -> dict[str, int]:
        if self.config.active_mode != "mtproxy_picker":
            raise RuntimeError("mtproxy_stress_requires_mtproxy_mode")
        if self.pool.count() <= 0:
            self._emit("mtproxy_stress_finished", total=0, stable=0, rejected=0, media_probed=0)
            return {"total": 0, "stable": 0, "rejected": 0, "media_probed": 0}

        candidates = self.pool.get_priority_list()[:max(1, limit)]
        proxies = [item.proxy for item in candidates]
        self._emit("mtproxy_stress_started", total=len(proxies))
        settings = ProbeSettings(
            duration=60.0,
            interval=2.0,
            timeout=max(5.0, min(10.0, float(self.config.timeout or 8.0))),
            max_latency_ms=float(self.config.max_latency_ms or 300.0),
            min_success_rate=0.9,
            max_high_latency_ratio=0.25,
            high_latency_streak=2,
            unreachable_failures=2,
        )
        outcomes = run_async(
            probe_all(
                proxies=proxies,
                settings=settings,
                concurrency=max(1, min(24, len(proxies), int(self.config.workers or 1))),
                verbose=False,
                log_sink=self._log,
                event_sink=lambda name, payload: self._emit(f"mtproxy_stress_{name}", payload),
            )
        )

        stable: list[ProbeOutcome] = []
        rejected: list[ProbeOutcome] = []
        for outcome in outcomes:
            strict_ok = (
                outcome.accepted
                and outcome.success_rate >= 0.9
                and outcome.high_latency_ratio <= 0.25
                and outcome.max_consecutive_failures <= 1
                and outcome.max_consecutive_high_latency < 2
            )
            if strict_ok:
                stable.append(outcome)
            else:
                outcome.accepted = False
                if outcome.reason == "ok":
                    outcome.reason = "stress_unstable"
                rejected.append(outcome)

        if mass_failure(outcomes) or not stable or len(rejected) * 5 >= len(outcomes) * 3:
            report = dict(total=len(outcomes), stable=len(stable), rejected=len(rejected), preserved=True)
            self._log("Массовый сбой стресс-теста. Пул оставлен без изменений.")
            self._emit("mtproxy_stress_finished", **report)
            return report
        tested_keys = {item.proxy.key for item in outcomes}
        self.last_working = sorted(
            [item for item in self.last_working if item.proxy.key not in tested_keys] + stable,
            key=self._working_priority_key,
        )
        self.last_rejected = sorted(
            [item for item in self.last_rejected if item.proxy.key not in tested_keys] + rejected,
            key=lambda item: (item.reason, outcome_sort_key(item)),
        )
        self.last_outcomes = [item for item in self.last_outcomes if item.proxy.key not in tested_keys] + outcomes
        self.pool.replace_outcomes(self.last_working)
        self._invalidate_snapshot_cache()
        self._apply_manual_override_from_config()
        self._persist_current_mtproxy_lists()
        self._emit(
            "mtproxy_stress_finished",
            total=len(outcomes),
            stable=len(stable),
            rejected=len(rejected),
        )
        return {
            "total": len(outcomes),
            "stable": len(stable),
            "rejected": len(rejected),
        }

    def stress_test_xray_pool(self, *, limit: int = 24) -> dict[str, int]:
        """Стресс-тест vless-конфигов (xray_core режим).

        Три этапа на каждую ноду:
        1. доступность api.telegram.org (HEAD);
        2. MTProto-latency по DC Telegram (149.154.167.x);
        3. спид-тест загрузки (M-Lab NDT7 / speed.cloudflare.com).
        """
        if self.config.active_mode != "xray_core":
            raise RuntimeError("xray_stress_requires_xray_mode")

        core_result = self.xray_runtime.stress_test(limit=limit)
        stable = core_result.get("stable") or []
        rejected = core_result.get("rejected") or 0
        total = core_result.get("total") or 0

        self._emit(
            "xray_stress_finished",
            total=total,
            stable=len(stable),
            rejected=rejected,
        )
        return {
            "total": total,
            "stable": len(stable),
            "rejected": rejected,
            "preserved": bool(core_result.get("preserved")),
        }

    def quick_probe_pool(self, *, limit: int = 8, reason: str = "manual") -> int:
        if self.pool.count() <= 0:
            return 0
        with self._health_cycle_lock:
            pressure = self._active_media_transfer_pressure()
            if pressure["active_media"] > 0 or pressure["active_heavy"] > 0:
                self._log(
                    f"[quick-probe] skipped during active media (reason={reason} "
                    f"active_media={pressure['active_media']} active_heavy={pressure['active_heavy']})"
                )
                self._emit("quick_probe_skipped", reason=reason, **pressure)
                return 0
            now = time.time()
            if reason == "startup" and (now - self._last_quick_probe_at) < 20.0:
                return 0
            if reason.startswith("manual"):
                candidates = self.pool.get_priority_list()[:max(1,limit)]
            else:
                candidates = self.pool.select_candidates(is_media=False, limit=max(1, min(limit, self.pool.count())))
            if not candidates:
                return 0
            self._emit("quick_probe_started", total=len(candidates), reason=reason)
            settings = ProbeSettings(
                duration=2.4 if reason == "startup" else 3.0,
                media_enabled=False,
                interval=0.6,
                timeout=min(5.5, max(3.0, float(self.config.timeout))),
                max_latency_ms=min(280.0, max(180.0, float(self.config.max_latency_ms or 300.0))),
                min_success_rate=0.34,
                max_high_latency_ratio=1.0,
                high_latency_streak=4,
                unreachable_failures=1,
            )
            outcomes = run_async(
                probe_all(
                    proxies=[item.proxy for item in candidates],
                    settings=settings,
                    concurrency=max(1, min(12, len(candidates))),
                    verbose=False,
                    log_sink=self._log,
                    event_sink=None,
                )
            )
            if reason.startswith("manual") and mass_failure(outcomes):
                self._log("Массовый сбой проверки. Пул оставлен без изменений.")
                self._emit("quick_probe_finished", total=len(outcomes), reason=reason, preserved=True)
                return len(outcomes)
            for outcome in outcomes:
                self.pool.update_live_probe(
                    outcome.proxy.key,
                    outcome.avg_latency_ms,
                    outcome.successes > 0,
                    outcome.reason,
                    max_latency_ms=float(self.config.max_latency_ms or 300.0),
                    high_latency_streak_limit=3,
                    failure_limit=2,
                    cooldown_seconds=240.0 if reason == "startup" else 180.0,
                )
            self._last_quick_probe_at = time.time()
            self._emit("quick_probe_finished", total=len(outcomes), reason=reason)
            return len(outcomes)

    def _load_manual_list_proxies(self) -> list[ProxyRecord]:
        paths = self._list_file_candidates(FAST_LIST_FILE_NAME, LIST_FILE_NAME)
        for root in self._user_list_roots():
            paths.append(root / LEGACY_OUT_DIR_NAME / LEGACY_WORKING_FILE_NAME)
        proxies: dict[tuple[str, int, str], ProxyRecord] = {}
        for path in paths:
            if not path.exists():
                continue
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except Exception as exc:
                self._log(f"[manual-list] failed to read {path.name}: {exc}")
                continue
            for raw_line in lines:
                line = raw_line.strip()
                if not line:
                    continue
                proxy = parse_proxy_link(line, str(path), str(path))
                if proxy is None:
                    continue
                proxy.sources.add(f"file:{path.name}")
                proxies[proxy.key] = proxy
        return list(proxies.values())

    def _load_known_working_proxy_records(self) -> list[ProxyRecord]:
        limit = max(48, min(96, int(self.config.max_proxies or 0) or 96))
        paths = self._list_file_candidates(FAST_LIST_FILE_NAME, TG_PARSED_FILE_NAME, REPORT_FILE_NAME, LIST_FILE_NAME)
        for root in self._user_list_roots():
            paths.extend(
                [
                    root / LEGACY_OUT_DIR_NAME / LEGACY_WORKING_FILE_NAME,
                    root / LEGACY_OUT_DIR_NAME / LEGACY_REPORT_FILE_NAME,
                ]
            )
        proxies: dict[tuple[str, int, str], ProxyRecord] = {}
        for path in paths:
            if len(proxies) >= limit:
                break
            if path.suffix.lower() == ".json":
                for outcome in self._load_seed_outcomes(path, source_name=f"known:{path.name}"):
                    if len(proxies) >= limit:
                        break
                    outcome.proxy.sources.add(f"known:{path.name}")
                    proxies.setdefault(outcome.proxy.key, outcome.proxy)
                continue
            for raw_url in self._read_url_list(path):
                if len(proxies) >= limit:
                    break
                proxy = parse_proxy_link(raw_url, f"known:{path.name}", str(path))
                if proxy is None:
                    continue
                proxy.sources.add(f"known:{path.name}")
                proxies.setdefault(proxy.key, proxy)
        return list(proxies.values())

    def _read_existing_proxy_list_urls(self) -> list[str]:
        candidates = self._list_file_candidates(FAST_LIST_FILE_NAME, LIST_FILE_NAME)
        for root in self._user_list_roots():
            candidates.append(root / LEGACY_OUT_DIR_NAME / LEGACY_WORKING_FILE_NAME)
        merged: list[str] = []
        seen: set[str] = set()
        for path in candidates:
            for url in self._read_url_list(path):
                if url in seen:
                    continue
                seen.add(url)
                merged.append(url)
        return merged

    def _merge_existing_proxy_list(self, existing_urls: list[str], fresh_urls: list[str]) -> list[str]:
        merged: list[str] = []
        seen: set[str] = set()
        for line in existing_urls:
            url = line.strip()
            if not url or url in seen:
                continue
            seen.add(url)
            merged.append(url)
        for line in fresh_urls:
            url = line.strip()
            if not url or url in seen:
                continue
            seen.add(url)
            merged.append(url)
        return merged

    def _read_url_list(self, path: Path) -> list[str]:
        if not path.exists():
            return []
        try:
            return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        except Exception as exc:
            self._log(f"[manual-list] failed to read {path.name}: {exc}")
            return []

    def _write_url_list(self, path: Path, urls: list[str]) -> None:
        # При пустом результате не затираем предыдущие рабочие/SOCKS5 списки:
        # старые файлы остаются доступными для импорта.
        keep_previous_names = {LIST_FILE_NAME, SOCKS5_FILE_NAME}
        if not urls and path.name in keep_previous_names and path.exists():
            self._log(f"[export] keeping previous {path.name} unchanged")
            return
        unique_urls = self._merge_existing_proxy_list([], urls)
        content = "\n".join(unique_urls)
        if content:
            content += "\n"
        self._atomic_write(path, content)

    def _write_json_file(self, path: Path, payload: dict[str, Any]) -> None:
        self._atomic_write(path, json.dumps(payload, ensure_ascii=False, indent=2))

    def _atomic_write(self, path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = path.with_suffix(path.suffix + ".tmp")
        temp_path.write_text(content, encoding="utf-8")
        temp_path.replace(path)

    def _sync_last_working_from_pool_order(self) -> None:
        if not self.last_working:
            return
        order = {
            str(row.get("url") or ""): index
            for index, row in enumerate(self.pool.snapshot())
            if row.get("url")
        }
        self.last_working = sorted(
            self.last_working,
            key=lambda item: (order.get(item.proxy.url, 1_000_000), self._working_priority_key(item)),
        )

    def _persist_current_mtproxy_lists(self) -> None:
        out_dir = self._out_dir_path()
        out_dir.mkdir(parents=True, exist_ok=True)
        all_txt_path = out_dir / ALL_FILE_NAME
        working_txt_path = out_dir / LIST_FILE_NAME
        fast_txt_path = out_dir / FAST_LIST_FILE_NAME
        rejected_txt_path = out_dir / REJECTED_FILE_NAME

        working = list(self.last_working)
        rejected = sorted(self.last_rejected, key=lambda item: (item.reason, outcome_sort_key(item)))
        fast_urls = [item.proxy.url for item in self._select_fast_candidates(working)]

        self._write_url_list(all_txt_path, [item.proxy.url for item in self.last_outcomes])
        self._write_url_list(working_txt_path, [item.proxy.url for item in working])
        self._write_url_list(fast_txt_path, fast_urls)
        self._write_url_list(rejected_txt_path, [item.proxy.url for item in rejected])
        self.last_export.update(
            {
                "all_txt_path": str(all_txt_path),
                "working_txt_path": str(working_txt_path),
                "fast_txt_path": str(fast_txt_path),
                "rejected_txt_path": str(rejected_txt_path),
            }
        )
        self._emit(
            "files_written",
            out_dir=str(out_dir),
            all_txt_path=str(all_txt_path),
            working_txt_path=str(working_txt_path),
            fast_txt_path=str(fast_txt_path),
            rejected_txt_path=str(rejected_txt_path),
        )

    def export_xray_subscription(self, path: Path) -> int:
        """Экспорт текущего списка sing-box конфигов в текстовую подписку.

        Каждая рабочая (или, при отсутствии рабочих, — все найденные) нода
        записывается одной строкой vless://.../vmess://... и т.п. Такой файл
        можно импортировать в любой клиент (v2rayN, sing-box, Hiddify, ...).
        """
        path = Path(path)
        rows: list[str] = []
        seen: set[tuple[str, str, int, str]] = set()
        for item in self.xray_runtime.last_working:
            key = item.node.key
            if key in seen:
                continue
            seen.add(key)
            rows.append(item.node.raw_url)
        if not rows:
            for node in self.xray_runtime.discovered_nodes:
                if node.key in seen:
                    continue
                seen.add(node.key)
                rows.append(node.raw_url)
        if not rows:
            self._log("[xray] export skipped: no working or discovered nodes")
            return 0
        content = "\n".join(rows) + "\n"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self._log(f"[xray] exported {len(rows)} nodes to {path}")
        self._emit(
            "xray_export_done",
            path=str(path),
            count=len(rows),
        )
        return len(rows)

    def _load_initial_pool(self) -> None:
        # Load the full working pool first. fast_list.txt is a capped export subset
        # (DEFAULT_FAST_LIST_LIMIT) and must not win over the complete saved pool.
        report_candidates: list[tuple[Path, str]] = []
        for path in self._list_file_candidates(LIST_FILE_NAME):
            report_candidates.append((path, "default_list"))
        for path in self._list_file_candidates(REPORT_FILE_NAME):
            report_candidates.append((path, "cached_report"))
        for root in self._user_list_roots():
            report_candidates.append((root / LEGACY_OUT_DIR_NAME / LEGACY_WORKING_FILE_NAME, "legacy_working_list"))
        for root in self._user_list_roots():
            report_candidates.append((root / LEGACY_OUT_DIR_NAME / LEGACY_REPORT_FILE_NAME, "legacy_cached_report"))
        for path in self._list_file_candidates(FAST_LIST_FILE_NAME):
            report_candidates.append((path, "fast_list"))
        for report_path, source_name in report_candidates:
            outcomes = self._load_seed_outcomes(report_path, source_name=source_name)
            if not outcomes:
                continue
            if source_name in {"cached_report", "legacy_cached_report"} and len(outcomes) < 3:
                self._log(f"[seed] skipped weak cache {report_path.name}: only {len(outcomes)} working proxies")
                continue

            self.last_outcomes = list(outcomes)
            self.last_working = sorted((item for item in outcomes if item.accepted), key=outcome_sort_key)
            self.last_rejected = sorted(
                (item for item in outcomes if not item.accepted),
                key=lambda item: (item.reason, outcome_sort_key(item)),
            )
            self.pool.replace_outcomes(self.last_working)
            self._invalidate_snapshot_cache()
            self._apply_manual_override_from_config()
            self.seed_source = source_name
            self.seed_loaded_at = time.time()
            self._log(f"[seed] loaded {len(self.last_working)} working proxies from {report_path.name}")
            self._emit(
                "seed_loaded",
                source=source_name,
                count=len(self.last_working),
                path=str(report_path),
            )
            break

    def _load_seed_outcomes(self, report_path: Path, *, source_name: str) -> list[ProbeOutcome]:
        if not report_path.exists():
            return []

        if report_path.suffix.lower() == ".txt":
            return self._load_seed_outcomes_from_txt(report_path, source_name=source_name)

        try:
            payload = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception as exc:
            self._log(f"[seed] failed to read {report_path.name}: {exc}")
            return []

        proxy_rows = payload.get("proxies")
        if not isinstance(proxy_rows, list):
            return []

        outcomes: list[ProbeOutcome] = []
        for row in proxy_rows:
            outcome = self._seed_row_to_outcome(row)
            if outcome is not None and outcome.accepted:
                outcomes.append(outcome)
        return outcomes

    def _load_seed_outcomes_from_txt(self, path: Path, *, source_name: str) -> list[ProbeOutcome]:
        outcomes: list[ProbeOutcome] = []
        seen: set[tuple[str, int, str]] = set()
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except Exception as exc:
            self._log(f"[seed] failed to read {path.name}: {exc}")
            return outcomes

        for index, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line:
                continue
            proxy = parse_proxy_link(line, str(path), str(path))
            if proxy is None or proxy.key in seen:
                continue
            seen.add(proxy.key)
            outcomes.append(
                ProbeOutcome(
                    proxy=proxy,
                    attempts=1,
                    successes=1,
                    failures=0,
                    success_rate=1.0,
                    avg_latency_ms=float(index),
                    p95_latency_ms=float(index),
                    min_latency_ms=float(index),
                    max_latency_ms=float(index),
                    high_latency_ratio=0.0,
                    max_consecutive_failures=0,
                    max_consecutive_high_latency=0,
                    accepted=True,
                    reason=source_name,
                    elapsed_seconds=0.0,
                    early_stop="seed_list",
                )
            )
        return outcomes

    def _seed_row_to_outcome(self, row: dict[str, Any]) -> ProbeOutcome | None:
        try:
            proxy = ProxyRecord(
                host=str(row["host"]).strip().lower(),
                port=int(row["port"]),
                secret=str(row["secret"]).strip().lower(),
                sources=set(row.get("sources", []) or []),
                discovered_from=set(row.get("discovered_from", []) or []),
            )
            return ProbeOutcome(
                proxy=proxy,
                attempts=int(row.get("attempts") or 0),
                successes=int(row.get("successes") or 0),
                failures=int(row.get("failures") or 0),
                success_rate=float(row.get("success_rate") or 0.0),
                avg_latency_ms=_to_float(row.get("avg_latency_ms")),
                p95_latency_ms=_to_float(row.get("p95_latency_ms")),
                min_latency_ms=_to_float(row.get("min_latency_ms")),
                max_latency_ms=_to_float(row.get("max_latency_ms")),
                high_latency_ratio=float(row.get("high_latency_ratio") or 0.0),
                max_consecutive_failures=int(row.get("max_consecutive_failures") or 0),
                max_consecutive_high_latency=int(row.get("max_consecutive_high_latency") or 0),
                accepted=bool(row.get("accepted")),
                reason=str(row.get("reason") or "seed"),
                elapsed_seconds=float(row.get("elapsed_seconds") or 0.0),
                early_stop=row.get("early_stop"),
            )
        except Exception:
            return None

    def _load_config(self) -> AppConfig:
        legacy_paths = [
            self.state_root / CONFIG_FILE_NAME,
            self.state_root / "app_state" / CONFIG_FILE_NAME,
            self.install_dir / CONFIG_FILE_NAME,
            self.install_dir / "app_state" / CONFIG_FILE_NAME,
        ]
        if not self.config_path.exists():
            for legacy_path in legacy_paths:
                if not legacy_path.exists():
                    continue
                with contextlib.suppress(Exception):
                    self.config_path.write_text(legacy_path.read_text(encoding="utf-8"), encoding="utf-8")
                    break
        if not self.config_path.exists():
            config = AppConfig()
            self.config_path.write_text(
                json.dumps(self._config_payload(config), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            return config
        raw_data = json.loads(self.config_path.read_text(encoding="utf-8"))
        data = dict(raw_data)
        valid_keys = set(asdict(AppConfig()).keys())
        # Never copy account credentials into the application config.
        normalized = any(key in raw_data for key in TELEGRAM_LEGACY_CONFIG_KEYS)
        data = {key: value for key, value in data.items() if key in valid_keys}
        if data.get("out_dir") in ("", LEGACY_OUT_DIR_NAME, None):
            data["out_dir"] = LIST_DIR_NAME
            normalized = True
        if data.get("out_dir") == "list_test":
            data["out_dir"] = LIST_DIR_NAME
            normalized = True
        if data.get("appearance") not in {"auto", "light", "dark", "glass"}:
            data["appearance"] = "auto"
            normalized = True
        try:
            max_proxies = int(data.get("max_proxies") or 0)
        except (TypeError, ValueError):
            max_proxies = 0
        if "max_proxies" not in data or max_proxies <= 0:
            data["max_proxies"] = DEFAULT_MAX_PROXIES
            normalized = True
        if "local_fake_tls_enabled" in data:
            data.pop("local_fake_tls_enabled", None)
            normalized = True
        if "local_fake_tls_domain" in data:
            data.pop("local_fake_tls_domain", None)
            normalized = True
        # Telegram-источники удалены: выкидываем устаревшие ключи конфига
        # (telegram_sources*, thread_source*) при загрузке старых config.json.
        for legacy_key in (
            "telegram_sources_enabled",
            "telegram_sources",
            "thread_source_enabled",
            "thread_source_url",
            "telegram_source_max_age_days",
            "telegram_source_max_messages",
            "telegram_source_max_proxies",
        ):
            if legacy_key in data:
                data.pop(legacy_key, None)
                normalized = True
        # Дедупликация между запусками (dead-cache): дефолты для старых конфигов.
        if "dead_cache_enabled" not in data:
            data["dead_cache_enabled"] = True
            normalized = True
        if "dead_cache_ttl_hours" not in data:
            data["dead_cache_ttl_hours"] = DEFAULT_DEAD_CACHE_TTL_HOURS
            normalized = True
        else:
            try:
                ttl_value = float(data.get("dead_cache_ttl_hours") or 0)
            except (TypeError, ValueError):
                ttl_value = 0.0
            if ttl_value <= 0:
                data["dead_cache_ttl_hours"] = DEFAULT_DEAD_CACHE_TTL_HOURS
                normalized = True
        if "auto_update_enabled" not in data:
            data["auto_update_enabled"] = True
            normalized = True
        # Логин в Telegram (API ID/Hash, телефон, сессия, deep media,
        # whitelist check) полностью удалён: парсинг TG-источников больше
        # не выполняется, авторизация не нужна. Выкидываем устаревшие ключи
        # из старых config.json.
        for legacy_login_key in TELEGRAM_LEGACY_CONFIG_KEYS:
            if legacy_login_key in data:
                data.pop(legacy_login_key, None)
                normalized = True
        sources = [
            str(item).strip()
            for item in data.get("sources", [])
            if str(item).strip()
            and str(item).strip().lower() not in REMOVED_WEB_SOURCES
            # t.me/s/<канал> — веб-превью Telegram: парсинг удалён, вычищаем
            # из источников и стандартные, и произвольно добавленные страницы.
            and not is_telegram_web_preview_source(str(item).strip())
        ]
        if any(
            str(item).strip().lower() in REMOVED_WEB_SOURCES
            or is_telegram_web_preview_source(str(item).strip())
            for item in data.get("sources", [])
        ):
            normalized = True
        mtproxytg_mirror_set = {source.lower() for source in MTPROXYTG_MIRRORS}
        compact_sources: list[str] = []
        found_mtproxytg_mirror = False
        for source in sources:
            normalized_source = source.lower()
            if normalized_source in mtproxytg_mirror_set or normalized_source in {"mtproxytg", "mtproxytg-mirrors", MTPROXYTG_MIRROR_GROUP}:
                found_mtproxytg_mirror = True
                continue
            if source not in compact_sources:
                compact_sources.append(source)
        sources = compact_sources
        if found_mtproxytg_mirror or any(source not in compact_sources for source in data.get("sources", [])):
            normalized = True
        if found_mtproxytg_mirror and MTPROXYTG_MIRROR_GROUP not in sources:
            sources.append(MTPROXYTG_MIRROR_GROUP)
        if any(str(item).strip().lower() in REMOVED_WEB_SOURCES for item in data.get("sources", [])):
            normalized = True
        for source in RECOMMENDED_WEB_SOURCE_ADDITIONS:
            if source not in sources:
                sources.append(source)
                normalized = True
        data["sources"] = sources
        xray_sources = []
        for item in data.get("xray_subscription_urls", []):
            source = str(item).strip()
            if not source:
                continue
            if source.startswith("https://mifa.world/vless#"):
                source = "https://mifa.world/vless"
            if is_legacy_xray_subscription(source):
                normalized = True
                continue
            if source not in xray_sources:
                xray_sources.append(source)
        for source in DEFAULT_XRAY_SUBSCRIPTIONS:
            if source not in xray_sources:
                xray_sources.append(source)
                normalized = True
        data["xray_subscription_urls"] = xray_sources
        # Ускорение проверок (32 воркера, как в SubGenerator): одноразовая
        # миграция старых дефолтов. Срабатывает только при точном совпадении
        # со старым дефолтом — пользовательские значения не трогаем.
        try:
            if int(data.get("workers") or 0) == 25:
                data["workers"] = 32
                normalized = True
        except (TypeError, ValueError):
            pass
        try:
            if int(data.get("xray_probe_workers") or 0) == 4:
                data["xray_probe_workers"] = 32
                normalized = True
        except (TypeError, ValueError):
            pass
        defaults = asdict(AppConfig())
        defaults.update(data)
        config = self._normalize_config(AppConfig(**defaults))
        if normalized or any(data.get(k) != getattr(config,k) for k in ("local_secret","tg_ws_secret")):
            self.config_path.write_text(json.dumps(self._config_payload(config), ensure_ascii=False, indent=2), encoding="utf-8")
        return config

    def _working_priority_key(self, outcome: ProbeOutcome) -> tuple[float, float, float, float, str]:
        latency = outcome.avg_latency_ms if outcome.avg_latency_ms is not None else 9_999.0
        pool_row = self.pool.snapshot_by_key(outcome.proxy.key)
        media_score = pool_row.get("deep_media_score") if pool_row else None
        deep_download_kbps = pool_row.get("deep_media_download_kbps") if pool_row else None
        deep_upload_kbps = pool_row.get("deep_media_upload_kbps") if pool_row else None
        if pool_row:
            latency = pool_row.get("live_latency_ms") or pool_row.get("connect_latency_ms") or latency
        media_penalty = -float(media_score) if media_score is not None else 0.0
        deep_download_penalty = -float(deep_download_kbps) if deep_download_kbps is not None else 0.0
        deep_upload_penalty = -float(deep_upload_kbps) if deep_upload_kbps is not None else 0.0
        # telegram_score с пробера (DC-проверка + медиа) — основной критерий
        # качества; живая телеметрия пула — поверх него.
        probe_score = float(getattr(outcome, "telegram_score", 0.0) or 0.0)
        probe_media = float(getattr(outcome, "media_kbps", 0.0) or 0.0)
        return (
            -probe_score,
            deep_download_penalty,
            deep_upload_penalty,
            -probe_media,
            media_penalty,
            latency,
            -outcome.success_rate,
            outcome.high_latency_ratio,
            outcome.proxy.url,
        )

    def _log(self, message: str) -> None:
        if self.log_sink is not None:
            self.log_sink(message)

    def _emit(self, event_name: str, payload: dict[str, Any] | None = None, **kwargs: Any) -> None:
        merged = dict(payload or {})
        merged.update(kwargs)
        # Внутренняя логика рантайма видит КАЖДОЕ событие (media-idle,
        # телеметрия сессий и т.д.) — дроссель касается только пересылки в UI.
        self._handle_internal_event(event_name, merged)
        if self.event_sink is None:
            return
        if event_name in CHATTY_PROGRESS_EVENTS and not self._should_forward_progress(event_name):
            return
        self.event_sink(event_name, merged)

    def _should_forward_progress(self, event_name: str) -> bool:
        """Пропускает высокочастотные события в UI не чаще 5 раз/сек."""
        now = time.monotonic()
        with self._emit_rate_lock:
            last = self._emit_rate.get(event_name, 0.0)
            if now - last < PROGRESS_EVENT_MIN_INTERVAL:
                return False
            self._emit_rate[event_name] = now
            return True


def _to_float(value: Any) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _hide_windows_path(path: Path) -> None:
    if sys.platform != "win32":
        return
    with contextlib.suppress(Exception):
        ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_HIDDEN)
