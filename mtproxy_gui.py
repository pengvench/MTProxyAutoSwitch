from __future__ import annotations

import contextlib
import ctypes
import os
import plistlib
import sys
import threading
import time
import webbrowser

from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None

from PySide6.QtCore import QEvent, QObject, QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QAction,
    QBrush,
    QCloseEvent,
    QColor,
    QCursor,
    QDesktopServices,
    QFontMetrics,
    QIcon,
    QLinearGradient,
    QPainter,
    QPalette,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QGraphicsDropShadowEffect,
)

from PySide6.QtWidgets import (
    QApplication,
    QAbstractSpinBox,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from mtproxy_app_backend import (
    AppConfig,
    AppRuntime,
    BALANCER_STRATEGIES,
    DEFAULT_FAST_LIST_LIMIT,
)
from mtproxy_collector import is_telegram_web_preview_source
import re
from PySide6.QtGui import QPainterPath, QRadialGradient, QBrush, QFont
from PySide6.QtCore import QRect
from PySide6.QtCore import QPoint
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import QSizeGrip
from mtproxy_account import TelegramAccount
import mtproxy_hosts
from mtproxy_windows import apply_liquid_glass
from mtproxy_tg_ws.config import coerce_domain_list
from mtproxy_cf import (test_cfproxy_domains, test_cfworker_domains,
                              default_cfproxy_domains, format_connectivity_report)
from mtproxy_updater import (
    APP_PUBLIC_VERSION,
    fetch_latest_release,
    is_update_available,
    launch_prepared_update,
    prepare_update,
)


APP_NAME = "MTProxy AutoSwitch"
APP_ICON_PATH = Path(__file__).resolve().parent / "img" / "icon.ico"
SINGLE_INSTANCE_MUTEX_NAME = "Global\\MTProxyAutoSwitch.Singleton"
AUTOSTART_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE = "MTProxyAutoSwitch"

BALANCER_LABELS = {
    "round_robin": "Round robin",
    "consistent_hash": "Consistent hash",
    "sticky_session": "Sticky session",
}
BALANCER_BY_LABEL = {value: key for key, value in BALANCER_LABELS.items()}
APPEARANCE_LABELS = {
    "auto": "Авто",
    "light": "Светлая",
    "dark": "Тёмная",
    "glass": "Liquid Glass",
}
APPEARANCE_BY_LABEL = {value: key for key, value in APPEARANCE_LABELS.items()}
CLOSE_LABELS = {
    "ask": "Всегда спрашивать",
    "tray": "Скрывать в трей",
    "exit": "Закрывать приложение",
}
CLOSE_BY_LABEL = {value: key for key, value in CLOSE_LABELS.items()}

# --- Оптимизация отклика UI ---
# Второй слой дросселя (первый — в AppRuntime._emit): даже если какой-то
# источник событий обходит рантайм, высокочастотный прогресс не должен
# попадать в очередь событий Qt чаще 5 раз/сек на имя события.
GUI_PROGRESS_EVENT_MIN_INTERVAL = 0.2
GUI_CHATTY_PROGRESS_EVENTS = frozenset(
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
# Логи рантайма батчим: строки копятся в буфере и раз в 250 мс уезжают в
# UI одной пачкой — вместо одного queued-сигнала на каждую строку.
LOG_DRAIN_INTERVAL_MS = 250
LOG_BUFFER_MAX_LINES = 2000
# Жёсткое завершение процесса откладываем: событийный цикл успевает выйти
# чисто (окно корректно закрывается, без «падения»), но процесс гарантированно
# умирает — это нужно установщику/обновлению (exe не должен остаться заблокированным).
HARD_EXIT_DELAY_SEC = 0.8
MODE_LABELS = {
    "mtproxy_picker": "Подбор прокси",
    "xray_core": "sing-box",
    "tg_ws_proxy": "Локальный прокси",
}
MODE_BY_LABEL = {value: key for key, value in MODE_LABELS.items()}
RUNTIME_BUSY_TASKS = {
    "change_mode",
    "tray_mode",
    "restart_mode",
    "start_local",
    "stop_local",
    "telegram_collect",
    "save_settings",
    "quick_sort_mode",
    "quick_probe",
    "mtproxy_sort",
    "mtproxy_import",
    "mtproxy_delete",
    "stress_test",
}

BALANCER_HELP = (
    "Round robin: новые сессии идут по очереди между лучшими proxy.\n\n"
    "Consistent hash: один и тот же ключ сессии старается попадать на один и тот же proxy. "
    "Это стабильнее при нескольких клиентах.\n\n"
    "Sticky session: начатая сессия закрепляется за одним upstream и не прыгает между proxy. "
    "Это самый безопасный режим для длинных загрузок и выгрузок."
)

def _theme_is_dark(theme_name: str | None) -> bool:
    return str(theme_name or "") in {"dark", "glass"}


def _theme_is_liquid(theme_name: str | None) -> bool:
    return str(theme_name or "") == "glass"


def _glass_qss(*, dark: bool, liquid: bool = False) -> str:
    text = "#F4F7FB" if dark else "#17181C"
    muted = "rgba(255, 255, 255, 140)" if dark else "#5C616C"
    accent = "#5B8CFF" if dark else "#6158C7"
    accent_hover = "#7AA2FF" if dark else "#5148B8"
    accent_press = "#3D6FE0" if dark else "#443AA3"
    accent_text = "#FFFFFF" if dark else "#FFFFFF"
    card = "#161920" if dark else "#FFFFFF"
    card_border = "rgba(255, 255, 255, 20)" if dark else "#D8DCE6"
    field = "#12151C" if dark else "#F3F5F8"
    hover = "rgba(255, 255, 255, 16)" if dark else "#E4E8F0"
    ghost = "#161920" if dark else "#FFFFFF"
    soft_fill = "#161920" if dark else "#D9DEE8"
    soft_border = "rgba(255, 255, 255, 20)" if dark else "#C5CCD8"
    scroll = "rgba(255, 255, 255, 72)" if dark else "rgba(80, 70, 110, 96)"
    title_hover = "rgba(255, 255, 255, 18)" if dark else "rgba(28, 23, 48, 16)"
    mode_bg = "#12151C" if dark else "#E4E8F0"
    mode_border = "rgba(255, 255, 255, 20)" if dark else "#D8DCE6"
    mode_text = "rgba(255, 255, 255, 160)" if dark else "#5C616C"
    mode_checked_bg = "#1E2430" if dark else "#FFFFFF"
    mode_checked_text = "#F4F7FB" if dark else "#17181C"
    nav_text = "rgba(255, 255, 255, 150)" if dark else "#5C616C"
    nav_checked_bg = "#1E2430" if dark else "#FFFFFF"
    nav_checked_text = "#F4F7FB" if dark else "#17181C"
    nav_accent = "#5B8CFF" if dark else "#6158C7"
    live = "rgba(255, 255, 255, 184)" if dark else "#5C616C"
    ghost_bg = "#161920" if dark else "#FFFFFF"
    ghost_border = "rgba(255, 255, 255, 36)" if dark else "#C5CCD8"
    hairline = "rgba(255, 255, 255, 20)" if dark else "#D8DCE6"
    qss = f"""
QWidget {{
    color: {text};
    font-family: "Segoe UI";
    font-size: 12px;
}}
QMainWindow, QWidget#centralWidget, QWidget#page, QWidget#glassShell {{
    background: transparent;
}}
QScrollArea {{
    border: none;
    background: transparent;
}}
QScrollArea > QWidget > QWidget {{
    background: transparent;
}}
QScrollBar:vertical {{
    width: 8px;
    background: transparent;
    margin: 4px 1px 4px 0;
}}
QScrollBar::handle:vertical {{
    background: {scroll};
    border-radius: 4px;
    min-height: 28px;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}
QScrollBar:horizontal {{
    height: 8px;
    background: transparent;
}}
QScrollBar::handle:horizontal {{
    background: {scroll};
    border-radius: 4px;
    min-width: 28px;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0px;
}}
QLabel {{
    background: transparent;
}}
QFrame#card, QFrame#rowCard, QFrame#activeCard, QFrame#proxyRow, QFrame#aboutCard, QFrame#profileCard, QFrame#delayCard, QFrame#alertCard, QFrame#statsCard, QFrame#statusCard, QFrame#settingsGroup, QFrame#connectionCard, QFrame#trafficDown, QFrame#trafficUp, QFrame#navBar {{
    background: {card};
    border: 1px solid {card_border};
    border-radius: 12px;
}}
QFrame#titleBar {{
    background: transparent;
    border: none;
    border-radius: 0px;
}}
QFrame#fieldCard {{
    background: {field};
    border: 1px solid {card_border};
    border-radius: 14px;
}}
QFrame#activeCard:hover, QFrame#rowCard:hover, QFrame#profileCard:hover, QFrame#delayCard:hover {{
    background: {hover};
    border: 1px solid {card_border};
}}
QFrame#statsCard {{
    background: transparent;
    border: none;
    border-radius: 18px;
}}
QFrame#delayCard {{
    background: transparent;
    border: none;
    border-radius: 12px;
}}
QLabel#statusChip {{
    border-radius: 9px;
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 700;
}}
QWidget#modeSegment {{
    background: {mode_bg};
    border: 1px solid {mode_border};
    border-radius: 11px;
}}
QPushButton#modeChip {{
    min-height: 32px;
    border: none;
    border-radius: 8px;
    background: transparent;
    color: {mode_text};
    font-size: 12px;
    font-weight: 600;
    padding: 0 8px;
}}
QPushButton#modeChip:checked {{
    background: {mode_checked_bg};
    color: {mode_checked_text};
    border: 1px solid {mode_border};
    border-radius: 8px;
}}
QPushButton#navBtn {{
    min-height: 38px;
    border: none;
    border-radius: 8px;
    background: transparent;
    color: {nav_text};
    font-size: 11px;
    font-weight: 600;
    margin-bottom: 3px;
    padding-bottom: 2px;
}}
QPushButton#navBtn:checked {{
    background: {nav_checked_bg};
    color: {nav_checked_text};
    border-bottom: 2px solid {nav_accent};
}}
QLabel#liveStatus {{
    color: {live};
    font-family: "Consolas";
    font-size: 11px;
    background: transparent;
}}
QFrame#hairline {{
    background: {hairline};
    border: none;
}}
QPushButton, QToolButton {{
    min-height: 32px;
    min-width: 0px;
    border-radius: 8px;
    padding: 0 10px;
    border: 1px solid {card_border};
    background: {ghost};
    color: {text};
    font-size: 12px;
    font-weight: 600;
}}
QPushButton:hover, QToolButton:hover {{
    background: {hover};
    border: 1px solid {card_border};
}}
QPushButton:pressed, QToolButton:pressed {{
    background: {field};
}}
QPushButton:disabled, QToolButton:disabled {{
    color: {muted};
    background: {field};
}}
QPushButton#accent {{
    background: {accent};
    color: {accent_text};
    border: 1px solid {accent};
}}
QPushButton#accent:hover {{
    background: {accent_hover};
    border: 1px solid {accent_hover};
}}
QPushButton#accent:pressed {{
    background: {accent_press};
    border: 1px solid {accent_press};
}}
QPushButton#soft, QToolButton#soft {{
    background: {soft_fill};
    color: {text};
    border: 1px solid {soft_border};
}}
QPushButton#soft:hover, QToolButton#soft:hover {{
    background: {hover};
    color: {text};
    border: 1px solid {card_border};
}}
QPushButton#ghostBtn, QToolButton#ghostBtn, QPushButton#connectBtn {{
    min-height: 30px;
    max-height: 30px;
    border-radius: 8px;
    padding: 0 10px;
    background: {ghost_bg};
    color: {text};
    border: 1px solid {ghost_border};
}}
QPushButton#ghostBtn:hover, QToolButton#ghostBtn:hover, QPushButton#connectBtn:hover {{
    background: {hover};
    color: {text};
    border: 1px solid {ghost_border};
}}
QPushButton#ghostBtn:pressed, QToolButton#ghostBtn:pressed, QPushButton#connectBtn:pressed {{
    background: {field};
    border: 1px solid {ghost_border};
}}
QToolButton::menu-indicator {{
    width: 12px;
    height: 12px;
    subcontrol-position: right center;
    subcontrol-origin: padding;
    right: 8px;
}}
QToolButton#soft::menu-indicator, QToolButton#ghostBtn::menu-indicator {{
    width: 0px;
    height: 0px;
    image: none;
}}
QPushButton#danger {{
    background: #D95B75;
    color: #FFFFFF;
    border: none;
}}
QPushButton#copyBtn {{
    min-width: 24px;
    max-width: 24px;
    min-height: 24px;
    max-height: 24px;
    border: none;
    border-radius: 6px;
    padding: 0;
    background: transparent;
    color: {muted};
    font-family: "Segoe MDL2 Assets";
    font-size: 12px;
    font-weight: 400;
}}
QPushButton#copyBtn:hover {{
    background: {title_hover};
    color: {text};
    border: none;
}}
QPushButton#titleBtn, QPushButton#titleClose {{
    min-width: 40px;
    max-width: 40px;
    min-height: 32px;
    max-height: 32px;
    border-radius: 6px;
    padding: 0;
    background: transparent;
    border: none;
    color: {muted};
    font-family: "Segoe MDL2 Assets";
    font-size: 10px;
    font-weight: 400;
}}
QPushButton#titleBtn:hover {{
    background: {title_hover};
    color: {text};
    border: none;
}}
QPushButton#titleClose:hover {{
    background: #C42B1C;
    color: #FFFFFF;
    border: none;
}}
QProgressBar {{
    height: 6px;
    border-radius: 3px;
    border: none;
    background: {field};
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    border-radius: 3px;
    background: {accent};
}}
QLineEdit, QSpinBox, QComboBox, QTextEdit, QPlainTextEdit {{
    background: {field};
    border: 1px solid {card_border};
    border-radius: 8px;
    padding: 2px 8px;
    color: {text};
    min-height: 25px;
}}
QWidget#inlineRow, QWidget#transparentPanel {{
    background: transparent;
}}
QSpinBox::up-button, QSpinBox::down-button {{
    width: 0px;
    border: none;
}}
QComboBox {{
    min-height: 28px;
}}
QComboBox::drop-down {{
    border: none;
    width: 28px;
}}
QComboBox QAbstractItemView {{
    background: {card};
    color: {text};
    border: 1px solid {card_border};
    selection-background-color: {hover};
}}
QCheckBox {{
    background: transparent;
    spacing: 8px;
}}
QCheckBox::indicator {{
    width: 18px;
    height: 18px;
    border-radius: 5px;
    border: 2px solid {accent};
    background: {field};
}}
QCheckBox::indicator:checked {{
    background: {accent};
}}
QListWidget#cardList {{
    background: transparent;
    border: none;
    outline: none;
}}
QListWidget#cardList::item {{
    border: none;
    background: transparent;
    color: {text};
    padding: 0;
    margin: 0;
}}
QListWidget#cardList::item:selected, QListWidget#cardList::item:hover {{
    background: {hover};
    color: {text};
}}
QMenu {{
    background: {card};
    color: {text};
    border: 1px solid {card_border};
    border-radius: 12px;
    padding: 6px;
}}
QMenu::item:selected {{
    background: {hover};
}}
"""
    if liquid:
        qss += """
QFrame#card, QFrame#rowCard, QFrame#activeCard, QFrame#proxyRow, QFrame#aboutCard, QFrame#profileCard, QFrame#alertCard, QFrame#statsCard, QFrame#statusCard, QFrame#settingsGroup, QFrame#connectionCard, QFrame#trafficDown, QFrame#trafficUp, QFrame#navBar {
    background: rgba(255, 255, 255, 15);
    border: 1px solid rgba(255, 255, 255, 23);
    border-top: 1px solid rgba(255, 255, 255, 64);
    border-radius: 12px;
}
QWidget#modeSegment {
    background: rgba(255, 255, 255, 15);
    border: 1px solid rgba(255, 255, 255, 23);
    border-top: 1px solid rgba(255, 255, 255, 64);
    border-radius: 11px;
}
QPushButton#modeChip:checked {
    background: rgba(255, 255, 255, 28);
    color: #F4F7FB;
    border: 1px solid rgba(255, 255, 255, 23);
    border-top: 1px solid rgba(255, 255, 255, 64);
}
QPushButton#navBtn:checked {
    background: rgba(255, 255, 255, 28);
    color: #F4F7FB;
    border-bottom: 2px solid #5B8CFF;
}
QPushButton#ghostBtn, QToolButton#ghostBtn, QPushButton#connectBtn, QPushButton#soft, QToolButton#soft {
    background: rgba(255, 255, 255, 15);
    color: #F4F7FB;
    border: 1px solid rgba(255, 255, 255, 23);
    border-top: 1px solid rgba(255, 255, 255, 64);
}
QPushButton#ghostBtn:hover, QToolButton#ghostBtn:hover, QPushButton#connectBtn:hover, QPushButton#soft:hover, QToolButton#soft:hover {
    background: rgba(255, 255, 255, 28);
    color: #F4F7FB;
    border: 1px solid rgba(255, 255, 255, 23);
    border-top: 1px solid rgba(255, 255, 255, 64);
}
QPushButton, QToolButton {
    background: rgba(255, 255, 255, 15);
    color: #F4F7FB;
    border: 1px solid rgba(255, 255, 255, 23);
    border-top: 1px solid rgba(255, 255, 255, 64);
}
QPushButton#titleBtn, QPushButton#titleClose, QPushButton#copyBtn, QPushButton#connectionButton {
    background: transparent;
    border: none;
}
QPushButton#accent {
    background: #5B8CFF;
    color: #FFFFFF;
    border: 1px solid #5B8CFF;
}
QPushButton#danger {
    background: #D95B75;
    color: #FFFFFF;
    border: none;
}
QLineEdit, QSpinBox, QComboBox, QTextEdit, QPlainTextEdit {
    background: rgba(255, 255, 255, 15);
    border: 1px solid rgba(255, 255, 255, 23);
    border-top: 1px solid rgba(255, 255, 255, 64);
    color: #F4F7FB;
}
"""
    return qss

QSS_LIGHT = _glass_qss(dark=False)
QSS_DARK = _glass_qss(dark=True)
QSS_GLASS = _glass_qss(dark=True, liquid=True)
QSS = QSS_LIGHT

THEMES = {
    "light": {
        "qss": QSS_LIGHT,
        "text": "#17181C",
        "soft": "#5C616C",
        "badge_bg": "rgba(97, 88, 199, 28)",
        "badge_fg": "#6158C7",
        "status_on_bg": "rgba(26, 125, 85, 40)",
        "status_on_fg": "#1A7D55",
        "status_off_bg": "#EEF0F4",
        "status_off_fg": "#5C616C",
        "alert_bg": "rgba(255, 255, 255, 236)",
        "alert_border": "rgba(40, 32, 68, 28)",
        "primary_on": "#D95B75",
        "primary_on_hover": "#C94A67",
        "primary_off": "#6158C7",
        "primary_off_hover": "#5148B8",
        "proxy_selected_bg": "rgba(97, 88, 199, 40)",
        "proxy_active_bg": "rgba(26, 125, 85, 36)",
        "proxy_bg": "rgba(255, 255, 255, 232)",
        "proxy_selected_border": "#6158C7",
        "proxy_active_border": "#1A7D55",
        "proxy_border": "rgba(40, 32, 68, 28)",
        "glass_overlay": "rgba(246, 243, 250, 236)",
    },
    "dark": {
        "qss": QSS_DARK,
        "text": "#F8FAFC",
        "soft": "rgba(255, 255, 255, 128)",
        "badge_bg": "rgba(255, 255, 255, 18)",
        "badge_fg": "#F8FAFC",
        "status_on_bg": "rgba(52, 211, 153, 36)",
        "status_on_fg": "#6EE7B7",
        "status_off_bg": "rgba(255, 255, 255, 16)",
        "status_off_fg": "rgba(255, 255, 255, 140)",
        "alert_bg": "rgba(34, 30, 46, 242)",
        "alert_border": "rgba(255, 255, 255, 28)",
        "primary_on": "#F43F5E",
        "primary_on_hover": "#FB7185",
        "primary_off": "#6366F1",
        "primary_off_hover": "#818CF8",
        "proxy_selected_bg": "rgba(154, 144, 255, 48)",
        "proxy_active_bg": "rgba(110, 231, 183, 32)",
        "proxy_bg": "rgba(38, 34, 52, 236)",
        "proxy_selected_border": "#9A90FF",
        "proxy_active_border": "#6EE7B7",
        "proxy_border": "rgba(255, 255, 255, 28)",
        "glass_overlay": "rgba(18, 16, 26, 236)",
    },
}
THEMES["glass"] = dict(THEMES["dark"])
THEMES["glass"]["qss"] = QSS_GLASS
THEMES["glass"]["glass_overlay"] = "rgba(12, 16, 26, 184)"
THEMES["glass"]["proxy_bg"] = "rgba(255, 255, 255, 15)"
THEMES["glass"]["proxy_border"] = "rgba(255, 255, 255, 23)"
THEMES["glass"]["alert_bg"] = "rgba(12, 16, 26, 214)"
THEMES["glass"]["alert_border"] = "rgba(255, 255, 255, 40)"
THEMES["glass"]["badge_bg"] = "rgba(255, 255, 255, 28)"


def _asset_icon() -> QIcon:
    return QIcon(str(APP_ICON_PATH)) if APP_ICON_PATH.exists() else QIcon()


def _system_prefers_dark() -> bool:

    if sys.platform == "win32" and winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                0,
                winreg.KEY_READ,
            ) as key:
                value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return int(value) == 0
        except Exception:
            return False
    app = QApplication.instance()
    if app is None:
        return False
    return app.palette().color(QPalette.Window).lightness() < 128


def _resolve_theme(appearance: str) -> str:
    if appearance == "glass":
        return "glass"
    if appearance == "dark":
        return "dark"
    if appearance == "light":
        return "light"
    return "dark" if _system_prefers_dark() else "light"


def _safe_float(value: object) -> float | None:
    try:
        if value in (None, ""):
            return None
        return float(value)
    except Exception:
        return None


def _format_latency(value: object) -> str:
    number = _safe_float(value)
    if number is None or number <= 0:
        return "n/a"
    if number < 1:
        return "<1 ms"
    return f"{int(round(number))} ms"


_POOL_STATUS_LABELS = {
    "healthy": "Здоров",
    "weak": "Слабый",
    "unstable": "Нестабильный",
    "cooldown": "Кулдаун",
}


def _format_rate(value: object) -> str:
    number = _safe_float(value)
    if number is None or number <= 0:
        return "n/a"
    if number >= 1024:
        return f"{number / 1024:.1f} MB/s"
    return f"{int(round(number))} KB/s"


def _format_download_rate(value: object) -> str:
    rate = _format_rate(value)
    return "n/a" if rate == "n/a" else f"↓ {rate}"


def _trim_middle(text: str, limit: int = 56) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    left = max(8, (limit - 1) // 2)
    right = max(8, limit - left - 1)
    return f"{text[:left]}…{text[-right:]}"


def _format_reason_counts(counts: object, *, limit: int = 3) -> str:
    if not isinstance(counts, dict) or not counts:
        return ""
    items = sorted(((str(key), int(value or 0)) for key, value in counts.items()), key=lambda item: item[1], reverse=True)
    return ", ".join(f"{reason}: {count}" for reason, count in items[:limit])


def _format_mtproxy_refresh_message(
    *,
    working: int,
    unique: int,
    fresh_working: int | None = None,
    kept_previous: bool = False,
    pool_count: int | None = None,
    basic_working: int | None = None,
    media_filtered: int | None = None,
    dead_cache_skipped: int | None = None,
) -> str:
    pool = pool_count if pool_count is not None else working
    fresh = fresh_working if fresh_working is not None else working
    if kept_previous and fresh <= 0 and pool > 0:
        return (
            f"Обновление завершено: 0 новых рабочих из {unique} проверенных; "
            f"в пуле осталось {pool}"
        )
    basic = int(basic_working or 0)
    filtered = int(media_filtered or 0)
    skipped = int(dead_cache_skipped or 0)
    skip_tail = f", ещё {skipped} пропущены как мёртвые (дедупликация)" if skipped > 0 else ""
    if filtered > 0 and basic > working:
        return (
            f"Обновление завершено: {working} в пуле из {unique} проверенных "
            f"({basic} прошли MTProto, {filtered} отсеяны Whitelist){skip_tail}"
        )
    return f"Обновление завершено: {working} рабочих из {unique} проверенных{skip_tail}"


def _runtime_task_status(name: str) -> str:
    return {
        "change_mode": "Переключение режима...",
        "tray_mode": "Переключение режима...",
        "restart_mode": "Перезапуск режима...",
        "start_local": "Запуск выбранного режима...",
        "stop_local": "Остановка выбранного режима...",
        "save_settings": "Сохранение настроек...",
        "quick_sort_mode": "Быстрая сортировка по пингу...",
        "quick_probe": "Перепроверка пула proxy...",
        "mtproxy_sort": "Сортировка MTProxy-пула...",
        "mtproxy_import": "Импорт прокси из буфера...",
        "mtproxy_delete": "Удаление нерабочих прокси...",
        "stress_test": "Стресс-тест прокси...",
    }.get(name, "Выполняется операция...")


def _autostart_command() -> str:
    target = Path(sys.executable).resolve()
    if getattr(sys, "frozen", False):
        if sys.platform == "darwin":
            app_bundle = _macos_app_bundle_path(target)
            if app_bundle is not None:
                return f'/usr/bin/open -a "{app_bundle}"'
        return f'"{target}"'
    script = Path(__file__).resolve()
    return f'"{target}" "{script}"'


def _macos_app_bundle_path(target: Path | None = None) -> Path | None:
    executable_path = (target or Path(sys.executable)).resolve()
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


def _macos_launch_agent_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / "com.mtproxyautoswitch.plist"


def _macos_launch_agent_payload() -> dict[str, object]:
    target = Path(sys.executable).resolve()
    app_bundle = _macos_app_bundle_path(target)
    if app_bundle is not None:
        arguments = ["/usr/bin/open", "-a", str(app_bundle)]
        working_directory = str(app_bundle.parent)
    elif getattr(sys, "frozen", False):
        arguments = [str(target)]
        working_directory = str(target.parent)
    else:
        script = Path(__file__).resolve()
        arguments = [str(target), str(script)]
        working_directory = str(script.parent)
    return {
        "Label": _macos_launch_agent_path().stem,
        "ProgramArguments": arguments,
        "WorkingDirectory": working_directory,
        "RunAtLoad": True,
        "KeepAlive": False,
    }


def is_autostart_enabled() -> bool:
    if sys.platform == "darwin":
        path = _macos_launch_agent_path()
        if not path.exists():
            return False
        try:
            with path.open("rb") as handle:
                payload = plistlib.load(handle)
            return list(payload.get("ProgramArguments") or []) == _macos_launch_agent_payload()["ProgramArguments"]
        except Exception:
            return False
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, AUTOSTART_VALUE)
        return str(value).strip() in (_autostart_command(), _autostart_command() + " --autostart")
    except OSError:
        return False


def set_autostart_enabled(enabled: bool) -> None:
    if sys.platform == "darwin":
        path = _macos_launch_agent_path()
        if enabled:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("wb") as handle:
                plistlib.dump(_macos_launch_agent_payload(), handle, sort_keys=False)
        else:
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
        return
    if winreg is None:
        if enabled:
            raise RuntimeError("autostart_is_not_supported")
        return
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, AUTOSTART_KEY) as key:
        if enabled:
            winreg.SetValueEx(key, AUTOSTART_VALUE, 0, winreg.REG_SZ, _autostart_command())
        else:
            with contextlib.suppress(FileNotFoundError):
                winreg.DeleteValue(key, AUTOSTART_VALUE)


def _acquire_single_instance():
    if sys.platform != "win32":
        return object()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.CreateMutexW(None, False, SINGLE_INSTANCE_MUTEX_NAME)
    if not handle:
        return None
    if ctypes.get_last_error() == 183:
        kernel32.CloseHandle(handle)
        return None
    return handle


def _release_single_instance(handle) -> None:
    if sys.platform == "win32" and handle:
        with contextlib.suppress(Exception):
            ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(handle)


class UiBridge(QObject):
    log = Signal(str)
    event = Signal(str, object)
    task_done = Signal(str, object)
    task_failed = Signal(str, str)


class ClickableFrame(QFrame):
    clicked = Signal()

    def mousePressEvent(self, event):  # noqa: N802
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
            event.accept()
            return
        super().mousePressEvent(event)


class DismissibleOverlay(QWidget):
    dismiss_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.card: QWidget | None = None

    def mousePressEvent(self, event):  # noqa: N802
        if event.button() == Qt.LeftButton:
            position = event.position().toPoint() if hasattr(event, "position") else event.pos()
            if self.card is None or not self.card.geometry().contains(position):
                self.dismiss_requested.emit()
                event.accept()
                return
        super().mousePressEvent(event)


class QuietSpinBox(QSpinBox):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setButtonSymbols(QAbstractSpinBox.NoButtons)
        self.setFocusPolicy(Qt.StrongFocus)

    def wheelEvent(self, event):  # noqa: N802
        event.ignore()


class LinkButton(QPushButton):
    def __init__(self, text: str, url: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.url = url
        self.setObjectName("soft")
        self.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(self.url)))


class FitButton(QPushButton):
    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self._base_point_size = -1.0
        self._base_pixel_size = -1
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        if text:
            self.setToolTip(text)

    def setText(self, text: str) -> None:  # noqa: N802
        super().setText(text)
        if text and not self.toolTip():
            self.setToolTip(text)
        self._fit_text()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._fit_text()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self._fit_text()

    def _fit_text(self) -> None:
        text = self.text()
        if not text or self.width() <= 0:
            return
        font = self.font()
        if font.pixelSize() > 0:
            if self._base_pixel_size <= 0:
                self._base_pixel_size = font.pixelSize()
            available = max(12, self.contentsRect().width() - 14)
            size = self._base_pixel_size
            while size > 8:
                candidate = self.font()
                candidate.setPixelSize(size)
                if QFontMetrics(candidate).horizontalAdvance(text) <= available:
                    break
                size -= 1
            font.setPixelSize(max(8, size))
            self.setFont(font)
            return
        if self._base_point_size <= 0:
            self._base_point_size = font.pointSizeF() if font.pointSizeF() > 0 else 10.0
        available = max(12, self.contentsRect().width() - 14)
        size = self._base_point_size
        while size > 8.0:
            candidate = self.font()
            candidate.setPointSizeF(size)
            if QFontMetrics(candidate).horizontalAdvance(text) <= available:
                break
            size -= 0.5
        font.setPointSizeF(max(8.0, size))
        self.setFont(font)


class ConnectionButton(QPushButton):
    """Стеклянная сферическая линза пуск/стоп."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("connectionButton")
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedSize(144, 144)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self.setFlat(True)
        self._running = False
        self._shadow = QGraphicsDropShadowEffect(self)
        self._shadow.setBlurRadius(40)
        self._shadow.setOffset(0, 0)
        self._shadow.setColor(QColor(244, 63, 94, 90))
        self.setGraphicsEffect(self._shadow)

    def set_glow_radius(self, radius: int) -> None:
        self._shadow.setBlurRadius(max(12, int(radius)))

    def set_state(self, running: bool) -> None:
        running = bool(running)
        if running != self._running:
            self._running = running
            self.update()

    def set_glow(self, color: QColor) -> None:
        self._shadow.setColor(color)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)
        rect = self.rect().adjusted(4, 4, -4, -4)
        path = QPainterPath()
        path.addEllipse(rect)

        if self._running:
            core = QRadialGradient(rect.center().x(), rect.center().y() + 8, rect.width() * 0.62)
            core.setColorAt(0.0, QColor(251, 113, 133, 230))
            core.setColorAt(0.55, QColor(244, 63, 94, 220))
            core.setColorAt(1.0, QColor(159, 18, 57, 230))
        else:
            core = QRadialGradient(rect.center().x(), rect.center().y() + 8, rect.width() * 0.62)
            core.setColorAt(0.0, QColor(129, 140, 248, 220))
            core.setColorAt(0.55, QColor(99, 102, 241, 210))
            core.setColorAt(1.0, QColor(49, 46, 129, 230))
        painter.fillPath(path, core)

        gloss = QRadialGradient(rect.center().x(), rect.top() + 18, rect.width() * 0.48)
        gloss.setColorAt(0.0, QColor(255, 255, 255, 92))
        gloss.setColorAt(0.45, QColor(255, 255, 255, 24))
        gloss.setColorAt(1.0, QColor(255, 255, 255, 0))
        painter.fillPath(path, gloss)

        rim = QLinearGradient(rect.topLeft(), rect.bottomRight())
        rim.setColorAt(0.0, QColor(255, 255, 255, 90))
        rim.setColorAt(1.0, QColor(255, 255, 255, 18))
        painter.setPen(QPen(QBrush(rim), 1.4))
        painter.setBrush(Qt.NoBrush)
        painter.drawEllipse(rect)

        painter.setPen(QColor(248, 250, 252))
        icon_font = QFont("Segoe MDL2 Assets")
        icon_font.setPixelSize(30)
        painter.setFont(icon_font)
        icon_h = 38
        text_h = 30
        gap = 4
        block_h = icon_h + gap + text_h
        block_top = rect.top() + max(0, (rect.height() - block_h) // 2)
        icon_rect = QRect(rect.left(), block_top, rect.width(), icon_h)
        painter.drawText(icon_rect, Qt.AlignHCenter | Qt.AlignVCenter, "\uE7E8")

        text_font = QFont("Segoe UI")
        text_font.setPixelSize(21)
        text_font.setBold(True)
        painter.setFont(text_font)
        text_rect = QRect(rect.left(), block_top + icon_h + gap, rect.width(), text_h)
        painter.drawText(text_rect, Qt.AlignHCenter | Qt.AlignVCenter, "Стоп" if self._running else "Пуск")
        painter.end()


class GlassShell(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("glassShell")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self._dark = False
        self._liquid = False
        self._native_glass = False
        self._canvas = QPixmap()

    def set_dark(self, dark: bool) -> None:
        self._dark = bool(dark)
        self._canvas = QPixmap()
        self.update()

    def set_liquid(self, enabled: bool) -> None:
        self._liquid = bool(enabled)
        self._canvas = QPixmap()
        self.update()

    def set_native_glass(self, enabled: bool) -> None:
        self._native_glass = bool(enabled)
        self._canvas = QPixmap()
        self.update()

    def canvas_pixmap(self) -> QPixmap:
        if self._canvas.isNull() or self._canvas.size() != self.size():
            self._rebuild_canvas()
        return self._canvas

    def _orb(self, painter: QPainter, cx: float, cy: float, radius: float, color: QColor) -> None:
        gradient = QRadialGradient(cx, cy, radius)
        inner = QColor(color)
        mid = QColor(color)
        outer = QColor(color)
        inner.setAlpha(color.alpha())
        mid.setAlpha(max(0, int(color.alpha() * 0.45)))
        outer.setAlpha(0)
        gradient.setColorAt(0.0, inner)
        gradient.setColorAt(0.45, mid)
        gradient.setColorAt(1.0, outer)
        painter.setPen(Qt.NoPen)
        painter.setBrush(gradient)
        painter.drawEllipse(int(cx - radius), int(cy - radius), int(radius * 2), int(radius * 2))

    def _rebuild_canvas(self) -> None:
        pix = QPixmap(max(1, self.width()), max(1, self.height()))
        pix.fill(Qt.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.Antialiasing, True)
        rect = pix.rect().adjusted(1, 1, -1, -1)
        radius = 12 if self._native_glass else 16
        path = QPainterPath()
        path.addRoundedRect(rect, radius, radius)
        painter.setClipPath(path)
        if self._liquid:
            painter.fillPath(path, QColor(12, 16, 26, 184 if self._native_glass else 255))
        elif self._dark:
            painter.fillPath(path, QColor(13, 15, 18, 255))
        else:
            painter.fillPath(path, QColor(236, 239, 244, 246))
            self._orb(painter, rect.width() * 0.2, rect.height() * 0.18, 140, QColor(99, 102, 241, 36))
            self._orb(painter, rect.width() * 0.82, rect.height() * 0.4, 130, QColor(45, 212, 191, 28))
        painter.setClipping(False)
        painter.setPen(QPen(QColor(255, 255, 255, 64 if self._liquid else (28 if self._dark else 180)), 1))
        painter.setBrush(Qt.NoBrush)
        painter.drawPath(path)
        painter.end()
        self._canvas = pix

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.drawPixmap(0, 0, self.canvas_pixmap())
        painter.end()
        super().paintEvent(event)

    def resizeEvent(self, event) -> None:  # noqa: N802
        self._canvas = QPixmap()
        super().resizeEvent(event)


class TitleBar(QFrame):
    def __init__(self, window: QMainWindow) -> None:
        super().__init__(window)
        self.setObjectName("titleBar")
        self._window = window
        self._drag_pos: QPoint | None = None
        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 2, 2, 0)
        layout.setSpacing(6)
        icon = QLabel()
        icon.setPixmap(_asset_icon().pixmap(16, 16))
        icon.setFixedSize(16, 16)
        layout.addWidget(icon)
        title = QLabel("MTProxy")
        title.setStyleSheet("font-weight:700;font-size:13px;")
        layout.addWidget(title)
        window.version_badge = QLabel(f"v{APP_PUBLIC_VERSION}")
        window.version_badge.setObjectName("versionBadge")
        layout.addWidget(window.version_badge)
        layout.addStretch(1)
        window.profile_subtitle = QLabel()
        layout.addWidget(window.profile_subtitle)
        self.min_button = QPushButton("\uE921")
        self.min_button.setObjectName("titleBtn")
        self.min_button.clicked.connect(window.hide_to_tray)
        self.close_button = QPushButton("\uE8BB")
        self.close_button.setObjectName("titleClose")
        self.close_button.clicked.connect(window.close)
        layout.addWidget(self.min_button)
        layout.addWidget(self.close_button)

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.LeftButton:
            self._drag_pos = event.globalPosition().toPoint() - self._window.frameGeometry().topLeft()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if self._drag_pos is not None and event.buttons() & Qt.LeftButton:
            self._window.move(event.globalPosition().toPoint() - self._drag_pos)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        self._drag_pos = None
        super().mouseReleaseEvent(event)


class ToggleSwitch(QCheckBox):
    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(28)

    def hitButton(self, pos) -> bool:  # noqa: N802
        return self.rect().contains(pos)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        track = QRect(self.width() - 40, (self.height() - 20) // 2, 36, 20)
        on = self.isChecked()
        painter.setPen(Qt.NoPen)
        dark = True
        window = self.window()
        if window is not None and hasattr(window, "_theme_name"):
            dark = _theme_is_dark(getattr(window, "_theme_name", "dark"))
        painter.setBrush(QColor(91, 140, 255) if on else (QColor(42, 48, 60) if dark else QColor(196, 202, 214)))
        painter.drawRoundedRect(track, 10, 10)
        knob_x = track.right() - 18 if on else track.left() + 2
        painter.setBrush(QColor(244, 247, 251))
        painter.drawEllipse(knob_x, track.top() + 2, 16, 16)
        text_color = QColor(244, 247, 251) if dark else QColor(23, 24, 28)
        if not self.isEnabled():
            text_color = QColor(148, 163, 184)
        painter.setPen(text_color)
        text_rect = self.rect().adjusted(0, 0, -46, 0)
        painter.drawText(text_rect, Qt.AlignVCenter | Qt.AlignLeft, self.text())
        painter.end()


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(_asset_icon())
        self.setMinimumSize(360, 560)
        if sys.platform == "win32":
            self.setWindowFlag(Qt.FramelessWindowHint, True)
            self.setAttribute(Qt.WA_TranslucentBackground,True)
        self.resize(400, 680)
        self.setWindowFlag(Qt.WindowMaximizeButtonHint, False)

        self.log_lines: list[str] = []
        self.task_callbacks: dict[str, tuple[Callable[[Any], None] | None, Callable[[str], None] | None]] = {}
        self.busy_task_names: set[str] = set()
        self.refresh_in_progress = False
        self.refresh_cancel_event = threading.Event()
        self.last_snapshot: dict[str, Any] = {}
        self.update_release: Any | None = None
        self.alert_overlay: QWidget | None = None
        self._quitting = False
        # Режим обновления приложения:
        # - _update_prep_running — сейчас скачивается/готовится обновление;
        # - _update_launch_pending — приложение закрывается ДЛЯ установки
        #   обновления (это закрытие не от пользователя: без предупреждений,
        #   без сворачивания в трей, быстрый чистый выход).
        self._update_prep_running = False
        self._update_launch_pending = False
        self._runtime_shutdown_done = False
        self.tray_menu: QMenu | None = None
        self._tray_menu_state: tuple[object, ...] | None = None
        self.tray_actions: dict[str, QAction] = {}
        self.tray_mode_actions: dict[str, QAction] = {}
        self._settings_refreshing = False
        self._settings_ui_hydrated = False
        self._settings_baseline: AppConfig | None = None
        self._last_proxy_page_refresh_at = 0.0
        self._last_progress_ui_at = 0.0
        self._last_log_flush_at = 0.0
        self._log_flush_pending = False
        # Дроссель событий и батчинг логов (см. GUI_CHATTY_PROGRESS_EVENTS):
        # определяются ДО создания AppRuntime — колбэки могут прийти сразу.
        self._event_rate: dict[str, float] = {}
        self._event_rate_lock = threading.Lock()
        self._log_buffer: list[str] = []
        self._log_buffer_lock = threading.Lock()
        self._refresh_thread: threading.Thread | None = None
        self._last_tgws_speed_sample: tuple[float, int, int] | None = None
        QApplication.instance().installEventFilter(self)
        self.bridge = UiBridge()
        self.bridge.log.connect(self._append_log)
        self.bridge.event.connect(self._handle_runtime_event)
        self.bridge.task_done.connect(self._on_task_done)
        self.bridge.task_failed.connect(self._on_task_failed)
        self.runtime = AppRuntime(log_sink=self._runtime_log, event_sink=self._runtime_event)
        QApplication.instance().aboutToQuit.connect(self._shutdown_runtime)

        self.account = TelegramAccount(self.runtime.state_root)
        self._telegram_authorized = False
        self._tg_busy = False
        self.runtime.config.autostart_enabled = is_autostart_enabled()
        self._theme_name = _resolve_theme(self.runtime.config.appearance)
        QApplication.instance().setStyleSheet(THEMES[self._theme_name]["qss"])

        self._build_ui()
        self._build_tray()
        self._refresh_settings_from_config()
        self._refresh_snapshot()

        self.snapshot_timer = QTimer(self)
        self.snapshot_timer.setInterval(1000)
        self.snapshot_timer.timeout.connect(self._refresh_snapshot)
        self.snapshot_timer.start()

        # Слив буфера логов пачкой: логи рантайма больше не эмитят
        # queued-сигнал на каждую строку (защита от флуда очереди событий).
        self.log_drain_timer = QTimer(self)
        self.log_drain_timer.setInterval(LOG_DRAIN_INTERVAL_MS)
        self.log_drain_timer.timeout.connect(self._drain_log_buffer)
        self.log_drain_timer.start()

        self.tray_watchdog_timer = QTimer(self)
        self.tray_watchdog_timer.setInterval(5000)
        self.tray_watchdog_timer.timeout.connect(self._ensure_tray_alive)
        self.tray_watchdog_timer.start()

        QTimer.singleShot(900, self._auto_refresh_initial)
        QTimer.singleShot(60_000, self._check_daily_full_refresh_due)
        if self.runtime.config.auto_update_enabled:
            QTimer.singleShot(1500, self.check_updates_silent)
        if self.runtime.config.start_minimized_to_tray or "--autostart" in sys.argv:
            QTimer.singleShot(600, self.hide_to_tray)

    def _runtime_log(self, message: str) -> None:
        """Лог из фонового потока: копим в буфер, UI получает пачку по таймеру.

        Раньше каждая строка эмитила queued-сигнал — при проверке сотен
        прокси очередь событий Qt захлёбывалась и интерфейс зависал.
        """
        if self._quitting or self._runtime_shutdown_done:
            return
        with self._log_buffer_lock:
            self._log_buffer.append(str(message))
            if len(self._log_buffer) > LOG_BUFFER_MAX_LINES:
                del self._log_buffer[: len(self._log_buffer) - LOG_BUFFER_MAX_LINES]

    def _drain_log_buffer(self) -> None:
        if self._quitting:
            return
        with self._log_buffer_lock:
            if not self._log_buffer:
                return
            chunk = self._log_buffer
            self._log_buffer = []
        for line in chunk:
            self._append_log(line)

    def _runtime_event(self, event_name: str, payload: dict[str, object]) -> None:
        if self._quitting or self._runtime_shutdown_done:
            return
        name = str(event_name)
        if name in GUI_CHATTY_PROGRESS_EVENTS:
            now = time.monotonic()
            with self._event_rate_lock:
                last = self._event_rate.get(name, 0.0)
                if now - last < GUI_PROGRESS_EVENT_MIN_INTERVAL:
                    return
                self._event_rate[name] = now
        self.bridge.event.emit(name, dict(payload or {}))

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802
        if event.type() == QEvent.KeyPress and isinstance(watched, QLineEdit):
            if self._handle_line_edit_shortcut(watched, event):
                return True
        return super().eventFilter(watched, event)

    def _handle_line_edit_shortcut(self, field: QLineEdit, event: QEvent) -> bool:
        modifiers = event.modifiers()
        native_key = int(event.nativeVirtualKey() or 0) if hasattr(event, "nativeVirtualKey") else 0
        key = int(event.key()) if hasattr(event, "key") else 0
        ctrl = bool(modifiers & Qt.ControlModifier)
        shift = bool(modifiers & Qt.ShiftModifier)
        alt = bool(modifiers & Qt.AltModifier)

        if ctrl and not alt:
            if native_key == 0x41 or key == Qt.Key_A:
                field.selectAll()
            elif native_key == 0x43 or key == Qt.Key_C:
                field.copy()
            elif native_key == 0x56 or key == Qt.Key_V:
                if not field.isReadOnly():
                    self._paste_into_line_edit(field)
            elif native_key == 0x58 or key == Qt.Key_X:
                if not field.isReadOnly():
                    field.cut()
            elif native_key == 0x5A or key == Qt.Key_Z:
                if not field.isReadOnly():
                    field.undo()
            elif native_key == 0x59 or key == Qt.Key_Y:
                if not field.isReadOnly():
                    field.redo()
            elif native_key == 0x2D or key == Qt.Key_Insert:
                field.copy()
            else:
                return False
            event.accept()
            return True

        if shift and not alt:
            if native_key == 0x2D or key == Qt.Key_Insert:
                if not field.isReadOnly():
                    self._paste_into_line_edit(field)
                event.accept()
                return True
            if native_key == 0x2E or key == Qt.Key_Delete:
                if not field.isReadOnly():
                    field.cut()
                event.accept()
                return True

        return False

    def _paste_into_line_edit(self, field: QLineEdit) -> None:
        field.paste()

    def _build_ui(self) -> None:
        central = self.glass_shell = GlassShell()
        central.setAttribute(Qt.WA_StyledBackground, True)
        root = QVBoxLayout(central)
        root.setContentsMargins(10, 3, 10, 7)
        root.setSpacing(4)
        self.title_bar = TitleBar(self)
        self.title_bar.setFixedHeight(36)
        if sys.platform != "win32":
            self.title_bar.min_button.hide()
            self.title_bar.close_button.hide()
        root.addWidget(self.title_bar)
        self.stack = QStackedWidget()
        root.addWidget(self.stack,1)
        root.addWidget(self._build_nav_bar())
        self.grip = QSizeGrip(central)
        self.grip.setFixedSize(12,12)
        self.setCentralWidget(central)

        self.main_page, self.main_layout = self._plain_page()
        self.settings_page = self._build_settings_page()
        self.proxies_page = self._build_proxies_page()
        for page in (self.main_page, self.settings_page, self.proxies_page):
            page.setObjectName("page")
            page.setAttribute(Qt.WA_StyledBackground, True)
        self.stack.addWidget(self.main_page)
        self.stack.addWidget(self.settings_page)
        self.stack.addWidget(self.proxies_page)
        self._build_main_page(self.main_layout)
        self.stack.currentChanged.connect(self._sync_screen)
        self._sync_screen()
        self.apply_appearance()
        QTimer.singleShot(1200, self._first_run)
        if sys.platform == "win32":
            QTimer.singleShot(4200, self._check_services)

    def resizeEvent(self, event):  # noqa: N802
        super().resizeEvent(event)
        width = min(520, max(340, self.width() - 20))
        self.grip.move(self.width()-13, self.height()-13)
        self.grip.raise_()
        self._refresh_wraps(width)
        self._refresh_main_density()
        if self.alert_overlay is not None:
            self.alert_overlay.setGeometry(self.centralWidget().rect())

    def _refresh_wraps(self, width: int | None = None) -> None:
        width = width or self.stack.width()
        wrap = max(220, width - 56)
        for label in getattr(self, "_wrapping_labels", []):
            label.setMaximumWidth(wrap)

    def _refresh_main_density(self) -> None:
        if not hasattr(self, "primary_button"):
            return
        size = max(144, min(210, self.height() - 420, self.width() - 88))
        self.primary_button.setStyleSheet(
            f"QPushButton#connectionButton {{ min-width:{size}px;max-width:{size}px;"
            f"min-height:{size}px;max-height:{size}px;padding:0;border:none;background:transparent;}}"
        )
        self.primary_button.setFixedSize(size, size)
        self.main_layout.setSpacing(6 if self.height() < 600 else 10)

    def _apply_primary_style(self) -> None:
        running = bool(getattr(self, "_local_running", False))
        self.primary_button.set_glow(QColor(244, 63, 94, 76) if running else QColor(99, 102, 241, 88))
        self.profile_subtitle.setStyleSheet(
            "font-weight:700;font-size:13px;color:" + (THEMES[self._theme_name]["status_on_fg"]
            if running else THEMES[self._theme_name]["soft"]))

    def _page(self) -> tuple[QWidget, QVBoxLayout]:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        body = QWidget()
        body.setObjectName("page")
        body.setMinimumWidth(0)
        body.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        layout = QVBoxLayout(body)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        scroll.setWidget(body)
        return scroll, layout

    def _plain_page(self) -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        page.setObjectName("page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(8)
        return page, layout

    def _label(self, text: str = "", *, size: int = 12, bold: bool = False, soft: bool = False) -> QLabel:
        label = QLabel(text)
        label.setWordWrap(True)
        label.setProperty("mtSoft", bool(soft))
        label.setProperty("mtSize", int(size))
        label.setProperty("mtBold", bool(bold))
        self._style_label(label)
        return label

    def _style_label(self, label: QLabel) -> None:
        theme = THEMES[getattr(self, "_theme_name", "light")]
        color = theme["soft"] if bool(label.property("mtSoft")) else theme["text"]
        size = int(label.property("mtSize") or 12)
        weight = "700" if bool(label.property("mtBold")) else "400"
        label.setStyleSheet(f"color: {color}; font-size: {size}px; font-weight: {weight};")

    def _refresh_themed_widgets(self) -> None:
        theme = THEMES[getattr(self, "_theme_name", "light")]
        for label in self.findChildren(QLabel):
            if label.property("mtSize") is not None:
                self._style_label(label)
        if hasattr(self, "version_badge"):
            self.version_badge.setStyleSheet(
                f"background:{theme['badge_bg']};color:{theme['badge_fg']};"
                "border-radius:12px;padding:4px 10px;font-weight:700;"
            )
        self._apply_primary_style()

    def apply_appearance(self, appearance: str | None = None) -> None:
        appearance = appearance or self.runtime.config.appearance
        self._theme_name = _resolve_theme(appearance)
        theme = self._theme_name
        self.glass_shell.set_dark(_theme_is_dark(theme))
        self.glass_shell.set_liquid(theme == "glass")
        native = False
        if sys.platform == "win32" and QApplication.platformName() == "windows":
            native = apply_liquid_glass(int(self.winId()), dark=_theme_is_dark(theme), liquid=theme == "glass")
        self.glass_shell.set_native_glass(native and theme == "glass")
        QApplication.instance().setStyleSheet(THEMES[theme]["qss"])
        self._refresh_themed_widgets()
        for label in self.findChildren(QLabel):
            if label.property("mtSection"):
                self._style_settings_section(label)
        for line in self.findChildren(QFrame,"hairline"):
            self._style_hairline(line)
        self._refresh_settings_badges()
        self._refresh_main_density()

    def _card(self, name: str = "card") -> QFrame:
        card = QFrame()
        card.setObjectName(name)
        return card

    def _button(self, text: str, *, accent: bool = False, soft: bool = False, danger: bool = False) -> QPushButton:
        button = FitButton(text)
        button.setCursor(Qt.PointingHandCursor)
        if accent:
            button.setObjectName("accent")
        elif soft:
            button.setObjectName("soft")
        elif danger:
            button.setObjectName("danger")
        return button

    def _close_alert_overlay(self) -> None:
        if self.alert_overlay is None:
            return
        overlay = self.alert_overlay
        self.alert_overlay = None
        overlay.hide()
        overlay.deleteLater()

    def _show_in_app_dialog(
        self,
        title: str,
        message: str,
        *,
        kind: str = "info",
        buttons: list[tuple[str, str, Callable[[bool], None] | None]] | None = None,
        checkbox_text: str | None = None,
        vertical: bool = False,
    ) -> None:
        self._close_alert_overlay()
        overlay = DismissibleOverlay(self.centralWidget())
        overlay.setObjectName("alertOverlay")
        overlay.setAttribute(Qt.WA_StyledBackground, True)
        overlay.setGeometry(self.centralWidget().rect())
        overlay.setStyleSheet("QWidget#alertOverlay { background: rgba(34, 29, 49, 82); }")
        overlay.dismiss_requested.connect(self._close_alert_overlay)

        shell = QVBoxLayout(overlay)
        shell.setContentsMargins(18, 18, 18, 18)
        shell.addStretch(1)

        card = QFrame()
        card.setObjectName("alertCard")
        theme = THEMES[getattr(self, "_theme_name", "light")]
        card.setStyleSheet(
            f"QFrame#alertCard {{ background:{theme['alert_bg']}; "
            f"border:1px solid {theme['alert_border']}; border-radius:22px; }}"
        )
        card_width = min(380, max(330, self.stack.width() - 40))
        card.setFixedWidth(card_width)
        card.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Minimum)
        body = QVBoxLayout(card)
        body.setContentsMargins(18, 18, 18, 18)
        body.setSpacing(12)

        title_label = self._label(title, size=17, bold=True)
        body.addWidget(title_label)
        text_label = self._label(message, soft=True)
        text_label.setMaximumWidth(card_width - 36)
        text_label.setMinimumHeight(text_label.sizeHint().height())
        text_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
        body.addWidget(text_label)

        remember = QCheckBox(checkbox_text) if checkbox_text else None
        if remember is not None:
            body.addWidget(remember)

        actions = QVBoxLayout() if vertical else QHBoxLayout()
        actions.setSpacing(10)
        dialog_buttons = buttons or [("Ок", "accent", None)]
        for label, style, callback in dialog_buttons:
            button = self._button(label, accent=style == "accent", soft=style == "soft", danger=style == "danger")
            if vertical:
                button.setMinimumHeight(44)
                button.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

            def handle_click(
                _checked: bool = False,
                cb: Callable[[bool], None] | None = callback,
                remember_box: QCheckBox | None = remember,
            ) -> None:
                remember_value = bool(remember_box.isChecked()) if remember_box is not None else False
                self._close_alert_overlay()
                if cb is not None:
                    cb(remember_value)

            button.clicked.connect(handle_click)
            actions.addWidget(button)
        body.addLayout(actions)
        card.adjustSize()

        shell.addWidget(card, 0, Qt.AlignHCenter)
        shell.addStretch(1)
        overlay.card = card
        overlay.show()
        overlay.raise_()
        self.alert_overlay = overlay

    def show_info(self, title: str, message: str) -> None:
        self._show_in_app_dialog(title, message, kind="info")

    def show_warning(self, title: str, message: str) -> None:
        self._show_in_app_dialog(title, message, kind="warning")

    def show_error(self, title: str, message: str) -> None:
        self._show_in_app_dialog(title, message, kind="error")

    def show_confirm(
        self,
        title: str,
        message: str,
        *,
        yes_text: str = "Да",
        no_text: str = "Нет",
        on_yes: Callable[[bool], None] | None = None,
        on_no: Callable[[bool], None] | None = None,
        checkbox_text: str | None = None,
    ) -> None:
        self._show_in_app_dialog(
            title,
            message,
            kind="question",
            checkbox_text=checkbox_text,
            buttons=[(no_text, "soft", on_no), (yes_text, "accent", on_yes)],
        )

    def _build_main_page(self, layout: QVBoxLayout) -> None:
        layout.setContentsMargins(3, 2, 3, 4)
        self.profile_card = self._card()
        modes = QHBoxLayout(self.profile_card)
        modes.setContentsMargins(4, 4, 4, 4)
        modes.setSpacing(2)
        self.modes = {}
        for key, title in zip(("mtproxy_picker", "xray_core", "tg_ws_proxy"), ("Прокси", "sing-box", "Локальный")):
            chip = QPushButton(title)
            chip.setObjectName("modeChip")
            chip.setCursor(Qt.PointingHandCursor)
            chip.setCheckable(True)
            chip.setAutoExclusive(True)
            chip.clicked.connect(lambda _, k=key: self.change_active_mode(MODE_LABELS[k]))
            self.modes[key] = chip
            modes.addWidget(chip, 1)
        layout.addWidget(self.profile_card)

        self.active_card = ClickableFrame()
        self.active_card.setObjectName("activeCard")
        self.active_card.setCursor(Qt.PointingHandCursor)
        self.active_card.clicked.connect(self.open_proxy_picker)
        row = QHBoxLayout(self.active_card)
        row.setContentsMargins(14, 9, 10, 9)
        details = QVBoxLayout()
        details.setSpacing(2)
        self.route_caption = self._label("Сервер", size=11, soft=True)
        self.active_proxy = self._label("Автовыбор", size=15, bold=True)
        self.active_proxy.setWordWrap(False)
        self.active_proxy.setSizePolicy(QSizePolicy.Ignored,QSizePolicy.Preferred)
        details.addWidget(self.route_caption)
        details.addWidget(self.active_proxy)
        row.addLayout(details, 1)
        self.choose_proxy_button = self._button("Сменить", soft=True)
        self.choose_proxy_button.clicked.connect(self.open_proxy_picker)
        self.active_proxy.setContextMenuPolicy(Qt.CustomContextMenu)
        self.active_proxy.customContextMenuRequested.connect(self._upstream_menu)
        row.addWidget(self.choose_proxy_button)
        layout.addWidget(self.active_card)
        layout.addStretch(1)
        self.primary_button = ConnectionButton()
        self.primary_button.clicked.connect(self.primary_action)
        layout.addWidget(self.primary_button, 0, Qt.AlignHCenter)
        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(3)
        self.progress.hide()
        layout.addWidget(self.progress)
        self.progress_text = self._label("Готов к обновлению", size=11, soft=True)
        self.progress_text.setAlignment(Qt.AlignCenter)
        self.progress_text.setFixedHeight(32)
        self.progress_text.setWordWrap(True)
        layout.addWidget(self.progress_text)
        layout.addStretch(1)

        stats = self._card()
        grid = QHBoxLayout(stats)
        grid.setContentsMargins(6, 8, 6, 8)
        grid.setSpacing(2)
        def metric(title, callback=None):
            cell = ClickableFrame()
            if callback:
                cell.setCursor(Qt.PointingHandCursor)
                cell.clicked.connect(callback)
            col = QVBoxLayout(cell)
            col.setContentsMargins(0,0,0,0)
            col.setSpacing(2)
            caption = self._label(title, size=11, soft=True)
            val = self._label("—", size=13, bold=True)
            val.setWordWrap(False)
            for label in (caption, val):
                label.setAlignment(Qt.AlignCenter)
                col.addWidget(label)
            grid.addWidget(cell, 3 if callback else 4)
            return caption, val
        self.pool_caption, self.pool_value = metric("В пуле", self.open_proxy_picker)
        self.delay_title, self.ping_value = metric("Пинг", self.sort_proxy_pool)
        self.speed_title, self.speed_value = metric("Загрузка")
        self.upload_title, self.upload_value = metric("Отдача")
        layout.addWidget(stats)
        actions_row = QHBoxLayout()
        actions_row.setSpacing(6)
        self.local_address = self._button("127.0.0.1:1443", soft=True)
        self.local_address.clicked.connect(self.copy_local_link)
        self.local_address.setToolTip("Скопировать ссылку для Telegram")
        actions_row.addWidget(self.local_address, 3)
        self.refresh_button = QToolButton(self)
        self.refresh_button.setText("Обновить")
        self.refresh_button.setObjectName("soft")
        self.refresh_button.setCursor(Qt.PointingHandCursor)
        self.refresh_button.setToolButtonStyle(Qt.ToolButtonTextOnly)
        self.refresh_button.setPopupMode(QToolButton.InstantPopup)
        self.refresh_button.setMinimumHeight(34)
        self.refresh_button.clicked.connect(self.refresh_button_clicked)
        self.refresh_menu = QMenu(self)
        self.refresh_full_action = QAction("Полное обновление", self)
        self.refresh_full_action.triggered.connect(lambda: self.start_refresh(manual=True))
        self.refresh_pool_action = QAction("Перепроверить пул", self)
        self.refresh_pool_action.triggered.connect(self.recheck_pool)
        self.refresh_stress_action = QAction("Стресс-тест", self)
        self.refresh_stress_action.triggered.connect(self.stress_test_proxies)
        self.refresh_menu.addAction(self.refresh_full_action)
        self.refresh_menu.addAction(self.refresh_pool_action)
        self.refresh_menu.addAction(self.refresh_stress_action)
        self.refresh_button.setMenu(self.refresh_menu)
        self.connect_button = self._button("Подключить", accent=True)
        self.connect_button.setToolTip("Открыть ссылку в Telegram")
        self.connect_button.clicked.connect(self.connect_local_proxy)
        self.refresh_button.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.connect_button.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        actions_row.addWidget(self.refresh_button, 2)
        actions_row.addWidget(self.connect_button, 2)
        layout.addLayout(actions_row)
        self._refresh_main_density()

    def _upstream_menu(self, point):
        if self._upstream:
            menu = QMenu(self.active_proxy)
            menu.addAction("Скопировать ссылку сервера", lambda: QApplication.clipboard().setText(self._upstream))
            menu.exec(self.active_proxy.mapToGlobal(point))
            menu.deleteLater()

    def _navigate(self, key):
        self.show_from_tray()
        if key == "main":
            self.stack.setCurrentWidget(self.main_page)
            return
        if self.stack.currentWidget() != self.settings_page:
            self.open_settings()
        self.show_settings_page(key)

    def _first_run(self):
        marker = self.runtime.state_root / "welcome-v2.done"
        if marker.exists() or self.runtime.config.start_minimized_to_tray or not self.isVisible() or self.stack.currentWidget() != self.main_page:
            return
        self.show_info("Как подключить Telegram", "Выберите режим. Если прокси остановлен, нажмите «Пуск». Когда он заработает, нажмите «Подключить» и подтвердите в Telegram. Нажатие на адрес слева копирует ссылку.")
        with contextlib.suppress(OSError):
            marker.touch()

    def _build_nav_bar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("navBar")
        bar.setAttribute(Qt.WA_StyledBackground, True)
        bar.setFixedHeight(52)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(6, 3, 6, 8)
        layout.setSpacing(4)
        self.nav_buttons: dict[str, QPushButton] = {}
        for key, title in (("home", "Главная"), ("sources", "Источники"), ("logs", "Логи"), ("settings", "Настройки")):
            button = QPushButton(title)
            button.setObjectName("navBtn")
            button.setCheckable(True)
            button.setCursor(Qt.PointingHandCursor)
            button.clicked.connect(lambda checked=False, nav_key=key: self._open_nav(nav_key))
            layout.addWidget(button, 1)
            self.nav_buttons[key] = button
        self.nav_buttons["home"].setChecked(True)
        return bar

    def _open_nav(self, key):
        if key == "home":
            if self.stack.currentWidget() == self.settings_page and self._settings_have_changes():
                self.show_confirm("Несохранённые изменения", "Выйти без сохранения?",on_yes=lambda _:self._discard_settings())
                self._sync_screen()
                return
            self.stack.setCurrentWidget(self.main_page)
        else:
            self._navigate({"settings":"home"}.get(key,key))
        self._sync_screen()

    def _discard_settings(self):
        self._refresh_settings_from_config()
        self.stack.setCurrentWidget(self.main_page)

    def _sync_screen(self,*_):
        main = self.stack.currentWidget() == self.main_page
        self.profile_subtitle.setVisible(main)
        if self.stack.currentWidget() == self.settings_page:
            self._sync_nav_for_page(next((k for k,w in self.settings_pages.items() if w == self.settings_stack.currentWidget()),"home"))
        else:
            self._sync_nav("home")

    def _sync_nav(self, key: str) -> None:
        for nav_key, button in getattr(self, "nav_buttons", {}).items():
            button.setChecked(nav_key == key)

    def _sync_nav_for_page(self, key: str) -> None:
        if key == "sources":
            self._sync_nav("sources")
        elif key == "logs":
            self._sync_nav("logs")
        elif self.stack.currentWidget() is self.settings_page:
            self._sync_nav("settings")

    def _refresh_settings_badges(self) -> None:
        if hasattr(self, "settings_telegram_badge"):
            authorized = bool(getattr(self, "_telegram_authorized", False))
            self.settings_telegram_badge.setText("Активна" if authorized else ("Сохранена" if self.account.path.exists() else "Нет сессии"))
            dark = _theme_is_dark(getattr(self, "_theme_name", "light"))
            idle_bg = "rgba(255,255,255,16)" if dark else "#E4E8F0"
            idle_fg = "rgba(255,255,255,160)" if dark else "#5C616C"
            self.settings_telegram_badge.setStyleSheet(
                "background: rgba(74,222,128,36); color: #4ADE80; border-radius: 8px; padding: 2px 7px; font-size: 10px; font-weight: 700;"
                if authorized
                else f"background: {idle_bg}; color: {idle_fg}; border-radius: 8px; padding: 2px 7px; font-size: 10px; font-weight: 700;"
            )
        if hasattr(self, "settings_pool_badge"):
            count = 0
            if hasattr(self, "pool_value"):
                digits = "".join(ch for ch in self.pool_value.text() if ch.isdigit())
                count = int(digits) if digits else 0
            self.settings_pool_badge.setText(f"В пуле: {count}")
            dark = _theme_is_dark(getattr(self, "_theme_name", "light"))
            self.settings_pool_badge.setStyleSheet(
                "background: rgba(91,140,255,36); color: #93C5FD; border-radius: 8px; padding: 2px 7px; font-size: 10px; font-weight: 700;"
                if dark
                else "background: rgba(97,88,199,28); color: #6158C7; border-radius: 8px; padding: 2px 7px; font-size: 10px; font-weight: 700;"
            )

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        header = QHBoxLayout()
        header.setSpacing(8)
        self.settings_back = QPushButton("←")
        self.settings_back.setToolTip("Назад")
        self.settings_back.setFixedSize(32, 32)
        self.settings_back.clicked.connect(self.settings_back_action)
        self.settings_title = self._label("Настройки", size=18, bold=True)
        header.addWidget(self.settings_back)
        header.addWidget(self.settings_title, 1)
        self.save_settings_button = self._button("Сохранить", accent=True)
        self.save_settings_button.setFixedHeight(32)
        self.save_settings_button.setMinimumWidth(96)
        self.save_settings_button.clicked.connect(self.settings_primary_action)
        header.addWidget(self.save_settings_button)
        layout.addLayout(header)

        self.settings_stack = QStackedWidget()
        self.settings_home = self._settings_home()
        self.settings_pages: dict[str, QWidget] = {
            "home": self.settings_home,
            "general": self._settings_general(),
            "routing": self._settings_routing(),
            "mode": self._settings_mode(),
            "xray": self._settings_xray(),
            "tgws": self._settings_tg_ws(),
            "telegram": self._settings_telegram(),
            "sources": self._settings_sources(),
            "pool": self._settings_pool(),
            "logs": self._settings_logs(),
            "about": self._settings_about(),
        }
        for widget in self.settings_pages.values():
            widget.setObjectName("page")
            self.settings_stack.addWidget(widget)
        self.settings_stack.setObjectName("page")
        layout.addWidget(self.settings_stack, 1)
        self.settings_back.hide()
        self.save_settings_button.hide()
        self._connect_settings_dirty_watchers()
        return page

    def _connect_settings_dirty_watchers(self) -> None:
        if getattr(self, "_settings_dirty_watchers_connected", False):
            return
        self._settings_dirty_watchers_connected = True

        for widget in (
            self.autostart_check,
            self.start_minimized_check,
            self.auto_start_local_check,
            self.auto_update_check,
            self.tg_ws_cfproxy_enabled,
            self.tg_ws_cfproxy_priority,
            self.tg_ws_cfproxy_h2_media,
            self.tg_ws_disable_secure,
            self.tg_ws_proxy_protocol,
        ):
            widget.toggled.connect(self._settings_form_changed)

        for widget in (*self.source_checks.values(),):
            widget.toggled.connect(self._settings_form_changed)

        for widget in (
            self.appearance_combo,
            self.close_combo,
            self.strategy_combo,
        ):
            widget.currentTextChanged.connect(self._settings_form_changed)

        for widget in (
            self.local_host,
            self.local_secret,
            self.xray_socks_host,
            self.tg_ws_host,
            self.tg_ws_secret,
            self.tg_ws_cfproxy_worker_domain,
            self.tg_ws_cfproxy_user_domain,
            self.tg_ws_fake_tls_domain,
        ):
            widget.textChanged.connect(self._settings_form_changed)

        for widget in (
            self.tg_ws_dc_ip,
        ):
            widget.textChanged.connect(self._settings_form_changed)

        for widget in (
            self.local_port,
            self.duration,
            self.timeout,
            self.workers,
            self.max_latency,
            self.live_probe_top_n,
            self.xray_socks_port,
            self.xray_probe_workers,
            self.xray_probe_timeout,
            self.xray_max_servers,
            self.xray_stress_limit,
            self.tg_ws_port,
            self.tg_ws_buf_kb,
            self.tg_ws_pool_size,
        ):
            widget.valueChanged.connect(self._settings_form_changed)

    def _settings_form_changed(self, *_args: object) -> None:
        if self._settings_refreshing:
            return
        self._update_settings_primary_button()

    def _settings_current_config(self) -> AppConfig | None:
        try:
            return self._collect_config()
        except Exception:
            return None

    def _settings_have_changes(self) -> bool:
        current = self._settings_current_config()
        if current is None:
            return True
        if self._settings_baseline is None:
            return False
        return current != self._settings_baseline

    def _reset_settings_baseline(self) -> None:
        self._settings_baseline = self._settings_current_config()
        self._update_settings_primary_button()

    def _update_settings_primary_button(self) -> None:
        if not hasattr(self, "save_settings_button"):
            return
        dirty = self._settings_have_changes()
        self.save_settings_button.setVisible(dirty)
        self.save_settings_button.setText("Сохранить")
        self.save_settings_button.setObjectName("accent" if dirty else "soft")
        self.save_settings_button.style().unpolish(self.save_settings_button)
        self.save_settings_button.style().polish(self.save_settings_button)
        self.save_settings_button.update()

    def settings_primary_action(self) -> None:
        if self._settings_have_changes():
            self.save_settings()
        else:
            self.stack.setCurrentWidget(self.main_page)

    def _style_hairline(self, line: QFrame) -> None:
        dark = _theme_is_dark(getattr(self, "_theme_name", "light"))
        line.setStyleSheet(
            "background: rgba(255, 255, 255, 20); border: none;"
            if dark
            else "background: #D8DCE6; border: none;"
        )

    def _hairline(self) -> QFrame:
        line = QFrame()
        line.setObjectName("hairline")
        line.setFixedHeight(1)
        self._style_hairline(line)
        return line

    def _style_settings_section(self, label: QLabel) -> None:
        dark = _theme_is_dark(getattr(self, "_theme_name", "light"))
        color = "rgba(255,255,255,140)" if dark else "#5C616C"
        label.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 700; padding: 8px 4px 2px 4px;")

    def _settings_section(self, title: str) -> QLabel:
        label = self._label(title, size=11, soft=True)
        label.setProperty("mtSection", True)
        self._style_settings_section(label)
        return label

    def _settings_page(self) -> tuple[QWidget, QVBoxLayout]:
        page, layout = self._page()
        layout.setContentsMargins(0, 0, 4, 8)
        layout.setSpacing(6)
        return page, layout

    def _settings_note(self, text: str) -> QLabel:
        label = self._label(text, size=11, soft=True)
        label.setContentsMargins(12, 6, 12, 8)
        return label

    def _inset_hairline(self) -> QWidget:
        wrap = QWidget()
        wrap.setObjectName("inlineRow")
        wrap.setFixedHeight(1)
        layout = QHBoxLayout(wrap)
        layout.setContentsMargins(12, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._hairline())
        return wrap

    def _settings_nav_row(
        self,
        title: str,
        page_key: str | None = None,
        *,
        badge_attr: str | None = None,
        detail: str = "",
        on_click=None,
        mark_attr: str | None = None,
    ) -> QWidget:
        clickable = on_click is not None or bool(page_key)
        row: QWidget = ClickableFrame() if clickable else QWidget()
        row.setObjectName("settingsRow")
        row.setCursor(QCursor(Qt.PointingHandCursor if clickable else Qt.ArrowCursor))
        row.setFixedHeight(43)
        if on_click is not None:
            row.clicked.connect(on_click)
        elif page_key:
            row.clicked.connect(lambda checked=False, key=page_key: self.show_settings_page(key))
        layout = QHBoxLayout(row)
        layout.setContentsMargins(12, 0, 12, 0)
        layout.setSpacing(8)
        title_label = self._label(title, size=13, bold=True)
        title_label.setWordWrap(False)
        layout.addWidget(title_label, 1)
        if detail:
            detail_label = self._label(detail, size=11, soft=True)
            detail_label.setWordWrap(False)
            layout.addWidget(detail_label)
        if badge_attr:
            badge = QLabel("")
            badge.setObjectName("statusChip")
            badge.setAlignment(Qt.AlignCenter)
            badge.setFixedHeight(25)
            setattr(self, badge_attr, badge)
            layout.addWidget(badge)
        if mark_attr:
            mark = self._label("", size=13, bold=True)
            mark.setWordWrap(False)
            setattr(self, mark_attr, mark)
            layout.addWidget(mark)
        if clickable:
            layout.addWidget(self._label("›", size=16, soft=True))
        return row

    def _settings_switch_row(self, switch: ToggleSwitch) -> QWidget:
        wrap = QWidget()
        wrap.setObjectName("inlineRow")
        wrap.setFixedHeight(46)
        layout = QHBoxLayout(wrap)
        layout.setContentsMargins(12, 0, 12, 0)
        switch.setMinimumHeight(46)
        switch.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout.addWidget(switch)
        return wrap

    def _settings_kv_row(self, label: str, widget: QWidget, *, wide: bool = False) -> QWidget:
        row = QWidget()
        row.setObjectName("inlineRow")
        row.setFixedHeight(43)
        layout = QHBoxLayout(row)
        layout.setContentsMargins(12, 0, 12, 0)
        layout.setSpacing(8)
        caption = self._label(label, size=12)
        caption.setWordWrap(False)
        layout.addWidget(caption)
        widget.setMinimumWidth(0)
        widget.setFixedHeight(28)
        if wide:
            widget.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            layout.addWidget(widget, 1)
        else:
            widget.setMaximumWidth(168)
            widget.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
            layout.addStretch(1)
            layout.addWidget(widget)
        tooltip = str(widget.toolTip() or "").strip()
        if tooltip and bool(widget.property("showHelp")):
            layout.addWidget(self._help_marker(tooltip), 0)
        return row

    def _settings_action_row(self, title: str, *buttons: QPushButton) -> QWidget:
        row = QWidget()
        row.setObjectName("inlineRow")
        row.setFixedHeight(43)
        layout = QHBoxLayout(row)
        layout.setContentsMargins(12, 0, 8, 0)
        layout.setSpacing(6)
        caption = self._label(title, size=12, bold=True)
        caption.setWordWrap(False)
        layout.addWidget(caption, 1)
        for button in buttons:
            button.setFixedHeight(28)
            layout.addWidget(button)
        return row

    def _settings_group(self, rows: list[QWidget]) -> QFrame:
        card = self._card("settingsGroup")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(0)
        for index, row in enumerate(rows):
            layout.addWidget(row)
            if index < len(rows) - 1:
                layout.addWidget(self._inset_hairline())
        return card

    def _settings_home(self) -> QWidget:
        page, layout = self._page()
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        layout.addWidget(self._settings_section("ОСНОВНЫЕ"))
        layout.addWidget(self._settings_group([
            self._settings_nav_row("Общие", "general"),
            self._settings_nav_row("Маршрутизация", "routing", detail="адрес и выбор сервера"),
            self._settings_nav_row("Режим работы", "mode", detail="три режима"),
        ]))
        layout.addWidget(self._settings_section("ИСТОЧНИКИ И СЕССИИ"))
        layout.addWidget(self._settings_group([
            self._settings_nav_row("Источники", "sources", detail="Web-списки"),
            self._settings_nav_row("Telegram", "telegram", badge_attr="settings_telegram_badge"),
            self._settings_nav_row("Пул серверов", "pool", badge_attr="settings_pool_badge"),
        ]))
        layout.addWidget(self._settings_section("СИСТЕМА"))
        layout.addWidget(self._settings_group([
            self._settings_nav_row("Логи", "logs", detail="Последние события"),
            self._settings_nav_row("Папка конфигурации", on_click=self.open_output_folder, detail="list"),
            self._settings_nav_row("О приложении", "about"),
        ]))
        layout.addStretch(1)
        return page

    def _sync_mode_page_marks(self) -> None:
        active = str(getattr(self.runtime.config, "active_mode", "mtproxy_picker") or "mtproxy_picker")
        for key, attr in (
            ("mtproxy_picker", "mode_mark_picker"),
            ("xray_core", "mode_mark_xray"),
            ("tg_ws_proxy", "mode_mark_local"),
        ):
            mark = getattr(self, attr, None)
            if mark is not None:
                mark.setText("✓" if key == active else "")

    def _settings_mode(self) -> QWidget:
        page, layout = self._settings_page()
        if not hasattr(self, "routing_mode_combo"):
            self.routing_mode_combo = self._combo([MODE_LABELS[key] for key in ("mtproxy_picker", "xray_core", "tg_ws_proxy")])
            self.routing_mode_combo.currentTextChanged.connect(self.change_active_mode)
        self.routing_mode_combo.hide()
        layout.addWidget(self._settings_section("РЕЖИМ"))
        layout.addWidget(self._settings_group([
            self._settings_nav_row(
                "Подбор прокси",
                on_click=lambda: self.change_active_mode(MODE_LABELS["mtproxy_picker"]),
                mark_attr="mode_mark_picker",
            ),
            self._settings_nav_row(
                "sing-box",
                on_click=lambda: self.change_active_mode(MODE_LABELS["xray_core"]),
                mark_attr="mode_mark_xray",
            ),
            self._settings_nav_row(
                "Локальный прокси",
                on_click=lambda: self.change_active_mode(MODE_LABELS["tg_ws_proxy"]),
                mark_attr="mode_mark_local",
            ),
        ]))
        layout.addWidget(self._settings_section("ПАРАМЕТРЫ"))
        layout.addWidget(self._settings_group([
            self._settings_nav_row("Параметры sing-box", "xray"),
            self._settings_nav_row("Параметры локального прокси", "tgws"),
        ]))
        layout.addStretch(1)
        self._sync_mode_page_marks()
        return page

    def _settings_telegram(self):
        page, layout = self._settings_page()
        self.tg_status = self._settings_note("Вход необязателен. Прокси работают без аккаунта.")
        self.tg_status.setTextFormat(Qt.PlainText)
        layout.addWidget(self.tg_status)
        self.tg_proxy = ToggleSwitch("Через прокси из пула")
        layout.addWidget(self._settings_group([self._settings_switch_row(self.tg_proxy)]))
        self.tg_fields = {}
        self.tg_buttons = {}
        def field(key, title, masked=False):
            edit = QLineEdit()
            if masked:
                edit.setEchoMode(QLineEdit.Password)
            edit.setMaxLength(256)
            self.tg_fields[key] = edit
            return self._settings_kv_row(title, edit, wide=True)
        def action(key, title):
            button = self._button(title, soft=key not in ("code","login"))
            self.tg_buttons[key] = button
            button.clicked.connect(lambda checked=False, k=key:self._telegram_action(k))
            return button
        self.tg_login_group = self._settings_group([
            self._settings_nav_row("Получить API ID и Hash", detail="my.telegram.org", on_click=lambda: QDesktopServices.openUrl(QUrl("https://my.telegram.org/apps"))),
            field("id","API ID"),field("hash","API Hash",True),field("phone","Телефон"),
            self._settings_action_row("",action("code","Запросить код")),
        ])
        self.tg_code_group = self._settings_group([
            field("code","Код",True),field("password","Пароль 2FA",True),
            self._settings_action_row("",action("login","Войти")),
        ])
        self.tg_session_group = self._settings_group([
            self._settings_action_row("Сессия",action("status","Проверить"),action("logout","Выйти")),
            self._settings_action_row("Пул MTProxy",action("saved","В Избранное")),
            self._settings_action_row("Медиа",action("media","Проверить скорость")),
        ])
        self.tg_sources = QPlainTextEdit()
        self.tg_sources.setPlaceholderText("Ссылки t.me на каналы или обсуждения, по одной в строке")
        self.tg_sources.setFixedHeight(90)
        self.tg_sources.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.tg_sources_group = self._settings_group([
            self._settings_note("Прочитать указанные источники и проверить новые прокси"),
            self.tg_sources,self._settings_action_row("",action("collect","Собрать прокси")),
        ])
        for item in (self.tg_login_group,self.tg_code_group,self.tg_session_group,self.tg_sources_group):
            layout.addWidget(item)
        layout.addWidget(self._settings_note("Сессия и ключи API сохраняются на этом устройстве. Код и пароль 2FA не записываются. Запросы к аккаунту выполняются только по вашей команде."))
        layout.addStretch(1)
        self.tg_timer = QTimer(self)
        self.tg_timer.setInterval(1000)
        self.tg_timer.timeout.connect(self._telegram_controls)
        self._tg_wait = 0
        if self.account.path.exists():
            self.tg_status.setText("Сессия сохранена. Нажмите «Проверить», чтобы подтвердить вход.")
        self._telegram_controls()
        return page

    def _telegram_controls(self):
        stored = self.account.path.exists()
        pending = self.account.pending is not None
        self.tg_login_group.setVisible(not stored)
        self.tg_code_group.setVisible(pending and not stored)
        self.tg_session_group.setVisible(stored)
        self.tg_sources_group.setVisible(stored)
        left = max(0, int(self._tg_wait - time.monotonic() + .99))
        for key, button in self.tg_buttons.items():
            button.setEnabled(not self._tg_busy and not (key == "code" and left))
        if not left:
            self.tg_timer.stop()
        self.tg_buttons["code"].setText(f"Повтор через {left} с" if left else ("Другой способ" if pending else "Запросить код"))
        self.tg_proxy.setEnabled(not self._tg_busy)
        for field in self.tg_fields.values():
            field.setEnabled(not self._tg_busy)
        needs_password = pending and self.account.pending[1] is None
        self.tg_fields["code"].setEnabled(not self._tg_busy and not needs_password)
        self.tg_fields["password"].setEnabled(not self._tg_busy and needs_password)
        self._refresh_settings_badges()

    def _telegram_action(self, key, confirmed=False):
        if self._tg_busy:
            return
        prompts = {
            "saved":"Отправить ссылки из пула MTProxy в ваше «Избранное» Telegram?",
            "media":"Проверить первый подходящий прокси? Приложение загрузит образцы видео из публичных каналов и передаст тестовый файл в Telegram без отправки сообщения.",
            "logout":"Завершить эту сессию Telegram и удалить её сохранённые данные?",
        }
        if key in prompts and not confirmed:
            self.show_confirm("Telegram",prompts[key],on_yes=lambda _:self._telegram_action(key,True))
            return
        if key == "collect" and self._warn_runtime_busy():
            return
        fields = {k:field.text() for k,field in self.tg_fields.items()}
        fields.update(use_proxy=self.tg_proxy.isChecked(),sources=self.tg_sources.toPlainText())
        self.tg_fields["password"].clear()
        if key == "code":
            self.tg_fields["code"].clear()
        self._tg_busy = True
        self.tg_status.setText("Выполняется запрос к Telegram…")
        self._telegram_controls()
        self.run_task("telegram_collect" if key=="collect" else "telegram_account",
                      lambda:self.account.execute(self.runtime,key,fields),
                      on_success=self._telegram_result,
                      on_error=lambda _: self._telegram_result({"error":"Не удалось выполнить запрос."}))

    def _telegram_result(self,result):
        self._tg_busy = False
        text = result.get("error") or result.get("message")
        if result.get("code_sent"):
            self._tg_wait = time.monotonic()+result["wait"]
            self.tg_timer.start()
            self.tg_fields["code"].clear()
            text = "Код отправлен. Проверьте Telegram или SMS."
        if result.get("password_required"):
            self.tg_fields["code"].clear()
            text = "Введите пароль двухэтапной аутентификации и нажмите «Войти»."
        if "authorized" in result:
            self._telegram_authorized = result["authorized"]
            text = "Сессия активна" if self._telegram_authorized else "Вход не выполнен"
            self._tg_wait = 0
            for field in self.tg_fields.values():
                field.clear()
            if not self._telegram_authorized:
                self.tg_sources.clear()
        self.tg_status.setText(text or "Готово")
        self._telegram_controls()

    def _settings_general(self) -> QWidget:
        page, layout = self._settings_page()
        self.autostart_check = ToggleSwitch("Запуск вместе с Windows")
        self.start_minimized_check = ToggleSwitch("Старт свёрнутым в трей")
        self.auto_start_local_check = ToggleSwitch("Автостарт локального proxy frontend")
        self.auto_start_local_check.setVisible(False)
        self.auto_update_check = ToggleSwitch("Обновления при запуске")
        self.autostart_check.setToolTip("Добавляет приложение в автозагрузку Windows.")
        self.start_minimized_check.setToolTip("После запуска прячет окно в трей.")
        self.auto_update_check.setToolTip("При запуске проверяет новую версию на GitHub.")
        layout.addWidget(self._settings_section("ПОВЕДЕНИЕ"))
        layout.addWidget(self._settings_group([
            self._settings_switch_row(self.autostart_check),
            self._settings_switch_row(self.start_minimized_check),
            self._settings_switch_row(self.auto_update_check),
        ]))
        self.appearance_combo = self._combo(list(APPEARANCE_LABELS.values()))
        self.appearance_combo.setToolTip("Авто следует системной теме; светлая, тёмная и Liquid Glass фиксируют оформление.")
        self.appearance_combo.currentTextChanged.connect(
            lambda text: self.apply_appearance(APPEARANCE_BY_LABEL.get(text, "auto"))
        )
        self.close_combo = self._combo(list(CLOSE_LABELS.values()))
        self.close_combo.setToolTip("Определяет действие при закрытии окна: спросить, свернуть в трей или выйти.")
        layout.addWidget(self._settings_section("ОКНО"))
        layout.addWidget(self._settings_group([
            self._settings_kv_row("Тема", self.appearance_combo, wide=True),
            self._settings_kv_row("При закрытии", self.close_combo, wide=True),
        ]))
        updates = self._card()
        updates_form = QVBoxLayout(updates)
        updates_form.setContentsMargins(16, 16, 16, 16)
        updates_form.setSpacing(10)
        updates_form.addWidget(self._label("Обновления", size=16, bold=True))
        self.update_status = self._label(f"Установлена версия {APP_PUBLIC_VERSION}", size=11, soft=True)
        updates_form.addWidget(self.update_status)
        row = QHBoxLayout()
        self.check_updates_button = self._button("Проверить", soft=True)
        self.check_updates_button.clicked.connect(self.check_updates)
        self.install_update_button = self._button("Установить", accent=True)
        self.install_update_button.clicked.connect(self.install_update)
        self.install_update_button.setEnabled(False)
        self.install_update_button.setVisible(False)
        row.addWidget(self.check_updates_button)
        row.addWidget(self.install_update_button)
        updates_form.addLayout(row)
        self.service_controls = {}
        if sys.platform == "win32":
            check = self._button("Проверить доступ к сервисам")
            check.clicked.connect(self._check_services)
            updates_form.addWidget(check)
            for name in mtproxy_hosts.TARGETS:
                updates_form.addWidget(self._label(name, bold=True))
                status = self._label("Ожидание проверки", size=11, soft=True)
                button = self._button("Предложить записи hosts", soft=True)
                button.hide()
                button.clicked.connect(lambda _, group=name: self._offer_hosts(group))
                updates_form.addWidget(status)
                updates_form.addWidget(button)
                self.service_controls[name] = (status, button, ())
        layout.addWidget(updates)
        layout.addStretch(1)
        return page

    def _settings_routing(self) -> QWidget:
        page, layout = self._settings_page()
        self.local_host = QLineEdit()
        self.local_port = self._spin(1, 65535)
        self.local_secret = QLineEdit()
        self.local_secret.hide()
        layout.addWidget(self._settings_section("ЛОКАЛЬНЫЙ АДРЕС"))
        frontend = self._settings_group([
            self._settings_kv_row("Host", self.local_host, wide=True),
            self._settings_kv_row("Port", self.local_port),
        ])
        frontend.layout().addWidget(self._settings_note("Адрес локального proxy, к которому подключается Telegram."))
        layout.addWidget(frontend)
        self.strategy_combo = self._combo([BALANCER_LABELS[key] for key in sorted(BALANCER_STRATEGIES)])
        help_btn = self._button("?", soft=True)
        help_btn.setFixedSize(28, 28)
        help_btn.clicked.connect(lambda: self.show_info("Стратегии Balancer", BALANCER_HELP))
        layout.addWidget(self._settings_section("ВЫБОР СЕРВЕРА"))
        layout.addWidget(self._settings_group([
            self._settings_kv_row("Стратегия", self.strategy_combo, wide=True),
            self._settings_action_row("Справка по стратегиям", help_btn),
        ]))
        layout.addStretch(1)
        return page

    def _settings_xray(self) -> QWidget:
        page, layout = self._settings_page()
        card = self._card("settingsGroup")
        form = QVBoxLayout(card)
        form.setContentsMargins(12, 10, 12, 10)
        form.setSpacing(10)
        form.addWidget(self._label("sing-box", size=16, bold=True))
        form.addWidget(self._label("Подписки · Home Check", soft=True))
        xray_editor, self.xray_subscription_list, self.xray_subscription_input = self._list_editor(
            placeholder="https://example.com/subscription",
            min_height=150,
        )
        form.addWidget(xray_editor)
        export_row = QHBoxLayout()
        self.xray_export_btn = self._button("Экспорт списка", soft=True)
        self.xray_export_btn.setToolTip(
            "Сохранить текущий список рабочих sing-box конфигов в файл-подписку (.txt). "
            "Можно использовать как обычную подписку для клиентов."
        )
        self.xray_export_btn.clicked.connect(self._export_xray_subscription)
        export_row.addWidget(self.xray_export_btn)
        export_row.addStretch(1)
        form.addLayout(export_row)
        self.xray_socks_host = QLineEdit()
        self.xray_socks_port = self._spin(1, 65535)
        self.xray_probe_workers = self._spin(1, 64)
        self.xray_probe_timeout = self._spin(2, 60)
        self.xray_max_servers = self._spin(1, 5000)
        self.xray_stress_limit = self._spin(0, 2000)
        self.xray_subscription_list.setToolTip(
            "Список URL подписок. Поддерживаются: plain-text, base64, "
            "многоуровневый base64, v2ray/sing-box JSON и Clash YAML "
            "(секция proxies:)."
        )
        self.xray_socks_host.setToolTip("Локальный SOCKS host, который Telegram будет использовать для подключения.")
        self.xray_socks_port.setToolTip("Локальный SOCKS port для Telegram. Обычно 10808.")
        self.xray_probe_workers.setToolTip("Для проверки Telegram одновременно запускается до 8 туннелей. Полный стресс-тест использует указанный лимит.")
        self.xray_probe_timeout.setToolTip("Таймаут проверки сервера в секундах.")
        self.xray_max_servers.setToolTip("Максимальное количество серверов из подписок.")
        self.xray_stress_limit.setToolTip("Лимит для дополнительных подписок. Home Check не требует автоматического стресс-теста.")
        self._enable_help_marker(
            self.xray_socks_host,
            self.xray_socks_port,
            self.xray_probe_workers,
            self.xray_probe_timeout,
            self.xray_max_servers,
            self.xray_stress_limit,
        )
        for label, widget in [
            ("SOCKS host", self.xray_socks_host),
            ("SOCKS port", self.xray_socks_port),
            ("Потоки", self.xray_probe_workers),
            ("Таймаут, с", self.xray_probe_timeout),
            ("Серверов", self.xray_max_servers),
            ("Полная проверка, нод", self.xray_stress_limit),
        ]:
            form.addWidget(self._settings_kv_row(label, widget, wide=True))
        self.xray_binary_path = QLineEdit()
        self.sing_box_binary_path = QLineEdit()
        self.xray_binary_path.hide()
        self.sing_box_binary_path.hide()
        layout.addWidget(card)
        layout.addStretch(1)
        return page

    def _settings_tg_ws(self) -> QWidget:
        page, layout = self._settings_page()
        card = self._card("settingsGroup")
        form = QVBoxLayout(card)
        form.setContentsMargins(12, 10, 12, 10)
        form.setSpacing(10)
        form.addWidget(self._label("Локальный прокси", size=16, bold=True))
        self.tg_ws_host = QLineEdit()
        self.tg_ws_port = self._spin(1, 65535)
        self.tg_ws_secret = QLineEdit()
        self.tg_ws_secret.setEchoMode(QLineEdit.Password)
        self.tg_ws_dc_ip = QPlainTextEdit()
        self.tg_ws_dc_ip.setMinimumHeight(76)
        self.tg_ws_buf_kb = self._spin(4, 8192)
        self.tg_ws_pool_size = self._spin(0, 64)
        self.tg_ws_cfproxy_enabled = ToggleSwitch("Резервный маршрут через Cloudflare")
        self.tg_ws_cfproxy_priority = ToggleSwitch("Сначала пробовать Cloudflare")
        self.tg_ws_cfproxy_worker_domain = QLineEdit()
        self.tg_ws_cfproxy_user_domain = QLineEdit()
        self.tg_ws_fake_tls_domain = QLineEdit()
        self.tg_ws_cfproxy_h2_media = ToggleSwitch("HTTP/2 для медиа через CF")
        self.tg_ws_disable_secure = ToggleSwitch("Без TLS для CF (небезопасно)")
        self.tg_ws_proxy_protocol = ToggleSwitch("PROXY protocol v1")
        self.tg_ws_host.setToolTip("Локальный адрес прокси.")
        self.tg_ws_port.setToolTip("Локальный порт прокси.")
        self.tg_ws_secret.setToolTip("32 hex символа MTProto secret. Если неверно, будет нормализован.")
        self.tg_ws_dc_ip.setToolTip("Список DC:IP, по одному на строку.")
        self.tg_ws_buf_kb.setToolTip("Размер socket buffer в KB.")
        self.tg_ws_pool_size.setToolTip("Размер пула WebSocket подключений на DC.")
        self.tg_ws_cfproxy_enabled.setToolTip("Включает Cloudflare WebSocket fallback.")
        self.tg_ws_cfproxy_priority.setToolTip("Пробовать Cloudflare fallback перед прямым TCP.")
        self.tg_ws_cfproxy_worker_domain.setToolTip("Домен своего Cloudflare Worker.")
        self.tg_ws_cfproxy_user_domain.setToolTip("Свой Cloudflare-proxied домен для fallback.")
        self.tg_ws_fake_tls_domain.setToolTip("Домен для Fake TLS ee-secret ссылки.")
        self.tg_ws_proxy_protocol.setToolTip("Принимать PROXY protocol v1 от nginx/haproxy.")
        self._enable_help_marker(
            self.tg_ws_secret,
            self.tg_ws_buf_kb,
            self.tg_ws_pool_size,
            self.tg_ws_cfproxy_worker_domain,
            self.tg_ws_cfproxy_user_domain,
            self.tg_ws_fake_tls_domain,
        )
        for label, widget in [
            ("Host", self.tg_ws_host),
            ("Port", self.tg_ws_port),
            ("Secret", self.tg_ws_secret),
        ]:
            form.addWidget(self._settings_kv_row(label, widget, wide=True))
        form.addWidget(self._label("DC -> IP", soft=True))
        form.addWidget(self.tg_ws_dc_ip)
        for label, widget in [
            ("Buffer, KB", self.tg_ws_buf_kb),
            ("WS pool size", self.tg_ws_pool_size),
        ]:
            form.addWidget(self._settings_kv_row(label, widget, wide=True))
        form.addWidget(self.tg_ws_cfproxy_enabled)
        form.addWidget(self.tg_ws_cfproxy_priority)
        form.addWidget(self._form_row_widget("Домен Worker", self.tg_ws_cfproxy_worker_domain))
        form.addWidget(self._form_row_widget("Домен CF", self.tg_ws_cfproxy_user_domain))
        form.addWidget(self._form_row_widget("Fake TLS domain", self.tg_ws_fake_tls_domain))
        form.addWidget(self.tg_ws_cfproxy_h2_media)
        form.addWidget(self.tg_ws_disable_secure)
        self.tg_ws_disable_secure.toggled.connect(self.tg_ws_cfproxy_h2_media.setDisabled)
        for text, handler in (("Проверить CF", self.test_cfproxy_domains), ("Проверить Worker", self.test_cfworker_domains)):
            test = self._button(text, soft=True)
            test.clicked.connect(handler)
            form.addWidget(test)
        form.addWidget(self.tg_ws_proxy_protocol)
        layout.addWidget(card)
        layout.addStretch(1)
        return page

    def _settings_sources(self) -> QWidget:
        page, layout = self._settings_page()
        card = self._card("settingsGroup")
        form = QVBoxLayout(card)
        form.setContentsMargins(12, 10, 12, 10)
        form.addWidget(self._label("Web-источники", size=16, bold=True))
        form.addWidget(self._label("Списки MTProto proxy, которые проверяются при обновлении.", size=11, soft=True))
        self.source_checks: dict[str, QCheckBox] = {}
        source_editor, self.source_list, self.source_input = self._list_editor(
            placeholder="https://example.com/proxy-list",
            min_height=170,
            validate=self._validate_web_source_input,
        )
        form.addWidget(source_editor)
        layout.addWidget(card)

        probe = self._card()
        p = QVBoxLayout(probe)
        p.setContentsMargins(16, 16, 16, 16)
        p.setSpacing(10)
        p.addWidget(self._label("Параметры проверки", size=16, bold=True))
        p.addWidget(self._label("Настройки сетевой проверки proxy.", size=11, soft=True))
        # Дедупликация между запусками (dead-cache): недавно отклонённые
        # proxy не проверяются повторно до истечения TTL.
        self.dead_cache_enabled = ToggleSwitch("Кэш недоступных прокси")
        self.dead_cache_enabled.setToolTip(
            "Proxy, отклонённые при предыдущих обновлениях, пропускаются "
            "при проверке, пока не истечёт TTL кэша. Экономит время: массив "
            "не гоняется через сеть повторно. Отключите, чтобы проверять всё заново."
        )
        dead_cache_row = QHBoxLayout()
        dead_cache_row.addWidget(self.dead_cache_enabled, 1)
        dead_cache_row.addWidget(self._help_marker(self.dead_cache_enabled.toolTip()))
        p.addLayout(dead_cache_row)
        self.advanced_probe_enabled = ToggleSwitch("Показать параметры проверки")
        self.advanced_probe_enabled.toggled.connect(self._update_advanced_probe_ui)
        p.addWidget(self.advanced_probe_enabled)
        self.advanced_probe_panel = QWidget()
        self.advanced_probe_panel.setObjectName("transparentPanel")
        advanced_layout = QVBoxLayout(self.advanced_probe_panel)
        advanced_layout.setContentsMargins(0, 0, 0, 0)
        advanced_layout.setSpacing(8)
        self.duration = self._spin(3, 120)
        self.timeout = self._spin(2, 60)
        self.workers = self._spin(1, 200)
        self.max_latency = self._spin(50, 10000)
        self.live_probe_top_n = self._spin(1, 200)
        self.dead_cache_ttl = self._spin(1, 168)
        self.media_timeout = self._spin(2, 60)
        self.media_min_kbps = self._spin(0, 4096)
        self.source_list.setToolTip("Web-источники, из которых собираются MTProto proxy. Источник mtproxytg mirrors проверяет зеркала mtproxytg2..10 и останавливается на первом рабочем.")
        self.duration.setToolTip("Длительность проверки proxy в секундах.")
        self.timeout.setToolTip("Таймаут сетевого подключения при проверке.")
        self.workers.setToolTip("Количество параллельных проверок прокси. По умолчанию 32 (как в SubGenerator).")
        self.max_latency.setToolTip("Максимальная допустимая latency для accepted proxy.")
        self.live_probe_top_n.setToolTip("Сколько лучших proxy быстро перепроверять вручную.")
        self.dead_cache_ttl.setToolTip(
            "Сколько часов отклонённый proxy держится в кэше мёртвых "
            "и не проверяется повторно (по умолчанию 24 ч)."
        )
        self.media_timeout.setToolTip(
            "Бюджет медиа-проверки в секундах: за это время прокси должен "
            "скачать ~700 КБ языкового пакета через MTProto (без логина). "
            "Не успел — считается медленным для загрузки медиа."
        )
        self.media_min_kbps.setToolTip(
            "Минимальная скорость загрузки контента (КБ/с), при которой "
            "прокси считается пригодным для медиа. По умолчанию 128 КБ/с."
        )
        self._enable_help_marker(self.duration, self.timeout, self.workers, self.max_latency, self.live_probe_top_n, self.dead_cache_ttl, self.media_timeout, self.media_min_kbps)
        for label, widget in [
            ("Длительность, сек", self.duration),
            ("Timeout, сек", self.timeout),
            ("Параллельность", self.workers),
            ("Макс. latency, ms", self.max_latency),
            ("Быстрая проверка top N", self.live_probe_top_n),
            ("TTL кэша мёртвых, ч", self.dead_cache_ttl),
            ("Бюджет медиа-проверки, сек", self.media_timeout),
            ("Мин. скорость медиа, КБ/с", self.media_min_kbps),
        ]:
            advanced_layout.addWidget(self._form_row_widget(label, widget))
        # Проверки через DC Telegram (система SubGenerator) и медиа-проверка.
        self.dc_check_enabled = ToggleSwitch("Проверять дата-центры Telegram")
        self.dc_check_enabled.setToolTip(
            "Каждый прокси проверяется через дата-центры Telegram: tcp-ping "
            "(req_pq_multi) до 5 DC + транспортный обмен req_pq -> resPQ. "
            "Обязательно для ee/FakeTLS-прокси — их проверяет встроенный туннель "
            "(telethon ee не поддерживает). Отключение сильно снижает качество отбора."
        )
        dc_row = QHBoxLayout()
        dc_row.addWidget(self.dc_check_enabled, 1)
        dc_row.addWidget(self._help_marker(self.dc_check_enabled.toolTip()))
        advanced_layout.addLayout(dc_row)
        self.media_check_enabled = ToggleSwitch("Проверять медиа (~700 КБ)")
        self.media_check_enabled.setToolTip(
            "Замер реальной скорости загрузки контента: прокси скачивает "
            "языковой пакет Telegram через MTProto без логина. Прокси, не "
            "успевающие за бюджет или медленнее порога, отбрасываются (slow_media)."
        )
        media_row = QHBoxLayout()
        media_row.addWidget(self.media_check_enabled, 1)
        media_row.addWidget(self._help_marker(self.media_check_enabled.toolTip()))
        advanced_layout.addLayout(media_row)
        self.socks5_probe_enabled = ToggleSwitch("Проверять SOCKS5 через Telegram")
        self.socks5_probe_enabled.setToolTip(
            "SOCKS5-ссылки (cyb-portal и другие) проверяются через DC Telegram "
            "+ загрузка 4 МБ в api.telegram.org. В socks5_list.txt попадают "
            "только рабочие, все найденные — в socks5_all_list.txt."
        )
        socks5_row = QHBoxLayout()
        socks5_row.addWidget(self.socks5_probe_enabled, 1)
        socks5_row.addWidget(self._help_marker(self.socks5_probe_enabled.toolTip()))
        advanced_layout.addLayout(socks5_row)
        p.addWidget(self.advanced_probe_panel)
        layout.addWidget(probe)
        layout.addStretch(1)
        self._update_advanced_probe_ui()
        return page

    def _settings_pool(self) -> QWidget:
        page, layout = self._page()
        self.pool_list = QListWidget()
        self.pool_list.setObjectName("cardList")
        self.pool_list.setSpacing(8)
        self.pool_list.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.pool_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        layout.addWidget(self.pool_list)
        row = QHBoxLayout()
        copy = self._button("Скопировать proxy_list", soft=True)
        copy.clicked.connect(self.copy_pool_to_clipboard)
        probe = self._button("Быстрая проверка", accent=True)
        probe.clicked.connect(self.quick_probe)
        row.addWidget(copy)
        row.addWidget(probe)
        layout.addLayout(row)
        return page

    def _settings_logs(self) -> QWidget:
        page, layout = self._page()
        self.logs = QPlainTextEdit()
        self.logs.setReadOnly(True)
        self.logs.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.logs.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        layout.addWidget(self.logs)
        copy = self._button("Копировать лог", soft=True)
        copy.clicked.connect(lambda: QApplication.clipboard().setText("\n".join(self.log_lines)))
        layout.addWidget(copy)
        return page

    def _settings_about(self) -> QWidget:
        page, layout = self._page()
        layout.addWidget(
            self._about_card(
                f"{APP_NAME} · v{APP_PUBLIC_VERSION}",
                "Собирает и проверяет proxy, переключает upstream и держит локальное подключение для Telegram.",
                None,
                None,
            )
        )
        layout.addWidget(
            self._about_card(
                "Оригинальный проект Flowseal",
                "Источник логики TG WebSocket MTProto proxy.",
                "Открыть GitHub Flowseal",
                "https://github.com/Flowseal/tg-ws-proxy",
            )
        )
        layout.addWidget(
            self._about_card(
                "Репозиторий MTProxy AutoSwitch",
                "Исходный код, релизы и история изменений.",
                "Открыть репозиторий",
                "https://github.com/pengvench/MTProxyAutoSwitch",
            )
        )
        layout.addStretch(1)
        return page

    def _about_card(self, title: str, body: str, button_text: str | None, url: str | None) -> QFrame:
        card = self._card("aboutCard")
        form = QVBoxLayout(card)
        form.setContentsMargins(16, 14, 16, 14)
        form.setSpacing(8)
        form.addWidget(self._label(title, size=15, bold=True))
        if body:
            form.addWidget(self._label(body, soft=True))
        if button_text and url:
            form.addWidget(LinkButton(button_text, url))
        return card

    def _build_proxies_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        top = QHBoxLayout()
        back = self._button("←")
        back.setToolTip("Назад")
        back.setMinimumWidth(44)
        back.setMaximumWidth(44)
        back.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        back.clicked.connect(lambda: self.stack.setCurrentWidget(self.main_page))
        top.addWidget(back)
        top.addStretch(1)
        layout.addLayout(top)
        layout.addWidget(self._label("Прокси", size=24, bold=True))
        self.proxy_mode_text = self._label("Режим: Auto balance", soft=True)
        layout.addWidget(self.proxy_mode_text)
        self.proxy_actions_widget = QWidget()
        actions = QGridLayout(self.proxy_actions_widget)
        actions.setContentsMargins(0, 0, 0, 0)
        actions.setSpacing(8)
        quick = self._button("Сортировать", soft=True)
        quick.clicked.connect(self.sort_proxy_pool)
        import_btn = self._button("Импорт", soft=True)
        import_btn.clicked.connect(self.import_proxy_clipboard)
        delete_btn = self._button("Удалить", soft=True)
        delete_btn.clicked.connect(self.delete_unavailable_proxies)
        stress_btn = self._button("Стресс-тест", accent=True)
        stress_btn.clicked.connect(self.stress_test_proxies)
        actions.addWidget(quick, 0, 0)
        actions.addWidget(import_btn, 0, 1)
        actions.addWidget(delete_btn, 1, 0)
        actions.addWidget(stress_btn, 1, 1)
        actions.setColumnStretch(0, 1)
        actions.setColumnStretch(1, 1)
        self.proxy_quick_button = quick
        self.proxy_import_button = import_btn
        self.proxy_delete_button = delete_btn
        self.proxy_stress_button = stress_btn
        layout.addWidget(self.proxy_actions_widget)
        self.proxy_balancer_widget = QWidget()
        balancer_row = QHBoxLayout(self.proxy_balancer_widget)
        balancer_row.setContentsMargins(0, 0, 0, 0)
        balancer_row.addWidget(self._label("Balancer", soft=True))
        self.proxy_strategy_combo = self._combo([BALANCER_LABELS[key] for key in sorted(BALANCER_STRATEGIES)])
        self.proxy_strategy_combo.currentTextChanged.connect(self.change_strategy_from_proxy_page)
        help_btn = self._button("?", soft=True)
        help_btn.setFixedWidth(42)
        help_btn.clicked.connect(lambda: self.show_info("Стратегии Balancer", BALANCER_HELP))
        balancer_row.addWidget(self.proxy_strategy_combo, 1)
        balancer_row.addWidget(help_btn)
        layout.addWidget(self.proxy_balancer_widget)
        self.proxy_count_text = self._label("В пуле 0 рабочих proxy", soft=True)
        layout.addWidget(self.proxy_count_text)
        self.proxy_list = QListWidget()
        self.proxy_list.setObjectName("cardList")
        self.proxy_list.setSpacing(8)
        self.proxy_list.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.proxy_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.proxy_list.itemClicked.connect(self.proxy_item_clicked)
        layout.addWidget(self.proxy_list, 1)
        self.proxy_footer = self._label("Текущий режим: Auto balance", size=11, soft=True)
        layout.addWidget(self.proxy_footer)
        return page

    def _combo(self, values: list[str]) -> QComboBox:
        combo = QComboBox()
        combo.addItems(values)
        return combo

    def _spin(self, minimum: int, maximum: int) -> QuietSpinBox:
        spin = QuietSpinBox()
        spin.setRange(minimum, maximum)
        return spin

    def _enable_help_marker(self, *widgets: QWidget) -> None:
        for widget in widgets:
            widget.setProperty("showHelp", True)

    def _help_marker(self, text: str) -> QWidget:
        frame = ClickableFrame()
        frame.setToolTip(text)
        frame.setFixedWidth(18)
        frame.setFixedHeight(18)
        frame.setCursor(Qt.PointingHandCursor)
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        marker = self._label("?", size=11, soft=True)
        marker.setAlignment(Qt.AlignCenter)
        layout.addWidget(marker)
        frame.clicked.connect(lambda: self.show_info("Справка", text))
        return frame

    def _form_row(self, label: str, widget: QWidget) -> QHBoxLayout:
        row = QHBoxLayout()
        row.addWidget(self._label(label, soft=True), 0)
        tooltip = str(widget.toolTip() or "").strip()
        if tooltip and bool(widget.property("showHelp")):
            row.addWidget(self._help_marker(tooltip), 0)
        row.addWidget(widget, 1)
        return row

    def _form_row_widget(self, label: str, widget: QWidget) -> QWidget:
        holder = QWidget()
        holder.setObjectName("inlineRow")
        holder.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QHBoxLayout(holder)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(self._form_row(label, widget))
        return holder

    def _list_editor(
        self,
        *,
        placeholder: str,
        add_text: str = "+",
        remove_text: str = "-",
        min_height: int = 130,
        validate: Callable[[str], str | None] | None = None,
    ) -> tuple[QWidget, QListWidget, QLineEdit]:
        holder = QWidget()
        holder.setObjectName("transparentPanel")
        layout = QVBoxLayout(holder)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        list_widget = QListWidget()
        list_widget.setObjectName("cardList")
        list_widget.setMinimumHeight(min_height)
        list_widget.setAlternatingRowColors(False)
        list_widget.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        list_widget.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        layout.addWidget(list_widget)
        row = QHBoxLayout()
        input_field = QLineEdit()
        input_field.setPlaceholderText(placeholder)
        add_button = self._button(add_text, soft=True)
        remove_button = self._button(remove_text)
        add_button.setToolTip("Добавить введенную строку в список.")
        remove_button.setToolTip("Удалить выбранные строки из списка.")
        add_button.setFixedWidth(40)
        remove_button.setFixedWidth(40)
        row.addWidget(input_field, 1)
        row.addWidget(add_button)
        row.addWidget(remove_button)
        layout.addLayout(row)

        def add_current() -> None:
            value = input_field.text().strip()
            if not value:
                return
            if validate is not None:
                error = validate(value)
                if error:
                    # Мягкая подсветка ошибки вместо модального окна: рамка
                    # поля краснеет на полторы секунды, причина — в tooltip.
                    input_field.setToolTip(error)
                    input_field.setStyleSheet("border: 1px solid #e05252;")
                    QTimer.singleShot(1500, lambda: (input_field.setStyleSheet(""), input_field.setToolTip(placeholder)))
                    return
            values = self._list_values(list_widget)
            if value not in values:
                self._append_list_value(list_widget, value)
                self._settings_form_changed()
            input_field.clear()

        add_button.clicked.connect(add_current)
        input_field.returnPressed.connect(add_current)
        remove_button.clicked.connect(lambda: self._remove_selected_list_values(list_widget))
        return holder, list_widget, input_field

    @staticmethod
    def _validate_web_source_input(value: str) -> str | None:
        """Запрещает добавлять страницы t.me/s/ в web-источники.

        Веб-превью Telegram-каналов больше не парсятся (Telegram-источники
        удалены полностью) — такие страницы лишь грузят интерфейс и сеть.
        """
        if is_telegram_web_preview_source(value):
            return (
                "Страницы t.me/s/ (веб-превью Telegram-каналов) больше не парсятся. "
                "Добавьте обычный web-источник: сайт со списком прокси, "
                "GitHub-raw ссылку или cyb-portal.com/mtproxy."
            )
        return None

    def _update_advanced_probe_ui(self) -> None:
        if hasattr(self, "advanced_probe_panel"):
            self.advanced_probe_panel.setVisible(bool(self.advanced_probe_enabled.isChecked()))

    def _append_list_value(self, list_widget: QListWidget, value: str) -> None:
        item = QListWidgetItem(str(value))
        item.setData(Qt.UserRole, str(value))
        item.setSizeHint(QSize(1, 34))
        list_widget.addItem(item)

    def _set_list_values(self, list_widget: QListWidget, values: list[str]) -> None:
        list_widget.clear()
        seen: set[str] = set()
        for value in values:
            text = str(value or "").strip()
            if not text or text in seen:
                continue
            seen.add(text)
            self._append_list_value(list_widget, text)

    def _list_values(self, list_widget: QListWidget) -> list[str]:
        values: list[str] = []
        for index in range(list_widget.count()):
            value = str(list_widget.item(index).data(Qt.UserRole) or list_widget.item(index).text() or "").strip()
            if value:
                values.append(value)
        return values

    def _remove_selected_list_values(self, list_widget: QListWidget) -> None:
        rows = sorted((index.row() for index in list_widget.selectedIndexes()), reverse=True)
        if not rows:
            return
        for row in rows:
            list_widget.takeItem(row)
        self._settings_form_changed()

    def _proxy_card_widget(
        self,
        *,
        badge: str,
        title: str,
        subtitle: str,
        metric: str,
        selected: bool = False,
        active: bool = False,
        on_click: Callable[[], None] | None = None,
    ) -> ClickableFrame:
        card = ClickableFrame()
        card.setObjectName("proxyRow")
        card.setCursor(QCursor(Qt.PointingHandCursor))
        if on_click is not None:
            card.clicked.connect(on_click)
        theme = THEMES[getattr(self, "_theme_name", "light")]
        bg = theme["proxy_selected_bg"] if selected else theme["proxy_active_bg"] if active else theme["proxy_bg"]
        border = (
            theme["proxy_selected_border"]
            if selected
            else theme["proxy_active_border"] if active else theme["proxy_border"]
        )
        card.setStyleSheet(
            f"QFrame#proxyRow {{ background:{bg}; border:1px solid {border}; border-radius:18px; }}"
        )
        layout = QHBoxLayout(card)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(10)
        avatar = QLabel(badge[:2].upper())
        avatar.setAlignment(Qt.AlignCenter)
        avatar.setFixedSize(34, 34)
        avatar.setStyleSheet(
            f"background:{theme['proxy_selected_border']};color:#FFFFFF;"
            "border-radius:17px;font-weight:700;font-size:11px;"
            if selected or active
            else f"background:{theme['badge_bg']};color:{theme['badge_fg']};"
            "border-radius:17px;font-weight:700;font-size:11px;"
        )
        layout.addWidget(avatar)
        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        title_label = self._label(title, size=14, bold=True)
        title_label.setWordWrap(False)
        title_label.setToolTip(title)
        subtitle_label = self._label(subtitle, size=10, soft=True)
        subtitle_label.setWordWrap(False)
        subtitle_label.setToolTip(subtitle)
        text_col.addWidget(title_label)
        text_col.addWidget(subtitle_label)
        layout.addLayout(text_col, 1)
        metric_label = self._label(metric, size=13, bold=True, soft=False)
        metric_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        layout.addWidget(metric_label)
        return card

    def _add_card_item(self, list_widget: QListWidget, widget: QWidget, value: str = "") -> QListWidgetItem:
        item = QListWidgetItem()
        item.setData(Qt.UserRole, value)
        item.setSizeHint(QSize(1, max(62, widget.sizeHint().height() + 6)))
        list_widget.addItem(item)
        list_widget.setItemWidget(item, widget)
        return item

    def _build_tray(self) -> None:
        self.tray = QSystemTrayIcon(_asset_icon(), self)
        self.tray.setToolTip(APP_NAME)
        self.tray.activated.connect(self._tray_activated)
        self._create_tray_menu()
        self.tray.show()
        self._refresh_tray_menu(force=True)

    def _create_tray_menu(self) -> None:
        self.tray_actions.clear()
        self.tray_mode_actions.clear()
        menu = QMenu(self)
        show_action = QAction("Открыть", self)
        show_action.triggered.connect(self.show_from_tray)
        menu.addAction(show_action)
        self.tray_actions["show"] = show_action

        copy_action = QAction("Скопировать ссылку", self)
        copy_action.triggered.connect(self.copy_local_link)
        menu.addAction(copy_action)
        self.tray_actions["copy"] = copy_action

        connect_action = QAction("Подключиться", self)
        connect_action.triggered.connect(self.connect_local_proxy)
        menu.addAction(connect_action)
        self.tray_actions["connect"] = connect_action

        menu.addAction("Настройки", lambda: self._navigate("home"))
        menu.addAction("Открыть логи", lambda: self._navigate("logs"))
        menu.addAction("Проверить обновления", lambda: (self._navigate("general"), self.check_updates()))
        modes_menu = QMenu("Режим", self)
        for mode in ("mtproxy_picker", "xray_core", "tg_ws_proxy"):
            mode_action = QAction(MODE_LABELS.get(mode, mode), self)
            mode_action.setCheckable(True)
            mode_action.triggered.connect(
                lambda checked=False, selected=mode: self.change_active_mode(MODE_LABELS.get(selected, selected))
            )
            modes_menu.addAction(mode_action)
            self.tray_mode_actions[mode] = mode_action
        menu.addMenu(modes_menu)

        restart_action = QAction("Перезапустить текущий режим", self)
        restart_action.triggered.connect(self.restart_active_mode)
        menu.addAction(restart_action)
        self.tray_actions["restart"] = restart_action

        refresh_action = QAction("Обновить", self)
        refresh_action.triggered.connect(self._tray_refresh_action)
        menu.addAction(refresh_action)
        self.tray_actions["refresh"] = refresh_action

        quit_action = QAction("Выход", self)
        quit_action.triggered.connect(lambda: self.quit_application(force=True))
        menu.addAction(quit_action)
        self.tray_actions["quit"] = quit_action

        self.tray_menu = menu
        self.tray.setContextMenu(self.tray_menu)

    def _tray_refresh_action(self) -> None:
        if self.refresh_in_progress:
            self.cancel_refresh()
        else:
            self.start_refresh()

    def _refresh_tray_menu(self, *, force: bool = False) -> None:
        if self.tray_menu is None or not hasattr(self, "tray") or self.tray.contextMenu() is None:
            self._create_tray_menu()
        snapshot = self.runtime.snapshot()
        menu_state = (bool(snapshot.get("local_running")), bool(self.refresh_in_progress), str(self.runtime.config.active_mode))
        if not force and self._tray_menu_state == menu_state:
            return
        refresh_action = self.tray_actions.get("refresh")
        if refresh_action is not None:
            refresh_action.setText("Отменить обновление" if self.refresh_in_progress else "Обновить")
        for mode, action in self.tray_mode_actions.items():
            action.setChecked(self.runtime.config.active_mode == mode)
        self._tray_menu_state = menu_state

    def _ensure_tray_alive(self) -> None:
        if self._quitting:
            return
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        if not hasattr(self, "tray") or self.tray is None:
            self._build_tray()
            return
        if self.tray.contextMenu() is None:
            self._create_tray_menu()
        self.tray.setIcon(_asset_icon())
        self.tray.setToolTip(APP_NAME)
        self.tray.show()

    def _tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.DoubleClick, QSystemTrayIcon.Trigger):
            self.show_from_tray()

    def open_settings(self) -> None:
        if self.stack.currentWidget() != self.settings_page:
            self._refresh_settings_from_config()
        self._settings_ui_hydrated = True
        self.show_settings_page("home")
        self.stack.setCurrentWidget(self.settings_page)

    def show_settings_page(self, key: str) -> None:
        widget = self.settings_pages.get(key, self.settings_home)
        self.settings_stack.setCurrentWidget(widget)
        self.settings_back.setVisible(key != "home")
        self._sync_nav_for_page(key)
        self._sync_mode_page_marks()
        self._refresh_settings_badges()
        titles = {
            "telegram":"Telegram",
            "mode":"Режим работы",
            "xray": "sing-box",
            "tgws": "Локальный прокси",
            "home": "Настройки",
            "general": "Общие",
            "routing": "Маршрутизация",
            "sources": "Источники",
            "pool": "Пул",
            "logs": "Логи",
            "about": "О приложении",
        }
        self.settings_title.setText(titles.get(key, "Настройки"))
        self.settings_back.setText("←")
        self.settings_back.setToolTip("Назад")
        if key == "pool":
            self._refresh_pool_table()
        elif key == "logs":
            self._flush_logs()

    def settings_back_action(self) -> None:
        if self.settings_stack.currentWidget() is self.settings_home:
            self.stack.setCurrentWidget(self.main_page)
        else:
            self.show_settings_page("mode" if self.settings_stack.currentWidget() in (self.settings_pages["xray"],self.settings_pages["tgws"]) else "home")

    def open_proxy_picker(self) -> None:
        self._refresh_proxy_page()
        self.stack.setCurrentWidget(self.proxies_page)

    def open_mode_picker(self) -> None:
        if self._warn_runtime_busy():
            return

        def pick(label: str) -> None:
            self.change_active_mode(label)

        active_mode = str(getattr(self.runtime.config, "active_mode", "mtproxy_picker") or "mtproxy_picker")
        buttons: list[tuple[str, str, Callable[[bool], None] | None]] = []
        for key, label in MODE_LABELS.items():
            style = "accent" if key == active_mode else "soft"
            buttons.append((label, style, lambda _checked, lbl=label: pick(lbl)))

        self._show_in_app_dialog(
            "Выбор режима",
            "Выберите режим работы:",
            kind="info",
            buttons=buttons,
            vertical=True,
        )

    def recheck_pool(self) -> None:
        if self._warn_runtime_busy():
            return
        if self.runtime.config.active_mode != "mtproxy_picker":
            self.show_info("Перепроверить пул", "Быстрая проверка доступна только в режиме «Подбор прокси».")
            return
        if self.runtime.pool.count() <= 0:
            self.show_warning("Пул пуст", "Сначала выполните полное обновление, чтобы собрать базу прокси.")
            return
        self.quick_probe()

    def _refresh_settings_from_config(self) -> None:
        self._settings_refreshing = True
        cfg = self.runtime.config
        self.autostart_check.setChecked(is_autostart_enabled())
        self.start_minimized_check.setChecked(bool(cfg.start_minimized_to_tray))
        self.auto_start_local_check.setChecked(bool(cfg.auto_start_local))
        self.auto_update_check.setChecked(bool(cfg.auto_update_enabled))
        self.appearance_combo.setCurrentText(APPEARANCE_LABELS.get(cfg.appearance, "Авто"))
        self.close_combo.setCurrentText(CLOSE_LABELS.get(cfg.close_behavior, "Всегда спрашивать"))
        self.routing_mode_combo.blockSignals(True)
        self.routing_mode_combo.setCurrentText(MODE_LABELS.get(cfg.active_mode, MODE_LABELS["mtproxy_picker"]))
        self.routing_mode_combo.blockSignals(False)
        self.local_host.setText(str(cfg.local_host))
        self.local_port.setValue(int(cfg.local_port))
        self.local_secret.setText(str(cfg.local_secret))
        self.strategy_combo.setCurrentText(BALANCER_LABELS.get(cfg.balancer_strategy, "Sticky session"))
        self._set_list_values(self.source_list, [str(item) for item in (cfg.sources or [])])
        self.duration.setValue(int(round(float(cfg.duration or 35))))
        self.timeout.setValue(int(round(float(cfg.timeout or 8))))
        self.workers.setValue(int(cfg.workers or 32))
        self.max_latency.setValue(int(round(float(cfg.max_latency_ms or 300))))
        self.live_probe_top_n.setValue(int(cfg.live_probe_top_n or 12))
        self.dead_cache_enabled.setChecked(bool(getattr(cfg, "dead_cache_enabled", True)))
        self.dead_cache_ttl.setValue(int(round(float(getattr(cfg, "dead_cache_ttl_hours", 24.0) or 24.0))))
        self.dc_check_enabled.setChecked(bool(getattr(cfg, "dc_check_enabled", True)))
        self.media_check_enabled.setChecked(bool(getattr(cfg, "media_check_enabled", True)))
        self.media_timeout.setValue(int(round(float(getattr(cfg, "media_timeout", 10.0) or 10.0))))
        self.media_min_kbps.setValue(int(round(float(getattr(cfg, "media_min_kbps", 128.0) or 128.0))))
        self.socks5_probe_enabled.setChecked(bool(getattr(cfg, "socks5_probe_enabled", True)))
        self._set_list_values(self.xray_subscription_list, [str(item) for item in (cfg.xray_subscription_urls or [])])
        self.xray_socks_host.setText(str(cfg.xray_socks_host or "127.0.0.1"))
        self.xray_socks_port.setValue(int(cfg.xray_socks_port or 10808))
        self.xray_probe_workers.setValue(int(cfg.xray_probe_workers or 32))
        self.xray_probe_timeout.setValue(int(round(float(cfg.xray_probe_timeout_sec or 8))))
        self.xray_max_servers.setValue(int(cfg.xray_max_servers or 2000))
        self.xray_stress_limit.setValue(int(getattr(cfg, "xray_stress_limit", 40) if getattr(cfg, "xray_stress_limit", 40) is not None else 40))
        self.xray_binary_path.setText(str(cfg.xray_binary_path or ""))
        self.sing_box_binary_path.setText(str(cfg.sing_box_binary_path or ""))
        self.tg_ws_host.setText(str(cfg.tg_ws_host or "127.0.0.1"))
        self.tg_ws_port.setValue(int(cfg.tg_ws_port or 1443))
        self.tg_ws_secret.setText(str(cfg.tg_ws_secret))
        self.tg_ws_dc_ip.setPlainText("\n".join(str(item) for item in (cfg.tg_ws_dc_ip or [])))
        self.tg_ws_buf_kb.setValue(int(cfg.tg_ws_buf_kb or 256))
        self.tg_ws_pool_size.setValue(int(cfg.tg_ws_pool_size or 4))
        self.tg_ws_cfproxy_enabled.setChecked(bool(cfg.tg_ws_cfproxy_enabled))
        self.tg_ws_cfproxy_priority.setChecked(bool(cfg.tg_ws_cfproxy_priority))
        self.tg_ws_cfproxy_worker_domain.setText(str(cfg.tg_ws_cfproxy_worker_domain or ""))
        self.tg_ws_cfproxy_user_domain.setText(str(cfg.tg_ws_cfproxy_user_domain or ""))
        self.tg_ws_fake_tls_domain.setText(str(cfg.tg_ws_fake_tls_domain or ""))
        self.tg_ws_cfproxy_h2_media.setChecked(bool(cfg.tg_ws_cfproxy_h2_media))
        self.tg_ws_disable_secure.setChecked(bool(cfg.tg_ws_disable_secure))
        self.tg_ws_proxy_protocol.setChecked(bool(cfg.tg_ws_proxy_protocol))
        self.advanced_probe_enabled.setChecked(False)
        self._update_advanced_probe_ui()
        self.apply_appearance(cfg.appearance)
        self._settings_refreshing = False
        self._reset_settings_baseline()

    def _collect_config(self) -> AppConfig:
        payload = asdict(self.runtime.config)
        payload.update(
            {
                "autostart_enabled": bool(self.autostart_check.isChecked()),
                "start_minimized_to_tray": bool(self.start_minimized_check.isChecked()),
                "auto_start_local": True,
                "active_mode": self.runtime.config.active_mode,
                "auto_update_enabled": bool(self.auto_update_check.isChecked()),
                "appearance": APPEARANCE_BY_LABEL.get(self.appearance_combo.currentText(), "auto"),
                "close_behavior": CLOSE_BY_LABEL.get(self.close_combo.currentText(), "ask"),
                "local_host": self.local_host.text().strip() or "127.0.0.1",
                "local_port": int(self.local_port.value()),
                "local_secret": self.local_secret.text().strip() or self.runtime.config.local_secret,
                "balancer_strategy": BALANCER_BY_LABEL.get(self.strategy_combo.currentText(), "sticky_session"),
                "sources": self._list_values(self.source_list),
                "duration": float(self.duration.value()),
                "timeout": float(self.timeout.value()),
                "workers": int(self.workers.value()),
                "max_latency_ms": float(self.max_latency.value()),
                "live_probe_top_n": int(self.live_probe_top_n.value()),
                "dead_cache_enabled": bool(self.dead_cache_enabled.isChecked()),
                "dead_cache_ttl_hours": float(self.dead_cache_ttl.value()),
                "dc_check_enabled": bool(self.dc_check_enabled.isChecked()),
                "media_check_enabled": bool(self.media_check_enabled.isChecked()),
                "media_timeout": float(self.media_timeout.value()),
                "media_min_kbps": float(self.media_min_kbps.value()),
                "socks5_probe_enabled": bool(self.socks5_probe_enabled.isChecked()),
                "xray_subscription_urls": [
                    value.strip()
                    for value in self._list_values(self.xray_subscription_list)
                    if value.strip()
                ],
                "xray_socks_host": self.xray_socks_host.text().strip() or "127.0.0.1",
                "xray_socks_port": int(self.xray_socks_port.value()),
                "xray_probe_workers": int(self.xray_probe_workers.value()),
                "xray_probe_timeout_sec": float(self.xray_probe_timeout.value()),
                "xray_max_servers": int(self.xray_max_servers.value()),
                "xray_stress_limit": int(self.xray_stress_limit.value()),
                "xray_binary_path": "",
                "sing_box_binary_path": "",
                "tg_ws_host": self.tg_ws_host.text().strip() or "127.0.0.1",
                "tg_ws_port": int(self.tg_ws_port.value()),
                "tg_ws_secret": self.tg_ws_secret.text().strip() or self.runtime.config.tg_ws_secret,
                "tg_ws_dc_ip": [
                    line.strip()
                    for line in self.tg_ws_dc_ip.toPlainText().splitlines()
                    if line.strip()
                ],
                "tg_ws_buf_kb": int(self.tg_ws_buf_kb.value()),
                "tg_ws_pool_size": int(self.tg_ws_pool_size.value()),
                "tg_ws_cfproxy_enabled": bool(self.tg_ws_cfproxy_enabled.isChecked()),
                "tg_ws_cfproxy_priority": bool(self.tg_ws_cfproxy_priority.isChecked()),
                "tg_ws_cfproxy_worker_domain": self.tg_ws_cfproxy_worker_domain.text().strip(),
                "tg_ws_cfproxy_user_domain": self.tg_ws_cfproxy_user_domain.text().strip(),
                "tg_ws_fake_tls_domain": self.tg_ws_fake_tls_domain.text().strip(),
                "tg_ws_cfproxy_h2_media": self.tg_ws_cfproxy_h2_media.isChecked(),
                "tg_ws_disable_secure": self.tg_ws_disable_secure.isChecked(),
                "tg_ws_proxy_protocol": bool(self.tg_ws_proxy_protocol.isChecked()),
            }
        )
        return AppConfig(**payload)

    def save_settings(self) -> None:
        if self._warn_runtime_busy():
            return
        try:
            cfg = self._collect_config()
            if self._settings_baseline is not None and cfg == self._settings_baseline:
                self.stack.setCurrentWidget(self.main_page)
                return
            set_autostart_enabled(bool(cfg.autostart_enabled))
        except Exception as exc:
            self.show_error("Настройки не сохранены", str(exc))
            return
        self.run_task(
            "telegram_collect",
    "save_settings",
            lambda: self.runtime.apply_config(cfg),
            on_success=lambda _result: self._settings_saved(),
        )

    def _settings_saved(self) -> None:
        self._refresh_settings_from_config()
        self._refresh_snapshot()
        self.show_info("Настройки", "Параметры сохранены")

    def _apply_pending_settings(self) -> bool:
        if not self._settings_have_changes():
            return True
        try:
            cfg = self._collect_config()
            set_autostart_enabled(bool(cfg.autostart_enabled))
            self.runtime.apply_config(cfg)
            self._reset_settings_baseline()
            self._refresh_snapshot()
            return True
        except Exception as exc:
            self.show_error("Настройки не сохранены", str(exc))
            return False

    def run_task(
        self,
        name: str,
        func: Callable[[], Any],
        *,
        on_success: Callable[[Any], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        if self._quitting or self._runtime_shutdown_done:
            return
        tracked = name in RUNTIME_BUSY_TASKS
        if tracked and name in self.busy_task_names:
            self.show_warning("Операция уже выполняется", "Дождитесь завершения текущего действия.")
            return
        if tracked:
            self.busy_task_names.add(name)
            self.progress.setVisible(True)
            self.progress.setValue(80)
            self.progress_text.setText(_runtime_task_status(name))
            self._update_busy_controls()
        token = f"{name}:{time.monotonic_ns()}"
        self.task_callbacks[token] = (on_success, on_error)

        def worker() -> None:
            try:
                result = func()
                if not self._quitting:
                    self.bridge.task_done.emit(token, result)
            except Exception as exc:
                if not self._quitting:
                    self.bridge.task_failed.emit(token, str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _export_xray_subscription(self) -> None:
        default_name = f"mtproxy_export_{time.strftime('%Y%m%d_%H%M%S')}.txt"
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            "Экспорт текущего списка конфигов в подписку",
            str(Path.home() / "Downloads" / default_name),
            "Subscription (*.txt);;All files (*)",
        )
        if not path_str:
            return
        target = Path(path_str)
        if target.suffix.lower() not in (".txt", ".sub", ".list"):
            target = target.with_suffix(".txt")

        def _do_export() -> int:
            return self.runtime.export_xray_subscription(target)

        self.run_task(
            "xray_export",
            _do_export,
            on_success=lambda count: self.show_info(
                "Экспорт выполнен",
                f"Сохранено конфигов: {count}\nФайл: {target}",
            )
            if count
            else self.show_warning("Экспорт", "Нет конфигов для экспорта"),
            on_error=lambda msg: self.show_error("Ошибка экспорта", msg),
        )

    def _on_task_done(self, token: str, result: object) -> None:
        if self._quitting:
            return
        task_name = token.split(":", 1)[0]
        tracked = task_name in self.busy_task_names
        self.busy_task_names.discard(task_name)
        callbacks = self.task_callbacks.pop(token, (None, None))
        if callbacks[0] is not None:
            callbacks[0](result)
        if tracked and not self.refresh_in_progress:
            self.progress.setValue(1000)
            QTimer.singleShot(700, lambda: self.progress.setVisible(False) if not self._runtime_busy() else None)
        self._update_busy_controls()
        self._refresh_snapshot()

    def _on_task_failed(self, token: str, error: str) -> None:
        if self._quitting:
            return
        task_name = token.split(":", 1)[0]
        tracked = task_name in self.busy_task_names
        self.busy_task_names.discard(task_name)
        callbacks = self.task_callbacks.pop(token, (None, None))
        if callbacks[1] is not None:
            callbacks[1](error)
        else:
            self.show_error("Ошибка", error)
        if tracked and not self.refresh_in_progress:
            self.progress.setValue(0)
            QTimer.singleShot(700, lambda: self.progress.setVisible(False) if not self._runtime_busy() else None)
        self._update_busy_controls()
        self._refresh_snapshot()

    def _runtime_busy(self) -> bool:
        return bool(self.refresh_in_progress or self.busy_task_names or self._update_prep_running)

    def _warn_runtime_busy(self) -> bool:
        if not self._runtime_busy():
            return False
        self.show_warning("Приложение занято", "Сейчас выполняется обновление или переключение режима. Дождитесь завершения или отмените обновление.")
        return True

    def _update_busy_controls(self) -> None:
        busy = self._runtime_busy()
        for widget_name in (
            "primary_button",
            "mode_combo",
            "routing_mode_combo",
            "restart_mode_button",
            "strategy_combo",
            "proxy_quick_button",
            "proxy_import_button",
            "proxy_delete_button",
            "proxy_stress_button",
            "profile_card",
            "choose_proxy_button",
        ):
            widget = getattr(self, widget_name, None)
            if widget is not None:
                widget.setEnabled(not busy)
        if hasattr(self, "refresh_button"):
            self.refresh_button.setEnabled(True)
            is_local = getattr(self.runtime.config, "active_mode", None) == "tg_ws_proxy"
            if busy or is_local:
                self.refresh_button.setMenu(None)
            elif hasattr(self, "refresh_menu"):
                self.refresh_button.setMenu(self.refresh_menu)
        if hasattr(self, "copy_button"):
            self.copy_button.setEnabled(True)
        if hasattr(self, "connect_button"):
            self.connect_button.setEnabled(True)

    def primary_action(self) -> None:
        if self._warn_runtime_busy():
            return
        if self.runtime.snapshot().get("local_running"):
            self.stop_local_proxy()
        else:
            self.start_local_proxy()

    def change_active_mode(self, label: str) -> None:
        if self._warn_runtime_busy():
            self._refresh_snapshot()
            return
        mode = MODE_BY_LABEL.get(label, "mtproxy_picker")
        if mode == self.runtime.config.active_mode:
            return
        self.run_task(
            "change_mode",
            lambda: self.runtime.set_active_mode(mode),
            on_error=lambda error: self.show_error("Режим не запущен", error),
        )

    def restart_active_mode(self) -> None:
        if self._warn_runtime_busy():
            return
        self.run_task(
            "restart_mode",
            self.runtime.restart_active_mode,
            on_error=lambda error: self.show_error("Режим не перезапущен", error),
        )

    def start_local_proxy(self) -> None:
        if self._warn_runtime_busy():
            return
        self.run_task(
            "start_local",
            self.runtime.start_active_mode,
            on_error=lambda error: self.show_error("Запуск не выполнен", error),
        )

    def stop_local_proxy(self) -> None:
        if self._warn_runtime_busy():
            return
        self.run_task("stop_local", self.runtime.stop_active_mode)

    def refresh_button_clicked(self, checked: bool = False) -> None:
        """Кнопка «Обновить»: в режиме локального прокси перезапускает сервис, иначе — обновление."""
        if getattr(self.runtime.config, "active_mode", None) == "tg_ws_proxy":
            self.restart_active_mode()
            return
        self.start_refresh(checked)

    def start_refresh(self, checked: bool = False, *, manual: bool = True, fast: bool = False) -> None:
        if self.refresh_in_progress:
            self.cancel_refresh()
            return
        if self.busy_task_names:
            self.show_warning("Приложение занято", "Дождитесь завершения текущего действия перед обновлением.")
            return
        if not self._apply_pending_settings():
            return
        self.refresh_in_progress = True
        self.refresh_cancel_event = threading.Event()
        self.progress.setVisible(True)
        self.progress.setValue(20)
        self.progress_text.setText("Быстрое обновление списка proxy..." if fast else "Подготовка к обновлению списка")
        self.refresh_button.setText("Отмена")
        self._update_busy_controls()
        self._refresh_tray_menu()

        def worker() -> None:
            try:
                self.runtime.refresh_active_mode(cancel_event=self.refresh_cancel_event, manual=manual, fast=fast)
                if not self._quitting:
                    self.bridge.task_done.emit("refresh", True)
            except Exception as exc:
                if not self._quitting:
                    self.bridge.task_failed.emit("refresh", str(exc))

        self.task_callbacks["refresh"] = (lambda _result: self._refresh_finished(True), lambda error: self._refresh_failed(error))
        self._refresh_thread = threading.Thread(target=worker, daemon=True, name="gui-refresh")
        self._refresh_thread.start()

    def cancel_refresh(self) -> None:
        if self.refresh_in_progress:
            self.refresh_cancel_event.set()
            self.progress_text.setText("Обновление отменяется...")

    def _refresh_finished(self, _ok: bool) -> None:
        self.refresh_in_progress = False
        self.refresh_button.setText("Обновить")
        self.progress.setValue(1000)
        self._update_busy_controls()
        QTimer.singleShot(700, lambda: self.progress.setVisible(False) if not self.refresh_in_progress else None)
        self._refresh_tray_menu()
        self._refresh_snapshot()
        stats = getattr(self.runtime, "last_refresh_stats", None) or {}
        if stats.get("fast") and not stats.get("working") and not stats.get("kept_previous"):
            QTimer.singleShot(
                900,
                lambda: self.show_warning(
                    "Не найдены рабочие прокси",
                    "Быстрое обновление не нашло рабочих прокси в источниках и кеше. "
                    "Выполните «Полное обновление» с длительной проверкой или проверьте источники.",
                ),
            )

    def _refresh_failed(self, error: str) -> None:
        self.refresh_in_progress = False
        self.refresh_button.setText("Обновить")
        self._update_busy_controls()
        if "cancel" in error.lower() or "refresh_cancelled" in error:
            self.progress_text.setText("Обновление отменено")
        else:
            self.progress_text.setText(f"Ошибка обновления: {error}")
            self.show_error("Обновление не выполнено", error)
        QTimer.singleShot(700, lambda: self.progress.setVisible(False) if not self.refresh_in_progress else None)
        self._refresh_tray_menu()
        self._refresh_snapshot()

    def _auto_refresh_initial(self) -> None:
        snapshot = self.runtime.snapshot()
        if self.runtime.config.active_mode != "mtproxy_picker":
            # AppRuntime already starts this mode asynchronously.
            return
        if int(snapshot.get("working_count") or 0) <= 0 and not self.refresh_in_progress:
            self.start_refresh(manual=False)
        elif snapshot.get("pool_rows") and not snapshot.get("local_running"):
            self.start_local_proxy()

    def _check_daily_full_refresh_due(self) -> None:
        """Суточный сбор базы прокси (полная проверка раз в сутки).

        Цепочка QTimer.singleShot: в headless-тестах singleShot отключён,
        поэтому фоновая сеть в тестах не запускается.
        """
        if self._runtime_shutdown_done:
            return
        try:
            due_sec = self.runtime.daily_full_refresh_due_seconds()
        except Exception:
            due_sec = None
        if due_sec is not None and due_sec <= 0 and not self.refresh_in_progress and not self.busy_task_names:
            self._runtime_log("[daily] база прокси старше суток — запуск полного сбора")
            self.start_refresh(manual=False)
        QTimer.singleShot(30 * 60_000, self._check_daily_full_refresh_due)

    def _refresh_snapshot(self) -> None:
        snapshot = self.runtime.snapshot()
        self.last_snapshot = snapshot
        mode = str(snapshot.get("active_mode") or self.runtime.config.active_mode or "mtproxy_picker")
        rows = list(snapshot.get("pool_rows") or [])
        # Главный экран: счётчик «Рабочих» и лучший пинг считаем только по полностью
        # проверенным рабочим (fully_checked), а не по всему пулу (working + rejected).
        if mode == "xray_core":
            rows = [row for row in rows if row.get("fully_checked")]
        running = bool(snapshot.get("local_running"))
        if hasattr(self, "mode_combo"):
            self.mode_combo.blockSignals(True)
            self.mode_combo.setCurrentText(MODE_LABELS.get(mode, MODE_LABELS["mtproxy_picker"]))
            self.mode_combo.blockSignals(False)
        if hasattr(self, "routing_mode_combo"):
            self.routing_mode_combo.blockSignals(True)
            self.routing_mode_combo.setCurrentText(MODE_LABELS.get(mode, MODE_LABELS["mtproxy_picker"]))
            self.routing_mode_combo.blockSignals(False)
        self._local_running = running
        self.modes[mode].setChecked(True)
        self.refresh_pool_action.setVisible(mode == "mtproxy_picker")
        self.profile_subtitle.setText("●  Активен" if running else "○  Остановлен")
        self.primary_button.setAccessibleName("Остановить" if running else "Запустить")
        self.primary_button.setProperty("started", "true" if running else "false")
        self.primary_button.set_state(running)
        self._apply_primary_style()
        self._sync_mode_page_marks()
        self._refresh_settings_badges()
        local_endpoint = str(snapshot.get("endpoint") or f"{self.runtime.config.local_host}:{self.runtime.config.local_port}")
        self.local_address.setText(local_endpoint)
        local = mode == "tg_ws_proxy"
        self.pool_caption.setText("Связей" if local else "В пуле")
        self.pool_value.setText(str(snapshot.get("connections_active", 0) if local else len(rows)))
        self.choose_proxy_button.setVisible(not local)
        self.active_card.setEnabled(not local and not self._runtime_busy())
        manual = snapshot.get("manual_upstream_url")
        target = manual or snapshot.get("best_proxy")
        best_row = snapshot.get("active_node") or next((r for r in rows if target and r.get("url") == target), rows[0] if rows else {})
        self.route_caption.setText("Локальный прокси" if local else ("Выбран вручную" if manual else "Автовыбор"))
        title = "Telegram WebSocket" if local else (str(best_row.get("host") or "Выбор сервера") if rows or best_row else "Нет доступных серверов")
        self._upstream = best_row.get("url") or manual or ""
        self.active_proxy.setToolTip(title + (" · ПКМ для копирования ссылки" if self._upstream else ""))
        self.active_proxy.setText(self.active_proxy.fontMetrics().elidedText(title, Qt.ElideMiddle, max(145, self.stack.width()-155)))
        if mode == "tg_ws_proxy":
            ping_ms = snapshot.get("ping_ms")
            self.ping_value.setText(_format_latency(ping_ms))
        else:
            latency = best_row.get("live_latency_ms") or best_row.get("dc_latency_ms") or best_row.get("latency_ms") or best_row.get("base_latency_ms") or best_row.get("connect_latency_ms")
            latency_text = _format_latency(latency)
            self.ping_value.setText(latency_text)

        upload = download = None
        if local:
            now = time.monotonic()
            sent = int(snapshot.get("bytes_up") or 0)
            received = int(snapshot.get("bytes_down") or 0)
            previous = self._last_tgws_speed_sample
            if previous and now - previous[0] < 0.7:
                return_rates = False
            else:
                return_rates = True
                if previous:
                    seconds = now - previous[0]
                    upload = (sent - previous[1]) / seconds / 1024
                    download = (received - previous[2]) / seconds / 1024
                self._last_tgws_speed_sample = (now, sent, received)
        else:
            self._last_tgws_speed_sample = None
            return_rates = True
            if mode == "xray_core":
                download = snapshot.get("active_download_kbps") or best_row.get("download_kbps")
                upload = best_row.get("upload_kbps")
            else:
                download = best_row.get("live_media_download_kbps")
                upload = best_row.get("live_media_upload_kbps")
        if return_rates:
            self.speed_value.setText(_format_rate(download).replace("n/a", "—"))
            self.upload_value.setText(_format_rate(upload).replace("n/a", "—"))
        if self.ping_value.text() == "n/a":
            self.ping_value.setText("—")
        if not self.refresh_in_progress and not self.busy_task_names and not snapshot.get("background_refreshing"):
            if mode == "xray_core":
                reason_tail = _format_reason_counts(snapshot.get("reason_counts"))
                if not snapshot.get("xray_binary_found", True):
                    reason_tail = "xray binary not found"
                elif not snapshot.get("sing_box_binary_found", True):
                    reason_tail = "sing-box binary not found"
                self.progress_text.setText(
                    f"sing-box: {snapshot.get('working_count', 0)} рабочих из {snapshot.get('ping_candidate_count', 0)} пропингованных"
                    if snapshot.get("last_refresh_finished_at")
                    else str(snapshot.get("status_text") or "Готов к обновлению подписок")
                )
                if snapshot.get("last_refresh_finished_at") and int(snapshot.get("working_count") or 0) <= 0 and reason_tail:
                    self.progress_text.setText(f"{self.progress_text.text()} ({reason_tail})")
            elif mode == "tg_ws_proxy":
                self.progress_text.setText(str(snapshot.get("status_text") or "Локальный прокси готов"))
            elif snapshot.get("background_refreshing"):
                self.progress_text.setText("Обновление списка proxy...")
            else:
                refresh_stats = dict(snapshot.get("last_refresh_stats") or {})
                self.progress_text.setText(
                    _format_mtproxy_refresh_message(
                        working=int(snapshot.get("working_count") or len(rows)),
                        unique=int(snapshot.get("unique_count") or 0),
                        fresh_working=int(refresh_stats.get("fresh_working") or snapshot.get("working_count") or 0),
                        kept_previous=bool(refresh_stats.get("kept_previous")),
                        pool_count=len(rows),
                        basic_working=int(refresh_stats.get("basic_working") or 0),
                        media_filtered=int(refresh_stats.get("media_filtered") or 0),
                        dead_cache_skipped=int(refresh_stats.get("dead_cache_skipped") or 0),
                    )
                    if snapshot.get("last_refresh_finished_at")
                    else ("Локальный прокси запущен" if running else "Нажмите «Пуск», чтобы начать")
                )
        if not self._runtime_busy() and any(info[2] for info in self.service_controls.values()):
            self.progress_text.setText("Есть предложения для hosts · Настройки → Общие")
        self.progress_text.setToolTip(self.progress_text.text())
        self._refresh_proxy_page(only_if_visible=True)
        if hasattr(self, "pool_list") and self.stack.currentWidget() is self.settings_page and self.settings_stack.currentWidget() is self.settings_pages.get("pool"):
            self._refresh_pool_table()
        self._update_busy_controls()
        self._refresh_tray_menu()

    def _handle_runtime_event(self, event_name: str, payload: object) -> None:
        if not hasattr(self, "tray"):
            return
        payload = dict(payload or {})
        now = time.monotonic()
        if event_name == "quick_probe_finished" and payload.get("preserved"):
            self.show_warning("Пул сохранён", "Большинство прокси не ответили. Проверьте сеть и повторите проверку.")
            return
        if event_name == "phase":
            self.progress.setVisible(True)
            self._last_progress_ui_at = now
            phase = payload.get("phase")
            if phase == "scraping":
                total = int(payload.get("total_sources") or 0)
                self.progress.setValue(40)
                self.progress_text.setText(f"Сбор сайтов: 0/{total}")
            elif phase == "probing":
                total = int(payload.get("total_proxies") or 0)
                self.progress.setValue(380)
                self.progress_text.setText(f"Проверка прокси: 0/{total}")
        elif event_name == "source_started":
            total = max(1, int(payload.get("total") or 1))
            index = max(1, int(payload.get("index") or 1))
            if now - self._last_progress_ui_at < 0.25 and index < total:
                return
            self._last_progress_ui_at = now
            self.progress.setVisible(True)
            self.progress.setValue(int(40 + ((index - 1) / total) * 300))
            self.progress_text.setText(f"Сбор сайтов: {index}/{total}")
        elif event_name == "probe_result":
            total = max(1, int(payload.get("total") or 1))
            completed = max(0, int(payload.get("completed") or 0))
            if now - self._last_progress_ui_at < 0.12 and completed < total:
                return
            self._last_progress_ui_at = now
            self.progress.setVisible(True)
            self.progress.setValue(int(380 + (completed / total) * 480))
            self.progress_text.setText(f"Проверка прокси: {completed}/{total}")
        elif event_name == "runtime_refresh_waiting":
            self.progress_text.setText("Ждем окончания пользовательской media-сессии Telegram")
        elif event_name == "runtime_refresh_complete":
            self.progress.setVisible(True)
            self.progress.setValue(1000)
            payload_dict = dict(payload or {})
            self.progress_text.setText(
                _format_mtproxy_refresh_message(
                    working=int(payload_dict.get("working") or 0),
                    unique=int(payload_dict.get("unique") or 0),
                    fresh_working=int(payload_dict.get("fresh_working") or payload_dict.get("working") or 0),
                    kept_previous=bool(payload_dict.get("kept_previous")),
                    basic_working=int(payload_dict.get("basic_working") or 0),
                    media_filtered=int(payload_dict.get("media_filtered") or 0),
                    dead_cache_skipped=int(payload_dict.get("dead_cache_skipped") or 0),
                )
            )
        elif event_name == "xray_probe_progress":
            total = max(1, int(payload.get("total") or 1))
            index = max(0, int(payload.get("index") or 0))
            if now - self._last_progress_ui_at < 0.25 and index < total:
                return
            self._last_progress_ui_at = now
            self.progress.setVisible(True)
            self.progress.setValue(int(120 + (index / total) * 820))
            phase = str(payload.get("phase") or "")
            if phase == "tcp":
                # TCP/UDP-ping предфильтр (система SubGenerator): быстрая
                # проверка портов без поднятия core-процессов.
                self.progress_text.setText(f"sing-box: TCP-проверка портов {index}/{total}")
            elif phase == "stress":
                self.progress_text.setText(f"sing-box: стресс-тест серверов {index}/{total}")
            else:
                self.progress_text.setText(f"sing-box: проверка серверов {index}/{total}")
            if now - self._last_proxy_page_refresh_at >= 2.0:
                self._last_proxy_page_refresh_at = now
                self._refresh_proxy_page(only_if_visible=True)
        elif event_name == "xray_background_refresh_started":
            self.progress.setVisible(True)
            self.progress.setValue(80)
            threshold = int(float(payload.get("threshold_ms") or 200))
            reason = str(payload.get("reason") or "")
            if reason == "health_failed":
                self.progress_text.setText("sing-box: активный туннель не отвечает, полное обновление в фоне")
            elif reason.startswith("latency_"):
                latency = _format_latency(payload.get("latency_ms")) if payload.get("latency_ms") is not None else f"> {threshold} ms"
                held_for = int(float(payload.get("held_for_sec") or 0))
                self.progress_text.setText(f"sing-box: пинг {latency} держится {held_for} сек, полное обновление в фоне")
            elif reason == "no_cached_nodes":
                self.progress_text.setText("sing-box: нет кешированных серверов, полное обновление в фоне")
            else:
                self.progress_text.setText(f"sing-box: полное обновление в фоне (порог {threshold} ms)")
        elif event_name == "xray_high_latency_observed":
            if not self.refresh_in_progress and not self.busy_task_names:
                latency = _format_latency(payload.get("latency_ms"))
                streak = int(payload.get("streak") or 0)
                required = int(payload.get("required_streak") or 0)
                held_for = int(float(payload.get("held_for_sec") or 0))
                required_sec = int(float(payload.get("required_sec") or 0))
                if required_sec > 0:
                    self.progress_text.setText(
                        f"sing-box: пинг {latency}, проверка {streak}/{required} ({held_for}/{required_sec} сек)"
                    )
                else:
                    self.progress_text.setText(f"sing-box: пинг {latency}, проверка {streak}/{required}")
        elif event_name == "xray_health_degraded":
            if not self.refresh_in_progress and not self.busy_task_names:
                streak = int(payload.get("fail_streak") or 0)
                required = int(payload.get("required_streak") or 0)
                self.progress_text.setText(f"sing-box: туннель не ответил {streak}/{required}, готовлю рестарт")
        elif event_name == "xray_core_restart_started":
            self.progress.setVisible(True)
            self.progress.setValue(80)
            self.progress_text.setText("sing-box: локальный core не отвечает, перезапускаю")
        elif event_name == "xray_background_quick_sort_started":
            self.progress.setVisible(True)
            self.progress.setValue(80)
            latency = _format_latency(payload.get("latency_ms"))
            self.progress_text.setText(f"sing-box: пинг {latency}, выбираю более быстрый сервер")
        elif event_name == "xray_background_refresh_failed":
            self.progress.setVisible(True)
            self.progress.setValue(0)
            self.progress_text.setText(f"sing-box: фоновое обновление не выполнено: {payload.get('error') or 'ошибка'}")
        elif event_name == "xray_health":
            if not self.refresh_in_progress and not self.busy_task_names:
                latency = _format_latency(payload.get("latency_ms"))
                self.progress_text.setText(f"sing-box: текущий пинг {latency}")
        elif event_name == "mtproxy_background_quick_sort_started":
            self.progress.setVisible(True)
            self.progress.setValue(80)
            latency = _format_latency(payload.get("latency_ms"))
            self.progress_text.setText(f"Подбор прокси: пинг {latency}, выбираю более быстрый сервер")
        elif event_name == "mtproxy_background_refresh_started":
            self.progress.setVisible(True)
            self.progress.setValue(80)
            reason = str(payload.get("reason") or "")
            threshold = int(float(payload.get("threshold_ms") or 300))
            if reason.startswith("latency_"):
                latency = _format_latency(payload.get("latency_ms")) if payload.get("latency_ms") is not None else f"> {threshold} ms"
                held_for = int(float(payload.get("held_for_sec") or 0))
                self.progress_text.setText(f"Подбор прокси: пинг {latency} держится {held_for} сек, полное обновление")
            elif reason == "no_cached_proxies":
                self.progress_text.setText("Подбор прокси: нет кешированных прокси, полное обновление")
            else:
                self.progress_text.setText(f"Подбор прокси: полное обновление (порог {threshold} ms)")
        elif event_name == "mtproxy_high_latency_observed":
            if not self.refresh_in_progress and not self.busy_task_names:
                latency = _format_latency(payload.get("latency_ms"))
                streak = int(payload.get("streak") or 0)
                required = int(payload.get("required_streak") or 0)
                held_for = int(float(payload.get("held_for_sec") or 0))
                required_sec = int(float(payload.get("required_sec") or 0))
                if required_sec > 0:
                    self.progress_text.setText(
                        f"Подбор прокси: пинг {latency}, проверка {streak}/{required} ({held_for}/{required_sec} сек)"
                    )
                else:
                    self.progress_text.setText(f"Подбор прокси: пинг {latency}, проверка {streak}/{required}")
        elif event_name == "mtproxy_health":
            if not self.refresh_in_progress and not self.busy_task_names:
                latency = _format_latency(payload.get("latency_ms"))
                self.progress_text.setText(f"Подбор прокси: текущий пинг {latency}")
        elif event_name == "mtproxy_import_started":
            self.progress.setVisible(True)
            self.progress.setValue(120)
            self.progress_text.setText(f"Импорт прокси: проверка {payload.get('new', 0)} новых")
        elif event_name == "mtproxy_import_probe_result":
            total = max(1, int(payload.get("total") or 1))
            completed = max(0, int(payload.get("completed") or 0))
            self.progress.setVisible(True)
            self.progress.setValue(int(120 + (completed / total) * 760))
            self.progress_text.setText(f"Импорт прокси: проверка {completed}/{total}")
        elif event_name == "mtproxy_import_finished":
            self.progress.setVisible(True)
            self.progress.setValue(1000)
            self.progress_text.setText(
                f"Импорт: рабочих {payload.get('accepted', 0)}, отклонено {payload.get('rejected', 0)}"
            )
            self._refresh_proxy_page(only_if_visible=True)
        elif event_name == "mtproxy_delete_finished":
            self.progress.setVisible(True)
            self.progress.setValue(1000)
            self.progress_text.setText(f"Удалено нерабочих прокси: {payload.get('removed', 0)}")
            self._refresh_proxy_page(only_if_visible=True)
        elif event_name == "mtproxy_sort_finished":
            self.progress.setVisible(True)
            self.progress.setValue(1000)
            self.progress_text.setText(f"Сортировка завершена: проверено {payload.get('checked', 0)}")
            self._refresh_proxy_page(only_if_visible=True)
        elif event_name == "mtproxy_stress_started":
            self.progress.setVisible(True)
            self.progress.setValue(80)
            self.progress_text.setText(f"Стресс-тест прокси: 0/{payload.get('total', 0)}")
        elif event_name == "mtproxy_stress_probe_result":
            total = max(1, int(payload.get("total") or 1))
            completed = max(0, int(payload.get("completed") or 0))
            self.progress.setVisible(True)
            self.progress.setValue(int(80 + (completed / total) * 820))
            self.progress_text.setText(f"Стресс-тест прокси: {completed}/{total}")
        elif event_name == "mtproxy_stress_finished":
            self.progress.setVisible(True)
            self.progress.setValue(1000)
            media = int(payload.get("media_probed") or 0)
            suffix = f", media-проверка {media}" if media else ""
            self.progress_text.setText(
                f"Стресс-тест: стабильных {payload.get('stable', 0)}, отклонено {payload.get('rejected', 0)}{suffix}"
            )
            self._refresh_proxy_page(only_if_visible=True)
        elif event_name == "xray_stress_started":
            self.progress.setVisible(True)
            self.progress.setValue(80)
            self.progress_text.setText(f"Стресс-тест vless: 0/{payload.get('total', 0)}")
        elif event_name == "xray_stress_progress":
            total = max(1, int(payload.get("total") or 1))
            index = max(0, int(payload.get("index") or 0))
            node_title = payload.get("node") or ""
            accepted = payload.get("accepted")
            latency = payload.get("latency_ms")
            speed = payload.get("download_kbps")
            status = "OK" if accepted else "отклонён"
            if latency is not None:
                status = f"{status} (lat {latency} мс"
                if speed is not None:
                    status = f"{status}, {speed} КБ/с)"
                else:
                    status = f"{status})"
            self.progress.setVisible(True)
            self.progress.setValue(int(80 + (index / total) * 820))
            self.progress_text.setText(f"Стресс-тест vless: {index}/{total} — {node_title}: {status}")
        elif event_name == "xray_stress_finished":
            self.progress.setVisible(True)
            self.progress.setValue(1000)
            media = int(payload.get("media_probed") or 0)
            suffix = f", media-проверка {media}" if media else ""
            self.progress_text.setText(
                f"Стресс-тест vless: стабильных {payload.get('stable', 0)}, отклонено {payload.get('rejected', 0)}{suffix}"
            )
            self._refresh_proxy_page(only_if_visible=True)
        elif event_name == "xray_refresh_complete":
            self.progress.setVisible(True)
            total = int(payload.get("total") or 0)
            working = int(payload.get("working") or 0)
            candidates = int(payload.get("candidates") or 0)
            phase = str(payload.get("phase") or "")
            self.progress.setValue(1000)
            if phase == "ping":
                text = f"sing-box: пропинговано {candidates} из {total}, стресс-тест..."
            else:
                text = f"sing-box: {working} рабочих из {candidates} пропингованных"
            reason_tail = _format_reason_counts(payload.get("reason_counts"))
            if working <= 0 and reason_tail and phase != "ping":
                text = f"{text} ({reason_tail})"
            self.progress_text.setText(text)
            QTimer.singleShot(700, lambda: self.progress.setVisible(False) if not self.refresh_in_progress else None)
            self._refresh_snapshot()
        elif event_name in {"xray_state", "tg_ws_state"}:
            self._refresh_snapshot()
        elif event_name == "local_server_state":
            self._refresh_snapshot()
    def _append_log(self, message: str) -> None:
        line = re.sub(r"(?i)\b[\w+.-]+://\S+", "[ссылка скрыта]", str(message))
        line = re.sub(r"(?i)(secret|password|token|api_hash)[=:]\s*\S+", r"\1=***", line)
        self.log_lines.append(line)
        if len(self.log_lines) > 500:
            self.log_lines = self.log_lines[-500:]
        if hasattr(self, "logs") and self.stack.currentWidget() is self.settings_page and self.settings_stack.currentWidget() is self.settings_pages.get("logs"):
            now = time.monotonic()
            if now - self._last_log_flush_at < 0.25:
                if not self._log_flush_pending:
                    self._log_flush_pending = True
                    QTimer.singleShot(300, self._flush_logs)
                return
            self._flush_logs()

    def _flush_logs(self) -> None:
        self._log_flush_pending = False
        self._last_log_flush_at = time.monotonic()
        if hasattr(self, "logs"):
            self.logs.setPlainText("\n".join(self.log_lines))
            self.logs.verticalScrollBar().setValue(self.logs.verticalScrollBar().maximum())

    def _refresh_proxy_page(self, *, only_if_visible: bool = False) -> None:
        if only_if_visible and self.stack.currentWidget() is not self.proxies_page:
            return
        snapshot = self.runtime.snapshot()
        rows = list(snapshot.get("pool_rows") or [])
        mode = str(snapshot.get("active_mode") or self.runtime.config.active_mode or "mtproxy_picker")
        if hasattr(self, "proxy_balancer_widget"):
            self.proxy_balancer_widget.setVisible(mode in {"mtproxy_picker", "xray_core"})
        if hasattr(self, "proxy_quick_button"):
            self.proxy_quick_button.setText("Сортировать")
        mtproxy_controls = mode == "mtproxy_picker"
        for widget_name in (
            "proxy_import_button",
            "proxy_delete_button",
            "proxy_stress_button",
        ):
            widget = getattr(self, widget_name, None)
            if widget is not None:
                widget.setVisible(mtproxy_controls)
        if mode == "xray_core":
            strategy = str(snapshot.get("balancer_strategy") or "sticky_session")
            manual = str(snapshot.get("manual_upstream_url") or "")
            label = BALANCER_LABELS.get(strategy, strategy)
            self.proxy_strategy_combo.blockSignals(True)
            self.proxy_strategy_combo.setCurrentText(label)
            self.proxy_strategy_combo.blockSignals(False)
            self.proxy_mode_text.setText(f"Режим: {'Ручной upstream' if manual else f'sing-box auto balance ({label})'}")
            self.proxy_count_text.setText(
                f"Найдено серверов: {snapshot.get('discovered_count', 0)} · "
                f"Пропинговано: {snapshot.get('ping_candidate_count', 0)} · "
                f"Рабочих: {snapshot.get('working_count', 0)}"
            )
            active_node = dict(snapshot.get("active_node") or {})
            self.proxy_footer.setText(
                f"Текущий upstream: {_trim_middle(str(snapshot.get('best_proxy') or ''), 72)}"
                if active_node
                else f"Текущий режим: Auto balance · {label}"
            )
            self.proxy_list.clear()
            auto_widget = self._proxy_card_widget(
                badge="B",
                title="balance",
                subtitle=f"sing-box balancer ({label})",
                metric="AUTO",
                selected=not manual,
                on_click=lambda: self._apply_proxy_url(""),
            )
            self._add_card_item(self.proxy_list, auto_widget, "")
            # В список попадают ТОЛЬКО полностью проверенные рабочие (fully_checked).
            # Во время проверки, когда рабочих ещё нет, показываем пропингованных
            # кандидатов, чтобы можно было вручную выбрать лучший пинг.
            # Отклонённые конфиги в список никогда не попадают.
            display_rows = [row for row in rows if row.get("fully_checked")]
            if not display_rows:
                display_rows = [row for row in rows if row.get("accepted") and not row.get("fully_checked")]
            if manual and not any(str(row.get("url") or "") == manual for row in display_rows):
                for row in rows:
                    if str(row.get("url") or "") == manual:
                        display_rows.append(row)
                        break
            for index, row in enumerate(display_rows):
                url = str(row.get("url") or "")
                host = f"{row.get('host')}:{row.get('port')}"
                latency = _format_latency(row.get("latency_ms"))
                api_latency = _format_latency(row.get("api_latency_ms"))
                speed = _format_download_rate(row.get("download_kbps"))
                tag = "Manual" if manual and url == manual else "Рабочий" if row.get("fully_checked") else "Пропингован"
                subtitle = f"{tag} | {row.get('protocol') or 'node'} via {row.get('runtime') or 'core'} | {speed} | api {api_latency} | {row.get('reason') or 'ready'}"
                widget = self._proxy_card_widget(
                    badge=str(index + 1),
                    title=_trim_middle(f"{row.get('name') or host}", 34),
                    subtitle=subtitle,
                    metric=latency,
                    selected=bool(manual and url == manual),
                    active=bool(active_node and url == active_node.get("url")),
                    on_click=(lambda proxy_url=url: self._apply_proxy_url(proxy_url)) if row.get("accepted") else None,
                )
                self._add_card_item(self.proxy_list, widget, url if row.get("accepted") else "__disabled__")
            return
        strategy = str(snapshot.get("balancer_strategy") or "sticky_session")
        manual = str(snapshot.get("manual_upstream_url") or "")
        label = BALANCER_LABELS.get(strategy, strategy)
        self.proxy_strategy_combo.blockSignals(True)
        self.proxy_strategy_combo.setCurrentText(label)
        self.proxy_strategy_combo.blockSignals(False)
        self.proxy_mode_text.setText(f"Режим: {'Ручной upstream' if manual else f'Auto balance ({label})'}")
        self.proxy_count_text.setText(f"В пуле {len(rows)} рабочих proxy")
        self.proxy_footer.setText(f"Текущий upstream: {_trim_middle(manual, 72)}" if manual else f"Текущий режим: Auto balance · {label}")
        self.proxy_list.clear()

        auto_widget = self._proxy_card_widget(
            badge="B",
            title="balance",
            subtitle=f"Balancer ({label})",
            metric="AUTO",
            selected=not manual,
            on_click=lambda: self._apply_proxy_url(""),
        )
        self._add_card_item(self.proxy_list, auto_widget, "")
        for index, row in enumerate(rows):
            url = str(row.get("url") or "")
            host = f"{row.get('host')}:{row.get('port')}"
            latency = _format_latency(row.get("live_latency_ms") or row.get("base_latency_ms") or row.get("connect_latency_ms"))
            tag = "Manual" if url == manual else "Fast list" if index < DEFAULT_FAST_LIST_LIMIT else "Proxy"
            status = _POOL_STATUS_LABELS.get(str(row.get("status") or "")) or ""
            speed = ""
            up = _safe_float(row.get("recent_media_upload_kbps") or row.get("deep_media_upload_kbps"))
            down = _safe_float(row.get("recent_media_download_kbps") or row.get("deep_media_download_kbps"))
            if up or down:
                speed = f" ↑{_format_rate(up)} ↓{_format_rate(down)}"
            widget = self._proxy_card_widget(
                badge=str(index + 1),
                title=_trim_middle(host, 34),
                subtitle=f"{status} · {tag} | {row.get('reason', 'ready')}{speed}",
                metric=latency,
                selected=bool(manual and url == manual),
                active=bool(url and url == snapshot.get("best_proxy")),
                on_click=lambda proxy_url=url: self._apply_proxy_url(proxy_url),
            )
            self._add_card_item(self.proxy_list, widget, url)

    def proxy_item_clicked(self, item: QListWidgetItem) -> None:
        if self.runtime.config.active_mode not in {"mtproxy_picker", "xray_core"}:
            return
        url = str(item.data(Qt.UserRole) or "")
        if url == "__disabled__":
            return
        self._apply_proxy_url(url)

    def _apply_proxy_url(self, url: str) -> None:
        if self.runtime.config.active_mode == "xray_core":
            if url:
                self.run_task("xray_manual_proxy", lambda: self.runtime.select_xray_upstream(url))
            else:
                self.run_task("xray_auto_proxy", self.runtime.clear_xray_upstream)
            return
        if url:
            self.run_task("manual_proxy", lambda: self.runtime.select_manual_upstream(url))
        else:
            self.run_task("auto_proxy", self.runtime.clear_manual_upstream)

    def change_strategy_from_proxy_page(self, label: str) -> None:
        if self.runtime.config.active_mode not in {"mtproxy_picker", "xray_core"}:
            return
        strategy = BALANCER_BY_LABEL.get(label, "sticky_session")
        if strategy == self.runtime.config.balancer_strategy:
            return
        payload = asdict(self.runtime.config)
        payload["balancer_strategy"] = strategy
        config = AppConfig(**payload)
        self.strategy_combo.setCurrentText(BALANCER_LABELS.get(strategy, label))
        self.run_task("change_strategy", lambda: self.runtime.apply_config(config))

    def _refresh_pool_table(self) -> None:
        if not hasattr(self, "pool_list"):
            return
        rows = list(self.runtime.snapshot().get("pool_rows") or [])
        # Страница «Пул» для xray_core показывает только полностью проверенных рабочих,
        # иначе в список попадают и отклонённые конфиги (pool_rows = working + rejected).
        if self.runtime.config.active_mode == "xray_core":
            rows = [row for row in rows if row.get("fully_checked")]
        self.pool_list.clear()
        for index, row in enumerate(rows):
            host = f"{row.get('host')}:{row.get('port')}"
            latency = _format_latency(row.get("latency_ms") or row.get("live_latency_ms") or row.get("base_latency_ms") or row.get("connect_latency_ms"))
            up = _format_rate(row.get("recent_media_upload_kbps") or row.get("deep_media_upload_kbps"))
            down = _format_rate(row.get("recent_media_download_kbps") or row.get("deep_media_download_kbps"))
            if self.runtime.config.active_mode == "xray_core":
                subtitle = f"{row.get('protocol') or 'node'} · {row.get('runtime') or 'core'} · {_format_download_rate(row.get('download_kbps'))} · {row.get('reason') or 'ready'}"
                if row.get("telegram_score") is not None:
                    subtitle += f" · TG {row.get('telegram_score'):.0f}"
            else:
                subtitle = f"{row.get('reason') or 'ready'} · ↑ {up} · ↓ {down}"
                # telegram_score (DC-проверка + медиа, система SubGenerator):
                # краткая индикация качества прокси в карточке.
                tg_score = row.get("telegram_score")
                if tg_score:
                    subtitle += f" · TG {float(tg_score):.0f}"
                if row.get("probe_media_kbps"):
                    subtitle += f" · загрузка {_format_rate(row.get('probe_media_kbps'))}"
            widget = self._proxy_card_widget(
                badge=str(index + 1),
                title=_trim_middle(host, 34),
                subtitle=subtitle,
                metric=latency,
                selected=bool(row.get("manual_selected")),
            )
            self._add_card_item(self.pool_list, widget, str(row.get("url") or ""))

    def copy_pool_to_clipboard(self) -> None:
        rows = list(self.runtime.snapshot().get("pool_rows") or [])
        # В xray_core копируем только полностью проверенных рабочих.
        if self.runtime.config.active_mode == "xray_core":
            rows = [row for row in rows if row.get("fully_checked")]
        QApplication.clipboard().setText("\n".join(str(row.get("url") or "") for row in rows if row.get("url")))

    def sort_proxy_pool(self) -> None:
        if self._warn_runtime_busy():
            return
        if self.runtime.config.active_mode == "xray_core":
            self.run_task("quick_sort_mode", lambda: self.runtime.quick_sort_active_mode(cancel_event=self.refresh_cancel_event))
            return
        if self.runtime.config.active_mode != "mtproxy_picker":
            return
        self.run_task("mtproxy_sort", lambda: self.runtime.sort_mtproxy_pool())

    def import_proxy_clipboard(self) -> None:
        if self._warn_runtime_busy():
            return
        if self.runtime.config.active_mode != "mtproxy_picker":
            return
        text = QApplication.clipboard().text()
        if not str(text or "").strip():
            self.show_warning("Буфер пуст", "В буфере обмена нет MTProxy-ссылок.")
            return
        self.run_task(
            "mtproxy_import",
            lambda: self.runtime.import_mtproxy_urls_from_text(text),
            on_success=lambda result: self.show_info(
                "Импорт",
                f"Добавлено рабочих: {dict(result or {}).get('accepted', 0)}. "
                f"Отклонено: {dict(result or {}).get('rejected', 0)}."
                + (" Пул сохранён из-за массового сбоя." if result.get("preserved") else ""),
            ),
        )

    def delete_unavailable_proxies(self) -> None:
        if self._warn_runtime_busy():
            return
        if self.runtime.config.active_mode != "mtproxy_picker":
            return
        self.run_task(
            "mtproxy_delete",
            self.runtime.delete_unavailable_mtproxies,
            on_success=lambda result: self.show_info(
                "Удаление",
                f"Удалено: {dict(result or {}).get('removed', 0)}.",
            ),
        )

    def stress_test_proxies(self) -> None:
        if self._warn_runtime_busy():
            return
        if self.runtime.config.active_mode == "xray_core":
            self.run_task(
                "stress_test",
                lambda: self.runtime.stress_test_xray_pool(limit=24),
                on_success=lambda result: self.show_info(
                    "Стресс-тест",
                    f"Стабильных: {dict(result or {}).get('stable', 0)}. "
                    f"Отклонено: {dict(result or {}).get('rejected', 0)}. "
                    + ("Пул сохранён из-за массового сбоя." if result.get("preserved") else ""),
                ),
            )
            return
        if self.runtime.config.active_mode != "mtproxy_picker":
            self.show_info("Стресс-тест", "Стресс-тест доступен только в режимах «Подбор прокси» и «xray_core».")
            return
        self.run_task(
            "stress_test",
            lambda: self.runtime.stress_test_mtproxy_pool(limit=self.runtime.pool.count()),
            on_success=lambda result: self.show_info(
                "Стресс-тест",
                f"Стабильных: {dict(result or {}).get('stable', 0)}. "
                f"Отклонено: {dict(result or {}).get('rejected', 0)}."
                + (" Пул сохранён из-за массового сбоя." if result.get("preserved") else ""),
            ),
        )

    def quick_probe(self) -> None:
        if self._warn_runtime_busy():
            return
        if self.runtime.config.active_mode != "mtproxy_picker":
            self.run_task("quick_sort_mode", lambda: self.runtime.quick_sort_active_mode(cancel_event=self.refresh_cancel_event))
            return
        self.run_task("quick_probe", lambda: self.runtime.quick_probe_pool(limit=self.runtime.pool.count(), reason="manual"))

    def copy_local_link(self) -> None:
        snapshot = self.runtime.snapshot()
        url = str(snapshot.get("local_tg_url") or snapshot.get("local_url") or "")
        if not url:
            self.show_info("Нет ссылки", "Локальная ссылка еще не сформирована.")
            return
        QApplication.clipboard().setText(url)
        self.progress_text.setText("Ссылка подключения скопирована")

    def connect_local_proxy(self) -> None:
        snapshot = self.runtime.snapshot()
        url = str(snapshot.get("local_tg_url") or "")
        if not url:
            self.show_info("Нет ссылки", "Сначала запустите локальный proxy frontend.")
            return
        webbrowser.open(url)

    def open_output_folder(self) -> None:
        # Файлы списков и кеш проверок пишутся в state_root/out_dir
        # (%APPDATA%\MTProxyAutoSwitch\list), а НЕ рядом с exe (install_dir/list).
        # Иначе кнопка ведёт в пустую папку, где нет кеша проверок.
        path = self.runtime._out_dir_path()
        path.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def _check_services(self):
        for name in self.service_controls:
            self._service_job(name, lambda group=name: mtproxy_hosts.diagnose(group))

    def _service_job(self, name, job):
        status, button, _ = self.service_controls[name]
        if status.text() == "Проверяем…":
            return
        status.setText("Проверяем…")
        button.hide()
        def done(result):
            message, lines = result
            self.service_controls[name] = (status, button, lines)
            status.setText(message)
            button.setVisible(bool(lines))
            if lines and self.isVisible() and self.stack.currentWidget() == self.main_page:
                self.progress_text.setText(f"{name} недоступен. Откройте Настройки → Общие для проверки hosts.")
        self.run_task("check_" + name, job, on_success=done, on_error=lambda err: done((str(err), ())))

    def _offer_hosts(self, name):
        lines = self.service_controls[name][2]
        if not lines:
            return
        self.show_confirm("Изменить hosts для " + name + "?",
            "Будет создана резервная копия и добавлены только эти строки:\n" + "\n".join(lines)
            + "\nWindows запросит права администратора.",
            yes_text="Добавить", no_text="Отмена",
            on_yes=lambda _: self._service_job(name, lambda: mtproxy_hosts.apply(name, lines)))

    def test_cfproxy_domains(self) -> None:
        domains = default_cfproxy_domains(self.tg_ws_cfproxy_user_domain.text())
        secure = not bool(self.tg_ws_disable_secure.isChecked())
        self.progress_text.setText("Проверяю CF-домены...")

        def worker() -> dict:
            return test_cfproxy_domains(domains[:8], secure=secure)

        self.run_task(
            "cfproxy_test",
            worker,
            on_success=lambda result: self.show_info("Тест CF", format_connectivity_report("Cloudflare proxy", dict(result or {}))),
            on_error=lambda error: self.show_error("Тест CF", error),
        )

    def test_cfworker_domains(self) -> None:
        domains = coerce_domain_list(self.tg_ws_cfproxy_worker_domain.text())
        if not domains:
            self.show_warning("Тест Worker", "Сначала укажите CF Worker domain.")
            return
        secure = not bool(self.tg_ws_disable_secure.isChecked())

        def worker() -> dict:
            return test_cfworker_domains(domains, secure=secure)

        self.run_task(
            "cfworker_test",
            worker,
            on_success=lambda result: self.show_info("Тест Worker", format_connectivity_report("Cloudflare Worker", dict(result or {}))),
            on_error=lambda error: self.show_error("Тест Worker", error),
        )

    def check_updates_silent(self) -> None:
        self.check_updates(show_dialog=False)

    def check_updates(self, *, show_dialog: bool = True) -> None:
        self.check_updates_button.setEnabled(False)
        self.install_update_button.setVisible(False)
        self.install_update_button.setEnabled(False)
        self.update_status.setText("Проверяем обновления...")

        def loaded(release: object) -> None:
            self.update_release = release
            tag = str(getattr(release, "tag_name", "") or "")
            available = bool(tag and is_update_available(APP_PUBLIC_VERSION, release))
            self.install_update_button.setEnabled(available)
            self.install_update_button.setVisible(available)
            self.check_updates_button.setEnabled(True)
            self.update_status.setText(f"Доступна версия {tag}" if available else f"Установлена актуальная версия {APP_PUBLIC_VERSION}")
            if show_dialog:
                if available:
                    self.show_info("Обновления", f"Доступна версия {tag}")
                else:
                    self.show_info("Обновления", "Новых версий не найдено")

        def failed(error: str) -> None:
            self.check_updates_button.setEnabled(True)
            self.install_update_button.setEnabled(False)
            self.install_update_button.setVisible(False)
            self.update_status.setText(f"Ошибка проверки: {error}")
            if show_dialog:
                self.show_error("Обновления", error)

        self.run_task("check_updates", fetch_latest_release, on_success=loaded, on_error=failed)

    def install_update(self) -> None:
        release = self.update_release
        if release is None:
            return
        if self._update_prep_running:
            self.show_warning("Обновление", "Обновление уже загружается, дождитесь завершения.")
            return

        def prepared(result: object) -> None:
            self._update_prep_running = False
            self._update_busy_controls()

            def restart(_remember: bool = False) -> None:
                # Режим обновления: закрываем приложение ДЛЯ установки —
                # это не закрытие от пользователя, никаких предупреждений
                # быть не должно, приложение обязано закрыться, иначе
                # установщик не сможет заменить файлы.
                self._enter_update_mode()
                try:
                    launch_prepared_update(result)
                except Exception as exc:
                    self._update_launch_pending = False
                    with contextlib.suppress(Exception):
                        self.update_status.setText("Не удалось запустить установку")
                    self.show_error("Обновление", f"Не удалось запустить установку обновления: {exc}")
                    return
                self.quit_application(force=True)

            self.show_confirm(
                "Обновления",
                "Обновление загружено. Перезапустить приложение сейчас?",
                yes_text="Перезапустить",
                no_text="Позже",
                on_yes=restart,
                on_no=lambda _remember: self.install_update_button.setEnabled(True),
            )

        def failed(error: str) -> None:
            self._update_prep_running = False
            self._update_busy_controls()
            self.install_update_button.setEnabled(True)
            self.update_status.setText("Ошибка загрузки обновления")
            hints = {
                "release_is_current": "Уже установлена актуальная версия.",
                "release_asset_missing": "В последнем релизе нет подходящих файлов для Windows.",
                "release_tag_missing": "Не удалось определить версию последнего релиза.",
                "update_install_not_supported": "Автообновление для этой системы не поддерживается.",
            }
            hint = hints.get(error.strip().lower(), "")
            message = "Не удалось подготовить обновление."
            message += f"\n\n{hint}" if hint else f"\n\n{error}"
            self.show_error("Обновление", message)

        self._update_prep_running = True
        self.install_update_button.setEnabled(False)
        self.update_status.setText("Загрузка обновления...")
        self.run_task(
            "prepare_update",
            lambda: prepare_update(
                install_dir=self.runtime.install_dir,
                state_dir=self.runtime.state_dir,
                current_version=APP_PUBLIC_VERSION,
            ),
            on_success=prepared,
            on_error=failed,
        )

    def _enter_update_mode(self) -> None:
        """Переводит приложение в режим обновления.

        После этого closeEvent воспринимает закрытие как служебное (не от
        пользователя), quit_application использует быстрый путь, а в трее
        показывается пояснение, почему приложение закрывается.
        """
        self._update_launch_pending = True
        with contextlib.suppress(Exception):
            self.update_status.setText("Установка обновления...")
        with contextlib.suppress(Exception):
            self.progress_text.setText("Закрываю приложение для установки обновления...")
        with contextlib.suppress(Exception):
            self.install_update_button.setEnabled(False)
        with contextlib.suppress(Exception):
            if self.tray.isVisible():
                self.tray.showMessage(
                    APP_NAME,
                    "Приложение закрывается для установки обновления",
                    QSystemTrayIcon.Information,
                    3000,
                )

    def hide_to_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            self.show_warning("Трей недоступен", "Windows сейчас не отдает системный трей. Окно останется открытым, чтобы приложение не потерялось.")
            return
        self._ensure_tray_alive()
        self.hide()
        if self.tray.isVisible():
            self.tray.showMessage(APP_NAME, "Приложение продолжает работать в трее", QSystemTrayIcon.Information, 1800)

    def show_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        # Закрытие в режиме обновления — служебное, НЕ от пользователя:
        # без предупреждений, без вопросов и без сворачивания в трей.
        if self._update_launch_pending or self._quitting:
            event.accept()
            return
        behavior = self.runtime.config.close_behavior
        if behavior == "tray":
            event.ignore()
            self.hide_to_tray()
            return
        if behavior == "exit":
            # Запомненный выбор «Закрывать приложение». Если прямо сейчас
            # идёт обновление/операция — сначала предупреждаем (раньше
            # приложение просто мгновенно умирало, что выглядело как падение).
            if self._runtime_busy():
                event.ignore()
                if self._update_prep_running:
                    self.show_confirm(
                        "Идёт обновление приложения",
                        "Сейчас скачивается обновление приложения.\nВыйти и прервать установку обновления?",
                        yes_text="Выйти",
                        no_text="Отмена",
                        on_yes=lambda _remember: self.quit_application(force=True),
                    )
                    return
                self.show_confirm(
                    "Идёт обновление",
                    "Сейчас выполняется обновление списка прокси или другая операция.\n"
                    "Выйти и прервать её?",
                    yes_text="Выйти",
                    no_text="Отмена",
                    on_yes=lambda _remember: self.quit_application(force=True),
                )
                return
            self.quit_application(force=True)
            event.accept()
            return
        event.ignore()
        self.show_confirm(
            "Закрытие приложения",
            "Можно полностью закрыть приложение или убрать его в трей.",
            yes_text="Закрыть",
            no_text="В трей",
            checkbox_text="Запомнить выбор",
            on_yes=lambda remember: self._apply_close_choice("exit", remember),
            on_no=lambda remember: self._apply_close_choice("tray", remember),
        )

    def _apply_close_choice(self, choice: str, remember: bool) -> None:
        if remember:
            payload = asdict(self.runtime.config)
            payload["close_behavior"] = choice
            with contextlib.suppress(Exception):
                self.runtime.apply_config(AppConfig(**payload))
        if choice == "tray":
            self.hide_to_tray()
        else:
            self.quit_application(force=True)

    def _shutdown_runtime(self, *, fast: bool = False) -> None:
        if self._runtime_shutdown_done:
            return
        self._runtime_shutdown_done = True
        self.refresh_cancel_event.set()
        # Даём потоку обновления время на мягкую отмену (пробы прерываются
        # cancel-событием), чтобы не убивать процесс посреди записи списков.
        # В режиме обновления приложения ждём совсем недолго: скрипт
        # обновления ждёт нашего выхода (до 30 секунд), но чем быстрее
        # закроемся — тем быстрее начнётся установка.
        thread = getattr(self, "_refresh_thread", None)
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.5 if fast else 2.0)
        with contextlib.suppress(Exception):
            self.runtime.shutdown(fast=fast)

    def quit_application(self, *, force: bool = False) -> None:
        if self._quitting:
            return
        self._quitting = True
        # Финальный слив буфера логов (напрямую, мимо гварда _drain).
        with contextlib.suppress(Exception):
            with self._log_buffer_lock:
                chunk = self._log_buffer
                self._log_buffer = []
            for line in chunk:
                self._append_log(line)
        # Останавливаем таймеры: после начала выхода никто не должен
        # трогать виджеты и слать новые события.
        for timer_name in ("snapshot_timer", "log_drain_timer", "tray_watchdog_timer"):
            timer = getattr(self, timer_name, None)
            if timer is not None:
                with contextlib.suppress(Exception):
                    timer.stop()
        with contextlib.suppress(Exception):
            self._close_alert_overlay()
        if self._update_launch_pending:
            # Режим обновления: окно убираем сразу — должно быть видно,
            # что приложение закрылось для установки, а не «зависло».
            with contextlib.suppress(Exception):
                self.hide()
        self._shutdown_runtime(fast=self._update_launch_pending)
        with contextlib.suppress(Exception):
            self.tray.hide()
        with contextlib.suppress(Exception):
            self.hide()
        app = QApplication.instance()
        if app is not None:
            app.quit()
        if force:
            # Раньше здесь стоял мгновенный os._exit(0): процесс умирал
            # без чистого выхода из цикла событий — со стороны это выглядело
            # как «падение» (мог остаться значок в трее, окно исчезало
            # мгновенно). Теперь даём циклу событий HARD_EXIT_DELAY_SEC
            # на чистый выход; если процесс по какой-то причине завис —
            # жёсткое завершение гарантированно убьёт его (это нужно
            # установщику/обновлению, чтобы exe не остался заблокирован).
            killer = threading.Timer(HARD_EXIT_DELAY_SEC, os._exit, args=(0,))
            killer.daemon = True
            killer.start()



def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setWindowIcon(_asset_icon())
    app.setStyle("Fusion")
    app.setStyleSheet(QSS)

    from PySide6.QtNetwork import QLocalServer, QLocalSocket
    channel = "MTProxyAutoSwitch.Activate"
    single_instance_handle = _acquire_single_instance()
    if single_instance_handle is None:
        socket = QLocalSocket()
        socket.connectToServer(channel)
        if not socket.waitForConnected(700):
            QMessageBox.warning(None, APP_NAME, "Приложение уже запущено.")
        else:
            socket.disconnectFromServer()
        return

    window = MainWindow()
    if sys.platform == "win32":
        server = QLocalServer(window)
        server.setSocketOptions(QLocalServer.UserAccessOption)
        def activate():
            while server.hasPendingConnections():
                peer = server.nextPendingConnection()
                peer.close()
                peer.deleteLater()
            window.show_from_tray()
        server.newConnection.connect(activate)
        server.listen(channel)
    window.show()
    try:
        sys.exit(app.exec())
    finally:
        with contextlib.suppress(Exception):
            window._shutdown_runtime()
        _release_single_instance(single_instance_handle)


if __name__ == "__main__":
    main()
