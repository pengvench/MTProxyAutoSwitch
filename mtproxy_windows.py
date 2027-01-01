from __future__ import annotations
import sys, ctypes
from ctypes import wintypes

DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWA_SYSTEMBACKDROP_TYPE = 38
DWMWA_MICA_EFFECT = 1029
DWMWCP_ROUND = 2
DWMSBT_MAINWINDOW = 2
DWMSBT_TRANSIENTWINDOW = 3
WIN11_BUILD = 22000
WIN11_22H2_BUILD = 22621

ACCENT_DISABLED = 0
ACCENT_ENABLE_ACRYLICBLURBEHIND = 4
WCA_ACCENT_POLICY = 19


class ACCENTPOLICY(ctypes.Structure):
    _fields_ = [
        ("AccentState", ctypes.c_int),
        ("AccentFlags", ctypes.c_int),
        ("GradientColor", ctypes.c_uint),
        ("AnimationId", ctypes.c_int),
    ]


class WINDOWCOMPOSITIONATTRIBDATA(ctypes.Structure):
    _fields_ = [
        ("Attribute", ctypes.c_int),
        ("Data", ctypes.c_void_p),
        ("SizeOfData", ctypes.c_size_t),
    ]


class MARGINS(ctypes.Structure):
    _fields_ = [
        ("cxLeftWidth", ctypes.c_int),
        ("cxRightWidth", ctypes.c_int),
        ("cyTopHeight", ctypes.c_int),
        ("cyBottomHeight", ctypes.c_int),
    ]


def is_windows() -> bool:
    return sys.platform == "win32"


def windows_build() -> int:
    if not is_windows():
        return 0
    try:
        return int(sys.getwindowsversion().build)
    except Exception:
        return 0


def is_windows_11() -> bool:
    return windows_build() >= WIN11_BUILD


def apply_liquid_glass(hwnd: int, *, dark: bool = False, liquid: bool = False) -> bool:
    if not is_windows() or not hwnd:
        return False
    _set_dwm_int(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, 1 if dark or liquid else 0)
    if is_windows_11():
        _set_dwm_int(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND)
        _extend_frame(hwnd)
        if windows_build() >= WIN11_22H2_BUILD:
            # Desktop Acrylic is the Windows 11 liquid-glass material.
            if _set_dwm_int(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_TRANSIENTWINDOW):
                if liquid:
                    _enable_win10_acrylic(hwnd, dark=True, liquid=True)
                return True
            if _set_dwm_int(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_MAINWINDOW):
                if liquid:
                    _enable_win10_acrylic(hwnd, dark=True, liquid=True)
                return True
        if _set_dwm_int(hwnd, DWMWA_MICA_EFFECT, 1):
            return True
        _enable_win10_acrylic(hwnd, dark=dark, liquid=liquid)
        return False
    _enable_win10_acrylic(hwnd, dark=dark, liquid=liquid)
    return False


def _extend_frame(hwnd: int) -> bool:
    try:
        margins = MARGINS(-1, -1, -1, -1)
        result = ctypes.windll.dwmapi.DwmExtendFrameIntoClientArea(
            wintypes.HWND(hwnd),
            ctypes.byref(margins),
        )
        return int(result) == 0
    except Exception:
        return False


def _set_dwm_int(hwnd: int, attribute: int, value: int) -> bool:
    try:
        data = ctypes.c_int(int(value))
        result = ctypes.windll.dwmapi.DwmSetWindowAttribute(
            wintypes.HWND(hwnd),
            ctypes.c_uint(attribute),
            ctypes.byref(data),
            ctypes.sizeof(data),
        )
        return int(result) == 0
    except Exception:
        return False


def _enable_win10_acrylic(hwnd: int, *, dark: bool, liquid: bool = False) -> bool:
    try:
        set_attr = ctypes.windll.user32.SetWindowCompositionAttribute
    except Exception:
        return False
    policy = ACCENTPOLICY()
    policy.AccentState = ACCENT_ENABLE_ACRYLICBLURBEHIND
    policy.AccentFlags = 2
    # ABGR. Liquid Glass uses rgba(12, 16, 26, 0.72).
    if liquid:
        policy.GradientColor = 0xB81A100C
    else:
        policy.GradientColor = 0xCC2A2435 if dark else 0x99F3F0F8
    data = WINDOWCOMPOSITIONATTRIBDATA()
    data.Attribute = WCA_ACCENT_POLICY
    data.Data = ctypes.cast(ctypes.pointer(policy), ctypes.c_void_p)
    data.SizeOfData = ctypes.sizeof(policy)
    try:
        return bool(set_attr(wintypes.HWND(hwnd), ctypes.byref(data)))
    except Exception:
        return False
