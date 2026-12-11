"""Win32 RegisterHotKey global shortcut manager without global keyboard hooks (LH-06)."""
from __future__ import annotations

import atexit
import ctypes
from ctypes import wintypes
import sys
import weakref
from typing import Callable

from PyQt6.QtCore import QAbstractNativeEventFilter, QCoreApplication, QObject, pyqtSignal

WM_HOTKEY = 0x0312

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
MOD_NOREPEAT = 0x4000

ALLOWED_GLOBAL_HOTKEY_PRESETS: tuple[str, ...] = (
    "Ctrl+Alt+Space",
    "Ctrl+Shift+Space",
    "Ctrl+Alt+K",
)

_VK_BY_TOKEN: dict[str, int] = {
    "SPACE": 0x20,
    "TAB": 0x09,
    "RETURN": 0x0D,
    "ENTER": 0x0D,
    "BACKSPACE": 0x08,
    "HOME": 0x24,
    "END": 0x23,
    "PGUP": 0x21,
    "PGDN": 0x22,
    **{chr(code): code for code in range(ord("A"), ord("Z") + 1)},
    **{chr(code): code for code in range(ord("0"), ord("9") + 1)},
    **{f"F{idx}": 0x6F + idx for idx in range(1, 13)},
}

# Disallow common single-modifier desktop/editor shortcuts from global capture.
_RESERVED_LOCAL_COMBOS: frozenset[tuple[int, int]] = frozenset(
    {
        (MOD_CONTROL, ord("C")),
        (MOD_CONTROL, ord("V")),
        (MOD_CONTROL, ord("X")),
        (MOD_CONTROL, ord("Z")),
        (MOD_CONTROL, ord("A")),
        (MOD_CONTROL, ord("S")),
        (MOD_CONTROL, ord("K")),
        (MOD_ALT, 0x09),  # Alt+Tab
        (MOD_ALT, 0x73),  # Alt+F4
    }
)


def parse_hotkey_spec(spec: str) -> tuple[int, int]:
    """Parse a human-readable hotkey like 'Ctrl+Alt+Space' into Win32 (modifiers, vk).

    Raises ValueError if no modifier is present, if the key token is unknown,
    or if the combination is reserved for standard OS/app shortcuts.
    """
    cleaned = str(spec or "").strip()
    if not cleaned:
        raise ValueError("Empty hotkey specification")

    parts = [part.strip() for part in cleaned.split("+") if part.strip()]
    if len(parts) < 2:
        raise ValueError("Global hotkey requires at least one modifier and one key")

    mods = 0
    key_vk = 0
    for raw in parts:
        upper = raw.upper()
        if upper in ("CTRL", "CONTROL"):
            mods |= MOD_CONTROL
        elif upper == "ALT":
            mods |= MOD_ALT
        elif upper == "SHIFT":
            mods |= MOD_SHIFT
        elif upper in ("WIN", "META", "SUPER"):
            mods |= MOD_WIN
        else:
            if key_vk != 0:
                raise ValueError(f"Multiple non-modifier keys in hotkey: {cleaned!r}")
            vk = _VK_BY_TOKEN.get(upper)
            if vk is None:
                raise ValueError(f"Unsupported hotkey token: {raw!r}")
            key_vk = vk

    if mods == 0 or key_vk == 0:
        raise ValueError(f"Incomplete global hotkey specification: {cleaned!r}")
    if (mods, key_vk) in _RESERVED_LOCAL_COMBOS:
        raise ValueError(f"Reserved shortcut cannot be registered globally: {cleaned!r}")
    return (mods | MOD_NOREPEAT, key_vk)


def _win32_register_hotkey(hotkey_id: int, modifiers: int, vk: int) -> bool:
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.windll.user32
        return bool(user32.RegisterHotKey(None, int(hotkey_id), int(modifiers), int(vk)))
    except Exception:
        return False


def _win32_unregister_hotkey(hotkey_id: int) -> bool:
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.windll.user32
        return bool(user32.UnregisterHotKey(None, int(hotkey_id)))
    except Exception:
        return False


class _Win32HotkeyEventFilter(QAbstractNativeEventFilter):
    """Lightweight Qt native event filter listening only for WM_HOTKEY."""

    def __init__(self, hotkey_id: int, on_trigger: Callable[[], None]) -> None:
        super().__init__()
        self._hotkey_id = int(hotkey_id)
        self._on_trigger = on_trigger

    def nativeEventFilter(self, event_type: bytes | bytearray, message: int) -> tuple[bool, int]:  # noqa: N802
        try:
            if not message:
                return (False, 0)
            ev = bytes(event_type)
            if ev not in (b"windows_generic_MSG", b"windows_dispatcher_MSG"):
                return (False, 0)
            msg = wintypes.MSG.from_address(int(message))
            if msg.message == WM_HOTKEY and int(msg.wParam) == self._hotkey_id:
                self._on_trigger()
                return (True, 0)
        except Exception:
            return (False, 0)
        return (False, 0)


class GlobalHotkeyManager(QObject):
    """Manages an optional thread-level Win32 RegisterHotKey binding without keyboard hooks."""

    activated = pyqtSignal()
    status_changed = pyqtSignal(str)

    _NEXT_ID = 0x4D43

    def __init__(
        self,
        parent: QObject | None = None,
        *,
        register_fn: Callable[[int, int, int], bool] | None = None,
        unregister_fn: Callable[[int], bool] | None = None,
    ) -> None:
        super().__init__(parent)
        GlobalHotkeyManager._NEXT_ID = (GlobalHotkeyManager._NEXT_ID + 1) & 0x7FFF or 0x4D43
        self._hotkey_id = GlobalHotkeyManager._NEXT_ID
        self._register_fn = register_fn or _win32_register_hotkey
        self._unregister_fn = unregister_fn or _win32_unregister_hotkey
        self._registered = False
        self._filter_installed = False
        self._spec = ""
        self._status = "off"  # "off" | "registered" | "conflict"
        self._last_error = ""
        self._filter = _Win32HotkeyEventFilter(self._hotkey_id, self._emit_activated)

        self_ref = weakref.ref(self)

        def _cleanup_at_exit() -> None:
            inst = self_ref()
            if inst is not None:
                inst.unregister()

        atexit.register(_cleanup_at_exit)

    @property
    def status(self) -> str:
        return self._status

    @property
    def is_registered(self) -> bool:
        return self._registered

    @property
    def current_spec(self) -> str:
        return self._spec

    @property
    def last_error(self) -> str:
        return self._last_error

    def _emit_activated(self) -> None:
        self.activated.emit()

    def apply_settings(self, *, enabled: bool, spec: str) -> str:
        if not enabled:
            self.unregister()
            return self._status
        if self._registered and self._spec == str(spec or "").strip():
            return self._status
        self.register(spec)
        return self._status

    def register(self, spec: str) -> bool:
        self.unregister()
        cleaned = str(spec or "").strip()
        self._spec = cleaned
        try:
            mods, vk = parse_hotkey_spec(cleaned)
        except ValueError as exc:
            self._status = "conflict"
            self._last_error = str(exc)
            self.status_changed.emit(self._status)
            return False

        ok = bool(self._register_fn(self._hotkey_id, mods, vk))
        if not ok:
            self._registered = False
            self._status = "conflict"
            self._last_error = f"Hotkey unavailable or already registered: {cleaned}"
            self.status_changed.emit(self._status)
            return False

        app = QCoreApplication.instance()
        if app is not None and not self._filter_installed:
            app.installNativeEventFilter(self._filter)
            self._filter_installed = True

        self._registered = True
        self._status = "registered"
        self._last_error = ""
        self.status_changed.emit(self._status)
        return True

    def unregister(self) -> None:
        if self._filter_installed:
            app = QCoreApplication.instance()
            if app is not None:
                try:
                    app.removeNativeEventFilter(self._filter)
                except Exception:
                    pass
            self._filter_installed = False
        if self._registered:
            try:
                self._unregister_fn(self._hotkey_id)
            except Exception:
                pass
            self._registered = False
        self._last_error = ""
        if self._status != "off":
            self._status = "off"
            self.status_changed.emit(self._status)

    def shutdown(self) -> None:
        self.unregister()
