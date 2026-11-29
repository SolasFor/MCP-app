"""Sleep/wake and network-interface change detection (Qt monitor + pure helpers)."""
from __future__ import annotations

import socket
import time

import psutil
from PyQt6.QtCore import QObject, QTimer, pyqtSignal


def detect_sleep_gap(
    last_monotonic: float,
    last_wall: float,
    now_monotonic: float,
    now_wall: float,
    threshold_s: float = 20.0,
) -> float | None:
    """Return estimated sleep/suspend duration if a wake gap occurred, else None."""
    wall_delta = now_wall - last_wall
    mono_delta = max(0.0, now_monotonic - last_monotonic)
    # On Windows, monotonic clock may freeze or lag behind wall clock during sleep,
    # or the timer interval itself jumps significantly past threshold_s.
    sleep_gap = wall_delta - mono_delta
    if sleep_gap >= threshold_s:
        return sleep_gap
    if mono_delta >= threshold_s * 3.0 and wall_delta >= threshold_s * 3.0:
        return mono_delta
    return None


NetworkFingerprint = tuple[tuple[str, bool, tuple[str, ...]], ...]


def network_interface_fingerprint() -> NetworkFingerprint | None:
    """Deterministic snapshot of active non-loopback network interfaces and IPs."""
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except (psutil.Error, OSError):
        return None  # enumeration failure is unknown, never evidence of offline

    snapshot: list[tuple[str, bool, tuple[str, ...]]] = []
    for name in sorted(addrs):
        low = name.lower()
        if "loopback" in low or low == "lo":
            continue
        is_up = bool(stats.get(name).isup) if name in stats else False
        ips = sorted(
            {
                addr.address
                for addr in addrs[name]
                if getattr(addr, "family", None) in (socket.AF_INET, socket.AF_INET6)
                and getattr(addr, "address", None)
                and not str(addr.address).startswith("127.")
                and str(addr.address) != "::1"
            }
        )
        if is_up or ips:
            snapshot.append((name, is_up, tuple(ips)))
    return tuple(snapshot)


class NetworkChangeTracker:
    """Coalesce interface flaps; failed enumeration breaks pending evidence."""

    def __init__(self, debounce_seconds: float = 5.0) -> None:
        self.debounce_seconds = debounce_seconds
        self.current: NetworkFingerprint | None = None
        self.pending: NetworkFingerprint | None = None
        self.pending_since = 0.0

    def observe(self, fingerprint: NetworkFingerprint | None, now: float) -> NetworkFingerprint | None:
        if fingerprint is None or fingerprint == self.current:
            self.pending = None
            return None
        if self.current is None:
            self.current = fingerprint
            return None
        if fingerprint != self.pending:
            self.pending, self.pending_since = fingerprint, now
        elif now - self.pending_since >= self.debounce_seconds:
            self.current, self.pending = fingerprint, None
            return fingerprint
        return None


class SystemResilienceMonitor(QObject):
    """Polls lightly in GUI loop to detect system sleep/wake and network changes."""

    system_resumed = pyqtSignal(float)
    network_changed = pyqtSignal(str)
    network_state_changed = pyqtSignal(object)  # True / False / None (unknown)

    def __init__(self, interval_ms: int = 5000, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._interval_ms = max(1000, int(interval_ms))
        self._timer = QTimer(self)
        self._timer.setInterval(self._interval_ms)
        self._timer.timeout.connect(self._poll)
        self._last_mono = time.monotonic()
        self._last_wall = time.time()
        self._last_net = network_interface_fingerprint()
        self._network_tracker = NetworkChangeTracker()
        self._network_tracker.observe(self._last_net, self._last_mono)

    def start(self) -> None:
        self._last_mono = time.monotonic()
        self._last_wall = time.time()
        self._last_net = network_interface_fingerprint()
        self._network_tracker = NetworkChangeTracker()
        self._network_tracker.observe(self._last_net, self._last_mono)
        if not self._timer.isActive():
            self._timer.start()

    def stop(self) -> None:
        self._timer.stop()

    def _poll(self) -> None:
        now_mono = time.monotonic()
        now_wall = time.time()
        gap = detect_sleep_gap(self._last_mono, self._last_wall, now_mono, now_wall)
        self._last_mono = now_mono
        self._last_wall = now_wall
        if gap is not None:
            self.system_resumed.emit(gap)

        current_net = network_interface_fingerprint()
        changed = self._network_tracker.observe(current_net, now_mono)
        if current_net is None:
            self.network_state_changed.emit(None)
        if changed is not None:
            self._last_net = changed
            online = any(up and ips for _name, up, ips in changed)
            self.network_state_changed.emit(online)
            # Never put interface names or addresses in persisted connection history.
            self.network_changed.emit("online" if online else "offline")
