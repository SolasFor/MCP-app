"""Qt coordinator owning the single UpdateManager, startup auto-check timer, and worker cleanup."""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Callable

from PyQt6.QtCore import QObject, QTimer, pyqtSignal

from app.config import Settings
from app.paths import user_data_dir
from app.ui.i18n import tr
from app.updater.manager import UpdateCheckSnapshot, UpdateManager
from app.updater.models import UpdateBlockReason, UpdateState


class UpdateUiController(QObject):
    """Thread-safe controller bridging a single UpdateManager to startup lifecycle and SettingsPage."""

    snapshot_changed = pyqtSignal(object)
    progress_changed = pyqtSignal(int, int)
    checking_started = pyqtSignal()
    download_started = pyqtSignal()
    status_message = pyqtSignal(str, str)

    _snapshot_ready = pyqtSignal(object)
    _progress_ready = pyqtSignal(int, int)

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        config_root: Path | None = None,
        quit_for_update_callback: Callable[[], None] | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._settings = settings or Settings()
        self._config_root = Path(config_root) if config_root else user_data_dir()
        self._quit_for_update_callback = quit_for_update_callback
        self.update_manager = UpdateManager(self._settings, self._config_root)

        self._lock = threading.Lock()
        self._pending_threads: set[threading.Thread] = set()
        self._shutting_down = False
        self._in_flight = False

        self._startup_timer = QTimer(self)
        self._startup_timer.setSingleShot(True)
        self._startup_timer.timeout.connect(self.maybe_run_startup_auto_check)

        self._snapshot_ready.connect(self._on_worker_snapshot)
        self._progress_ready.connect(self._on_worker_progress)

    @property
    def is_shutting_down(self) -> bool:
        return self._shutting_down

    def snapshot(self) -> UpdateCheckSnapshot:
        return self.update_manager.snapshot()

    def evaluate_block_reason(self) -> str:
        return self.update_manager.evaluate_block_reason()

    def schedule_startup_auto_check(self, delay_ms: int = 4000) -> None:
        if self._shutting_down:
            return
        self._startup_timer.start(max(0, int(delay_ms)))

    def maybe_run_startup_auto_check(self) -> None:
        if self._shutting_down:
            return
        if self.update_manager.should_auto_check():
            self.checking_started.emit()
            self._spawn_worker(lambda: self.update_manager.check_for_updates(force=False))

    def check_for_updates(self, *, force: bool = True) -> bool:
        if self._shutting_down:
            return False
        self.checking_started.emit()
        return self._spawn_worker(lambda: self.update_manager.check_for_updates(force=force))

    def download_staged_update(self) -> bool:
        if self._shutting_down:
            return False
        self.download_started.emit()
        return self._spawn_worker(
            lambda: self.update_manager.download_and_stage(
                on_progress=self._emit_progress_from_worker,
            )
        )

    def cancel_download(self) -> None:
        self.update_manager.cancel()

    def request_restart_and_install(self) -> bool:
        if self._shutting_down or self._quit_for_update_callback is None:
            return False
        snap = self.update_manager.snapshot()
        if snap.state != UpdateState.READY_TO_INSTALL:
            return False
        self._quit_for_update_callback()
        return True

    def set_auto_flags(
        self,
        *,
        auto_check: bool,
        auto_download: bool,
        want_auto_install: bool,
    ) -> bool:
        """Persist auto-update flags while enforcing N02 fail-closed trust gate on auto-install."""
        self._settings.update_auto_check = bool(auto_check)
        self._settings.update_auto_download = bool(auto_download)
        reason = self.update_manager.evaluate_block_reason()
        rejected = bool(want_auto_install) and reason != UpdateBlockReason.OK
        if rejected:
            self._settings.update_auto_install = False
            self.status_message.emit(
                tr("automation.updater.blocked", reason=tr(f"automation.updater.reason.{reason}")),
                "warn",
            )
        else:
            self._settings.update_auto_install = bool(want_auto_install)
        try:
            self._settings.save()
        except OSError:
            pass
        if not self._shutting_down:
            self.snapshot_changed.emit(self.update_manager.snapshot())
        return not rejected

    def _emit_progress_from_worker(self, done: int, total: int) -> None:
        if not self._shutting_down:
            self._progress_ready.emit(int(done), int(total))

    def _spawn_worker(self, fn: Callable[[], UpdateCheckSnapshot]) -> bool:
        with self._lock:
            if self._shutting_down or self._in_flight:
                return False
            self._in_flight = True

        def _worker() -> None:
            try:
                snap = fn()
            except Exception as exc:  # noqa: BLE001
                cur = self.update_manager.snapshot()
                snap = UpdateCheckSnapshot(
                    state=UpdateState.FAILED,
                    current_version=cur.current_version,
                    install_type=cur.install_type,
                    block_reason=getattr(exc, "code", UpdateBlockReason.NETWORK_POLICY),
                    block_detail=str(exc),
                )
            with self._lock:
                self._in_flight = False
                self._pending_threads.discard(threading.current_thread())
                should_emit = not self._shutting_down
            if should_emit:
                self._snapshot_ready.emit(snap)

        th = threading.Thread(target=_worker, daemon=True, name="mcp-updater-ui")
        with self._lock:
            self._pending_threads.add(th)
        th.start()
        return True

    def _on_worker_progress(self, done: int, total: int) -> None:
        if not self._shutting_down:
            self.progress_changed.emit(done, total)

    def _on_worker_snapshot(self, snap: object) -> None:
        if self._shutting_down or not isinstance(snap, UpdateCheckSnapshot):
            return
        self.snapshot_changed.emit(snap)
        if (
            snap.state == UpdateState.AVAILABLE
            and self._settings.update_auto_download
            and snap.block_reason == UpdateBlockReason.OK
        ):
            self.download_staged_update()

    def shutdown(self, timeout: float = 1.5) -> None:
        """Stop timers, cancel any in-flight HTTP download, and wait for workers cleanly."""
        with self._lock:
            if self._shutting_down and not self._pending_threads:
                return
            self._shutting_down = True
            threads = list(self._pending_threads)
        self._startup_timer.stop()
        self.update_manager.cancel()
        for th in threads:
            if th.is_alive():
                th.join(timeout=max(0.1, float(timeout)))
