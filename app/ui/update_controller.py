"""Qt coordinator owning the single UpdateManager, manual update actions and worker cleanup."""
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
        self._startup_pending = self._settings.update_check_on_startup is True
        self._startup_in_flight = False

        self._install_after_download = False

        self._snapshot_ready.connect(self._on_worker_snapshot)
        self._progress_ready.connect(self._on_worker_progress)

    @property
    def is_shutting_down(self) -> bool:
        return self._shutting_down

    def snapshot(self) -> UpdateCheckSnapshot:
        return self.update_manager.snapshot()

    def evaluate_block_reason(self) -> str:
        return self.update_manager.evaluate_block_reason()

    def _cancel_startup_timer(self) -> None:
        self._startup_timer.stop()
        self._startup_pending = False

    def set_startup_check(self, enabled: bool) -> bool:
        """Persist explicit check-only consent. Enabling takes effect next launch."""
        if self._shutting_down:
            return False
        if not enabled:
            self._cancel_startup_timer()
            if self._startup_in_flight:
                self.update_manager.cancel()
        old = self._settings.update_check_on_startup
        self._settings.update_check_on_startup = enabled
        try:
            self._settings.save()
        except OSError:
            self._settings.update_check_on_startup = old
            return False
        return True

    def schedule_startup_auto_check(self, delay_ms: int = 4000) -> None:
        if self._startup_pending and not self._shutting_down and not self._startup_timer.isActive():
            self._startup_timer.start(max(0, delay_ms))

    def maybe_run_startup_auto_check(self) -> None:
        if not self._startup_pending:
            return
        self._cancel_startup_timer()
        if self._shutting_down or self._in_flight or self._settings.update_check_on_startup is not True:
            return
        self._startup_in_flight = self._spawn_worker(lambda: self.update_manager.check_for_updates(force=False))
        if self._startup_in_flight:
            self.checking_started.emit()

    def check_for_updates(self, *, force: bool = True) -> bool:
        if self._shutting_down or not force or self._in_flight:
            return False
        self._cancel_startup_timer()
        self.checking_started.emit()
        return self._spawn_worker(lambda: self.update_manager.check_for_updates(force=True))

    def download_staged_update(self, *, install_after: bool = False) -> bool:
        if self._shutting_down or self._in_flight:
            return False
        self._cancel_startup_timer()
        self._install_after_download = install_after
        self.download_started.emit()
        started = self._spawn_worker(
            lambda: self.update_manager.download_and_stage(
                on_progress=self._emit_progress_from_worker,
            )
        )
        if not started:
            self._install_after_download = False
        return started

    def cancel_download(self) -> None:
        self._install_after_download = False
        self.update_manager.cancel()

    def request_restart_and_install(self) -> bool:
        if self._shutting_down or self._in_flight or self._quit_for_update_callback is None:
            return False
        snap = self.update_manager.snapshot()
        if (snap.state != UpdateState.READY_TO_INSTALL or snap.manifest is None
                or self.evaluate_block_reason() != UpdateBlockReason.OK):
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
        """Legacy flags never grant consent to check, download or install."""
        self._settings.update_auto_check = False
        self._settings.update_auto_download = False
        self._settings.update_auto_install = False
        return not (auto_check or auto_download or want_auto_install)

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
                    latest_version=cur.latest_version,
                    changelog=cur.changelog,
                    install_type=cur.install_type,
                    block_reason=getattr(exc, "code", UpdateBlockReason.NETWORK_POLICY),
                    block_detail=str(exc),
                    manifest=cur.manifest,
                    reported_version=cur.reported_version,
                )
            with self._lock:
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
        with self._lock:
            self._in_flight = False
            startup = self._startup_in_flight
            self._startup_in_flight = False
            install = self._install_after_download
            self._install_after_download = False
        self.snapshot_changed.emit(snap)
        if startup:
            if (self._settings.update_check_on_startup is True and snap.state == UpdateState.AVAILABLE
                    and snap.manifest is not None and snap.latest_version == snap.manifest.version):
                self.status_message.emit(tr("settings.updates.notice", version=snap.latest_version), "info")
            return
        if install and snap.state == UpdateState.READY_TO_INSTALL:
            self.request_restart_and_install()

    def shutdown(self, timeout: float = 1.5) -> None:
        """Cancel any in-flight HTTP download and wait for workers cleanly."""
        self._cancel_startup_timer()
        with self._lock:
            if self._shutting_down and not self._pending_threads:
                return
            self._shutting_down = True
            threads = list(self._pending_threads)
        self._install_after_download = False
        self.update_manager.cancel()
        for th in threads:
            if th.is_alive():
                th.join(timeout=max(0.1, float(timeout)))
