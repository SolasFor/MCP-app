"""Owner-selected document and local, non-persistent review receipts."""
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from PyQt6.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox, QDialogButtonBox, QFrame, QLabel, QPlainTextEdit, QPushButton,
    QSizePolicy, QVBoxLayout, QWidget,
)

from app.ui.components.modal_shell import ModalHeaderBar, ProfileForm
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentDialog
from app.ui.i18n import tr
from backend.codex_review import (
    DOCUMENTS, LOCAL, QUESTIONS, RECEIPT_SECONDS, CodexReviews, Grant, ReviewLease, Runner,
    review_document,
)
from backend.workspaces.manager import WorkspaceManager
from backend.workspaces.models import WorkspaceProfile


class OwnerReviews(QObject):
    changed = pyqtSignal(object, arguments=["owner"])

    def __init__(
        self, manager: WorkspaceManager, *, runner: Runner | None = None,
        approvals: Callable[[], Any] = lambda: None, parent: QObject | None = None,
    ):
        super().__init__()
        if parent is not None:
            QObject.setParent(self, parent)
        self.manager = manager
        self.approvals = approvals
        self.lease = ReviewLease(manager)
        self.grant: Grant | None = None
        self.receipt: dict = {}
        self.brief = ""
        # No live adapter is registered. Injected runners are for isolated fixtures only.
        self.simulated = runner is not None
        self.service = CodexReviews(manager, lambda _: self.grant, runner, live=self._owner_live)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    def _owner_live(self, _actor: object) -> bool:
        execution = self.approvals()
        return execution is None or not execution.emergency_stopped()

    def start(self, profile: WorkspaceProfile, document: str, brief: str) -> None:
        if self.receipt.get("state") in ("accepted", "running"):
            return
        self.brief = brief
        self.grant = Grant.bind(profile, LOCAL, document, expires=time.time() + RECEIPT_SECONDS)
        try:
            receipt = self.service.call(LOCAL, profile.workspace_id, "start", brief=brief)
        except (OSError, KeyError, RuntimeError, ValueError):
            receipt = {"state": "unavailable"}
        self.receipt = dict(receipt, workspace_id=profile.workspace_id, document=document)
        self.timer.start(700 if "review_id" in self.receipt else 12000)
        self.changed.emit(self)

    def _get(self, operation: str) -> dict:
        return self.service.call(LOCAL, self.receipt["workspace_id"], operation, review_id=self.receipt["review_id"])

    def refresh(self) -> None:
        try:
            current = self._get("status")
        except (OSError, KeyError, RuntimeError, ValueError):
            self.clear()
            return
        if current != self.receipt:
            self.receipt = current
            self.changed.emit(self)
        if current["state"] not in ("accepted", "running"):
            self.timer.setInterval(2500)

    def result(self, review_id: str) -> str:
        if not review_id or review_id != self.receipt.get("review_id"):
            return ""
        try:
            return self._get("result").get("answer", "")
        except (OSError, KeyError, RuntimeError, ValueError):
            self.clear()
            return ""

    def clear(self) -> None:
        self.timer.stop()
        self.grant = None
        self.receipt = {}
        self.service.discard()
        self.changed.emit(None)

    def revoke(self) -> None:
        self.clear()
        self.lease.revoke()

    def shutdown(self) -> None:
        self.timer.stop()
        self.service.close()
        self.grant = None
        self.receipt = {}


def _label(text: str) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def _document_view() -> QPlainTextEdit:
    view = QPlainTextEdit()
    view.setReadOnly(True)
    view.setAccessibleName(tr("codex.document"))
    view.setTabChangesFocus(True)
    view.setFixedHeight(104)
    view.hide()
    return view


class ReviewDialog(SilentDialog):
    def __init__(self, owner: OwnerReviews, profile: WorkspaceProfile, parent: QWidget | None = None):
        super().__init__(parent)
        self.owner = owner
        self.profile = profile
        self.setWindowTitle(tr("codex.title"))
        self.resize(550, 474)
        layout = ProfileForm(self, ModalHeaderBar(
            title=self.windowTitle(), subtitle=profile.workspace_id, icon_name="bot", parent=self,
        ))
        form = layout.section(tr("codex.scope"))
        self.document = SafeComboBox()
        self.document.addItems(list(DOCUMENTS))
        self.document.setAccessibleName(tr("codex.document"))
        form.addRow(tr("codex.document"), self.document)
        self.brief = SafeComboBox()
        self.brief.setAccessibleName(tr("codex.question"))
        for key in QUESTIONS:
            self.brief.addItem(tr("codex.question." + key), key)
        form.addRow(tr("codex.question"), self.brief)
        self.client = SafeComboBox()
        self.client.setAccessibleName(tr("codex.client"))
        self.client.addItem(tr("codex.local"), "")
        for client in profile.allowed_clients:
            self.client.addItem(client, client)
        self.client.currentIndexChanged.connect(self._selection)
        if profile.allowed_clients and profile.allow_oauth_clients:
            form.addRow(tr("codex.client"), self.client)
        else:
            self.client.hide()
        self.preview = QPushButton(tr("codex.preview"))
        self.preview.clicked.connect(self._preview)
        self.sample = _document_view()
        form.addRow(self.preview)
        form.addRow(self.sample)
        self.document.currentIndexChanged.connect(self._selection)
        self.brief.currentIndexChanged.connect(self._selection)
        self.result_button = QPushButton(tr("codex.result"))
        self.result_button.clicked.connect(self._result)
        self._showing_answer = False
        form.addRow(self.result_button)
        self.hint = _label("")
        self.hint.setObjectName("ModalHint")
        form.addRow(self.hint)
        self.enable = QCheckBox(tr("codex.enable"))
        self.enable.toggled.connect(self._update)
        form.addRow(self.enable)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close = buttons.button(QDialogButtonBox.StandardButton.Close)
        if close is not None:
            close.setText(tr("common.close"))
        self.start = QPushButton(tr("codex.start"))
        buttons.addButton(self.start, QDialogButtonBox.ButtonRole.ActionRole)
        self.start.clicked.connect(self._start)
        self.revoke = QPushButton(tr("codex.clear"))
        buttons.addButton(self.revoke, QDialogButtonBox.ButtonRole.ActionRole)
        self.revoke.clicked.connect(self._revoke)
        buttons.rejected.connect(self.reject)
        layout.add_actions(buttons)
        self.owner.changed.connect(self._status)
        self._selection()

    def _matches_selection(self) -> bool:
        return (not self.client.currentData() and self.owner.receipt.get("workspace_id") == self.profile.workspace_id
                and self.owner.receipt.get("document") == self.document.currentText()
                and self.owner.brief == self.brief.currentData())

    def _result(self) -> None:
        if not self._matches_selection() or self.owner.receipt.get("state") != "completed":
            return
        result = self.owner.result(self.owner.receipt.get("review_id", ""))
        self._showing_answer = bool(result)
        self.sample.setPlainText(result)
        self.sample.setVisible(bool(result))

    def _selection(self) -> None:
        self._showing_answer = False
        self.sample.clear()
        self.sample.hide()
        self.enable.setChecked(False)
        remote = bool(self.client.currentData())
        self.brief.setEnabled(not remote)
        self.start.setText(tr("codex.allow" if remote else "codex.start"))
        self._status(self.owner)

    def _status(self, owner: OwnerReviews | None) -> None:
        state = self.owner.service.readiness()
        if owner and self._matches_selection():
            state = owner.receipt["state"]
        self.result_button.setVisible(state == "completed")
        if self._showing_answer and state != "completed":
            self.sample.clear()
            self.sample.hide()
            self._showing_answer = False
        if state == "ready" and self.client.currentData():
            state = "remote"
        hint = tr("codex.state." + state)
        if self.owner.simulated:
            hint = tr("codex.simulated") + " " + hint
        self.hint.setText(hint)
        self._update()

    def _update(self) -> None:
        active = self.owner.receipt.get("state") in ("running", "accepted")
        enabled = self.owner.service.readiness() == "ready" and self.profile.enabled and not active
        self.enable.setEnabled(enabled)
        self.start.setEnabled(enabled and self.enable.isChecked())
        self.revoke.setVisible(bool(self.owner.receipt) or self.owner.lease.directory.is_dir())

    def _preview(self) -> None:
        self._showing_answer = False
        try:
            grant = Grant.bind(self.profile, LOCAL, self.document.currentText(), expires=time.time() + 5)
            snapshot = review_document(self.owner.manager, grant)
            self.sample.setPlainText(snapshot["content"])
            note = tr("codex.preview_note") + (" " + tr("codex.partial") if snapshot["truncated"] else "")
            if self.owner.service.readiness() == "unsupported":
                note += " " + tr("codex.state.unsupported")
            self.hint.setText(note)
            self.sample.show()
        except (KeyError, OSError, ValueError, RuntimeError):
            self.sample.clear()
            self.sample.hide()
            self.hint.setText(tr("codex.state.unavailable"))

    def _start(self) -> None:
        if not self.start.isEnabled() or self.owner.service.readiness() != "ready":
            return
        self.enable.setChecked(False)
        client = self.client.currentData()
        if not client:
            self.owner.start(self.profile, self.document.currentText(), self.brief.currentData())
            return
        try:
            self.owner.lease.enable(self.profile, self.owner.approvals(), client, self.document.currentText())
            self.hint.setText(tr("codex.state.permitted"))
            self._update()
        except (OSError, KeyError, ValueError, RuntimeError):
            self.hint.setText(tr("codex.state.unavailable"))

    def _revoke(self) -> None:
        try:
            self.owner.revoke()
            self.enable.setChecked(False)
            self._selection()
        except (OSError, KeyError, ValueError, RuntimeError):
            self.hint.setText(tr("codex.state.unavailable"))


class ReviewCard(QFrame):
    """Read result only on a deliberate click and only while the original grant is live."""
    resized = pyqtSignal(arguments=[])

    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.owner: OwnerReviews | None = None
        self.uid = ""
        self.setObjectName("IslandPanel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 5, 8, 5)
        layout.setSpacing(4)
        self.status = _label("")
        self.status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.details = QPushButton()
        self.details.setCheckable(True)
        self.details.toggled.connect(self._toggle)
        self.answer = _document_view()
        self.answer.setAccessibleName(tr("codex.result"))
        layout.addWidget(self.status)
        layout.addWidget(self.details)
        layout.addWidget(self.answer)
        self.hide()

    def sync(self, owner: OwnerReviews | None) -> None:
        self.owner = owner
        current = owner.receipt if owner else {}
        if not current or self.uid != current.get("review_id"):
            self.collapse()
        self.uid = current.get("review_id", "")
        if not current:
            self.status.clear()
            self.status.setAccessibleName("")
            self.hide()
            return
        name = tr("codex.simulated") if owner and owner.simulated else "Codex"
        text = name + " · " + current["workspace_id"] + " / " + current["document"]
        text += "\n" + tr("codex.state." + current["state"])
        if current.get("truncated"):
            text += "\n" + tr("codex.partial")
        self.status.setText(text)
        self.status.setAccessibleName(text)
        self.answer.setAccessibleName(tr("codex.result"))
        self.details.setText(tr("codex.result"))
        self.details.setVisible(current["state"] == "completed")

    def collapse(self) -> None:
        self.details.setChecked(False)
        self.answer.clear()
        self.answer.hide()

    def _toggle(self, expanded: bool) -> None:
        result = self.owner.result(self.uid) if expanded and self.owner else ""
        self.answer.setPlainText(result)
        self.answer.setVisible(bool(result))
        self.resized.emit()
