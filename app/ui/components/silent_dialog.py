"""Silent custom modal dialogs replacing QMessageBox so Windows never plays system alert sounds."""
from __future__ import annotations

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtGui import QPainter, QPaintEvent, QShowEvent
from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QBoxLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme
from app.ui.components.wheel_guard import install_tab_wheel_guard
from app.ui.i18n import LANG_EN, i18n, tr
from app.ui.widgets import repolish

StandardButton = QMessageBox.StandardButton


def _button_specs() -> tuple[tuple[StandardButton, str], ...]:
    if i18n.language == LANG_EN:
        return (
            (StandardButton.Yes, "Yes"),
            (StandardButton.No, "No"),
            (StandardButton.Ok, "OK"),
            (StandardButton.Cancel, "Cancel"),
            (StandardButton.Close, "Close"),
        )
    return (
        (StandardButton.Yes, "Да"),
        (StandardButton.No, "Нет"),
        (StandardButton.Ok, "ОК"),
        (StandardButton.Cancel, "Отмена"),
        (StandardButton.Close, "Закрыть"),
    )


class SilentDialog(QDialog):
    """Theme-aware QDialog base that never emits Windows MessageBeep/system sounds."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ReferenceModal")
        self.setWindowIcon(icons.app_icon())
        install_tab_wheel_guard(self)
        theme.apply_to_widget(self)
        theme.apply_window_titlebar(self)

    def paintEvent(self, event: QPaintEvent | None) -> None:  # noqa: N802
        # Anchor partial repaints to the same window-space brush as the main canvas.
        painter = QPainter(self)
        painter.fillRect(self.rect(), theme.workspace_brush())
        painter.end()

    def scroll_body(self, content: QLayout | QWidget) -> QScrollArea:
        """Only the form scrolls; decisions and dismissal stay outside the viewport."""
        if isinstance(content, QLayout):
            host = QWidget()
            content.setContentsMargins(0, 0, 4, 0)
            host.setLayout(content)
        else:
            host = content
        area = QScrollArea(self)
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setWidget(host)
        return area

    def content_bounds(self) -> QSize:
        """Usable logical pixels in the active work area and a normal visible owner."""
        screen = self.screen()
        size = screen.availableGeometry().size() if screen is not None else QSize(960, 720)
        size -= QSize(24, 56)  # leave the frame/title bar reachable
        parent = self.parentWidget()
        if parent is not None:
            owner = parent.window()
            if owner.isVisible() and owner.width() >= 420 and owner.height() >= 320:
                size = size.boundedTo(owner.size() - QSize(16, 30))
        return size.expandedTo(QSize(120, 120))

    def showEvent(self, event: QShowEvent | None) -> None:  # noqa: N802
        # Keep dialog shell spacing consistent without touching field-level layouts,
        # button defaults, required confirmations, or wizard-specific validation.
        layout = self.layout()
        if isinstance(layout, QBoxLayout) and self.objectName() == "ReferenceModal":
            margins = layout.contentsMargins()
            layout.setContentsMargins(min(margins.left(), 16), min(margins.top(), 14),
                                      min(margins.right(), 16), min(margins.bottom(), 14))
            if layout.spacing() > 10:
                layout.setSpacing(10)
        # QScrollArea.setWidget turns auto-fill back on. Reveal the canvas through
        # frameless form bodies, not through separately styled list/input panels.
        for area in self.findChildren(QScrollArea):
            if area.window() is self and not area.objectName() and area.frameShape() == QFrame.Shape.NoFrame:
                area.viewport().setAutoFillBackground(False)
                if (body := area.widget()) is not None:
                    body.setAutoFillBackground(False)
        for box in self.findChildren(QDialogButtonBox):
            if box.window() is not self:
                continue
            for role, name, text in (
                (QDialogButtonBox.StandardButton.Ok, "ModalPrimary", tr("modal.ok")),
                (QDialogButtonBox.StandardButton.Cancel, "ModalSecondary", tr("common.cancel")),
            ):
                button = box.button(role)
                if button is not None and not button.objectName():
                    button.setText(text)
                    button.setObjectName(name)
                    repolish(button)
        # Fit the initial client area, never shrink below required controls.
        size = self.size().boundedTo(self.content_bounds()).expandedTo(self.minimumSizeHint())
        if size != self.size():
            self.resize(size)
        install_tab_wheel_guard(self)
        super().showEvent(event)


class _MessageScroll(QScrollArea):
    """Compact for short confirmations, scroll only the body for long ones."""

    def sizeHint(self) -> QSize:  # noqa: N802
        body = self.widget()
        if body is None or body.layout() is None:
            return super().sizeHint()
        width = max(336, min(500, body.sizeHint().width()))
        height = body.layout().heightForWidth(width)
        return QSize(width, min(360, height if height >= 0 else body.sizeHint().height()))

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return QSize(1, 1)


class SilentMessageBox(SilentDialog):
    """Drop-in silent replacement for QMessageBox.warning/critical/information/question."""

    StandardButton = QMessageBox.StandardButton

    def __init__(
        self,
        *,
        kind: str,
        title: str,
        text: str,
        buttons: StandardButton = StandardButton.Ok,
        default_button: StandardButton = StandardButton.NoButton,
        informative_text: str = "",
        detailed_text: str = "",
        full_access: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setObjectName("ReferenceConfirmation")
        bounds = self.content_bounds()
        self.setMinimumWidth(min(380, bounds.width()))
        self.setMaximumWidth(min(640 if full_access else 560, bounds.width()))
        self.setMaximumHeight(bounds.height())
        self.setModal(True)
        self._clicked_button: StandardButton = StandardButton.NoButton
        self._buttons_map: dict[StandardButton, QPushButton] = {}
        self._custom_buttons: list[QPushButton] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(12)

        scroll = _MessageScroll(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        detail_layout = QVBoxLayout(content)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.setSpacing(10)
        detail_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        if full_access:
            self._add_full_access_summary(detail_layout)
            width = 624 if theme.manager().ui_font_size >= 16 else 560
            self.resize(min(width, bounds.width()), min(408 if width == 624 else 340, bounds.height()))
        else:
            body = QHBoxLayout()
            body.setSpacing(12)
            body.setAlignment(Qt.AlignmentFlag.AlignTop)

            icon_name, icon_color = {
                "warning": ("warning", theme.WARN),
                "critical": ("warning", theme.ERR),
                "question": ("shield", theme.ACCENT),
                "information": ("info", theme.ACCENT),
            }.get(kind, ("info", theme.ACCENT))

            icon_lbl = QLabel()
            icon_lbl.setPixmap(icons.vector_icon(icon_name, icon_color, 22).pixmap(22, 22))
            icon_lbl.setObjectName("ReferenceDialogIcon")
            icon_lbl.setFixedSize(36, 36)
            icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            body.addWidget(icon_lbl)

            text_col = QVBoxLayout()
            text_col.setSpacing(6)
            self.message_label = QLabel(text)
            self.message_label.setObjectName("ReferenceDialogHeadline" if informative_text else "ReferenceDialogMessage")
            self.message_label.setTextFormat(Qt.TextFormat.PlainText)
            self.message_label.setWordWrap(True)
            self.message_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            text_col.addWidget(self.message_label)

            if informative_text:
                self.info_label = QLabel(informative_text)
                self.info_label.setObjectName("ReferenceDialogMessage")
                self.info_label.setTextFormat(Qt.TextFormat.PlainText)
                self.info_label.setWordWrap(True)
                self.info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                text_col.addWidget(self.info_label)
            else:
                self.info_label = None

            body.addLayout(text_col, 1)
            detail_layout.addLayout(body)

        self.details_edit: QPlainTextEdit | None = None
        if detailed_text:
            from app.ui.components.modal_shell import CollapsibleSection

            sec = CollapsibleSection(tr("modal.details.toggle"), expanded=False, parent=self)
            details = QPlainTextEdit()
            details.setObjectName("ConsoleLog")
            details.setReadOnly(True)
            details.setPlainText(detailed_text)
            details.setMaximumHeight(160)
            sec.content_layout.addWidget(details)
            detail_layout.addWidget(sec)
            self.details_edit = details

        scroll.setWidget(content)
        root.addWidget(scroll, 1)

        from app.ui.components.cards import Divider
        root.addWidget(Divider())
        self._btn_row = QHBoxLayout()
        self._btn_row.setSpacing(8)
        self._btn_row.addStretch(1)

        for std_btn, label in sorted(_button_specs(), key=lambda spec: spec[0] in (StandardButton.Yes, StandardButton.Ok)):
            if buttons & std_btn:
                if full_access:
                    label = tr("security.profile.enable_full" if std_btn == StandardButton.Yes else "common.cancel")
                btn = QPushButton(label)
                if std_btn == StandardButton.Yes and kind in ("warning", "critical"):
                    btn.setObjectName("Danger")
                elif std_btn in (StandardButton.Yes, StandardButton.Ok) or full_access:
                    btn.setObjectName("ModalPrimary")
                else:
                    btn.setObjectName("ModalSecondary")
                btn.setMinimumHeight(34)
                btn.setMinimumWidth(84)
                btn.setAutoDefault(False)
                btn.clicked.connect(lambda _c=False, b=std_btn: self._finish_with(b))
                self._buttons_map[std_btn] = btn
                self._btn_row.addWidget(btn)

        if default_button != StandardButton.NoButton and default_button in self._buttons_map:
            self._buttons_map[default_button].setDefault(True)
            self._buttons_map[default_button].setFocus()
        elif StandardButton.No in self._buttons_map:
            self._buttons_map[StandardButton.No].setDefault(True)
            self._buttons_map[StandardButton.No].setFocus()
        elif StandardButton.Cancel in self._buttons_map:
            self._buttons_map[StandardButton.Cancel].setDefault(True)
            self._buttons_map[StandardButton.Cancel].setFocus()
        elif self._buttons_map:
            first = next(iter(self._buttons_map.values()))
            first.setDefault(True)

        root.addLayout(self._btn_row)

    def _add_full_access_summary(self, layout: QVBoxLayout) -> None:
        # Only the global policy switch opts in; per-client warnings retain their own scope.
        from app.ui.components.modal_shell import ModalHeaderBar, ModalNotice

        header = ModalHeaderBar(
            icon_name="", title=tr("security.profile.full_question"), subtitle=tr("security.profile.full_scope")
        )
        self.message_label = header.title_label
        self.info_label = header.subtitle_label
        layout.addWidget(header)
        risk = ModalNotice()
        risk.set_content(tr("security.profile.full_warning"), tr("security.profile.full_risk"))
        layout.addWidget(risk)
        facts = QGridLayout()
        facts.setHorizontalSpacing(20)
        facts.setVerticalSpacing(8)
        facts.setColumnStretch(1, 1)
        for row, keys in enumerate((("computer", "windows"), ("hosts", "ssh"))):
            for column, key in enumerate(keys):
                label = QLabel(tr(f"security.profile.full_{key}"))
                label.setObjectName("ModalNoticeDetail" if column == 0 else "ReferenceDialogMessage")
                label.setTextFormat(Qt.TextFormat.PlainText)
                label.setWordWrap(True)
                facts.addWidget(label, row, column)
        layout.addLayout(facts)
        note = QLabel(tr("security.profile.full_rights"))
        note.setObjectName("ModalNoticeDetail")
        note.setWordWrap(True)
        layout.addWidget(note)

    def showEvent(self, event: QShowEvent | None) -> None:  # noqa: N802
        super().showEvent(event)
        # A scroll viewport can otherwise take initial focus from the safe default.
        for button in self._buttons_map.values():
            if button.isDefault():
                button.setFocus(Qt.FocusReason.OtherFocusReason)
                break

    def _finish_with(self, button: StandardButton) -> None:
        self._clicked_button = button
        if button in (StandardButton.Yes, StandardButton.Ok):
            self.accept()
        else:
            self.reject()

    def result_button(self) -> StandardButton:
        if self._clicked_button != StandardButton.NoButton:
            return self._clicked_button
        if StandardButton.Cancel in self._buttons_map:
            return StandardButton.Cancel
        if StandardButton.No in self._buttons_map:
            return StandardButton.No
        if StandardButton.Close in self._buttons_map:
            return StandardButton.Close
        return StandardButton.NoButton

    def button(self, which: StandardButton) -> QPushButton | None:
        """Return the QPushButton corresponding to a StandardButton, if present."""
        return self._buttons_map.get(which)

    @classmethod
    def _show(
        cls,
        *,
        kind: str,
        parent: QWidget | None,
        title: str,
        text: str,
        buttons: StandardButton,
        default_button: StandardButton,
        informative_text: str = "",
        detailed_text: str = "",
        full_access: bool = False,
    ) -> StandardButton:
        dlg = cls(
            kind=kind,
            title=title,
            text=text,
            buttons=buttons,
            default_button=default_button,
            informative_text=informative_text,
            detailed_text=detailed_text,
            full_access=full_access,
            parent=parent,
        )
        dlg.exec()
        return dlg.result_button()

    @classmethod
    def warning(
        cls,
        parent: QWidget | None,
        title: str,
        text: str,
        buttons: StandardButton = StandardButton.Ok,
        default_button: StandardButton = StandardButton.NoButton,
        *,
        informative_text: str = "",
        detailed_text: str = "",
        full_access: bool = False,
    ) -> StandardButton:
        return cls._show(
            kind="warning",
            parent=parent,
            title=title,
            text=text,
            buttons=buttons,
            default_button=default_button,
            informative_text=informative_text,
            detailed_text=detailed_text,
            full_access=full_access,
        )

    @classmethod
    def critical(
        cls,
        parent: QWidget | None,
        title: str,
        text: str,
        buttons: StandardButton = StandardButton.Ok,
        default_button: StandardButton = StandardButton.NoButton,
        *,
        informative_text: str = "",
        detailed_text: str = "",
    ) -> StandardButton:
        return cls._show(
            kind="critical",
            parent=parent,
            title=title,
            text=text,
            buttons=buttons,
            default_button=default_button,
            informative_text=informative_text,
            detailed_text=detailed_text,
        )

    @classmethod
    def information(
        cls,
        parent: QWidget | None,
        title: str,
        text: str,
        buttons: StandardButton = StandardButton.Ok,
        default_button: StandardButton = StandardButton.NoButton,
        *,
        informative_text: str = "",
        detailed_text: str = "",
    ) -> StandardButton:
        return cls._show(
            kind="information",
            parent=parent,
            title=title,
            text=text,
            buttons=buttons,
            default_button=default_button,
            informative_text=informative_text,
            detailed_text=detailed_text,
        )

    @classmethod
    def question(
        cls,
        parent: QWidget | None,
        title: str,
        text: str,
        buttons: StandardButton = StandardButton.Yes | StandardButton.No,
        default_button: StandardButton = StandardButton.No,
        *,
        informative_text: str = "",
        detailed_text: str = "",
    ) -> StandardButton:
        return cls._show(
            kind="question",
            parent=parent,
            title=title,
            text=text,
            buttons=buttons,
            default_button=default_button,
            informative_text=informative_text,
            detailed_text=detailed_text,
        )

    @classmethod
    def confirm(
        cls,
        parent: QWidget | None,
        title: str,
        headline: str,
        body: str,
        *,
        accept_label: str | None = None,
        cancel_label: str | None = None,
    ) -> bool:
        eff_accept = accept_label or ("Continue" if i18n.language == LANG_EN else "Продолжить")
        eff_cancel = cancel_label or ("Cancel" if i18n.language == LANG_EN else "Отмена")
        dlg = cls(
            kind="question",
            title=title,
            text=headline,
            buttons=StandardButton.NoButton,
            default_button=StandardButton.NoButton,
            informative_text=body,
            parent=parent,
        )
        accepted = {"ok": False}
        accept_btn = QPushButton(eff_accept)
        accept_btn.setObjectName("ManagementPrimary")
        cancel_btn = QPushButton(eff_cancel)
        cancel_btn.setObjectName("ManagementAction")
        for button in (cancel_btn, accept_btn):
            button.setMinimumHeight(34)
            button.setMinimumWidth(84)
            button.setAutoDefault(False)

        def on_accept() -> None:
            accepted["ok"] = True
            dlg.accept()

        accept_btn.clicked.connect(on_accept)
        cancel_btn.clicked.connect(dlg.reject)
        dlg._btn_row.addWidget(cancel_btn)
        dlg._btn_row.addWidget(accept_btn)
        cancel_btn.setDefault(True)
        cancel_btn.setFocus()
        dlg.exec()
        return accepted["ok"]
