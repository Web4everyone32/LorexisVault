"""The platform's own file dialogs."""

from concurrent.futures import Future
from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QWidget

from .files import FileKind
from .gui_thread import GuiThread


class NativeDialogs:
    """Opened on the GUI thread, which stays free while the caller waits."""

    def __init__(self, gui: GuiThread, window: QWidget) -> None:
        self._gui = gui
        self._window = window

    def open(self, kind: FileKind, title: str) -> Path | None:
        return self._ask(kind, title, None, kind.extensions)

    def save(self, kind: FileKind, title: str, name: str) -> Path | None:
        return self._ask(kind, title, f"{name}.{kind.extensions[0]}", kind.extensions[:1])

    def _ask(
        self, kind: FileKind, title: str, name: str | None, extensions: tuple[str, ...]
    ) -> Path | None:
        answer: Future[Path | None] = Future()

        def show() -> None:
            dialog = QFileDialog(self._window, title)
            if name is None:
                dialog.setFileMode(QFileDialog.FileMode.ExistingFile)
            else:
                dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
                dialog.selectFile(name)
            patterns = " ".join(f"*.{extension}" for extension in extensions)
            dialog.setNameFilters([f"{kind.label} ({patterns})", "All files (*)"])

            def finished(accepted: int) -> None:
                chosen = dialog.selectedFiles() if accepted else []
                answer.set_result(Path(chosen[0]) if chosen else None)
                dialog.deleteLater()

            dialog.finished.connect(finished)
            dialog.open()

        self._gui.call(show)
        return answer.result()
