"""The one window: what it may load, and when it locks the vault."""

import sys
from collections.abc import Callable, Iterable
from pathlib import Path

from PySide6.QtCore import QBuffer, QEvent, QFile, QIODevice, QObject, QUrl
from PySide6.QtGui import QCloseEvent, QColor, QContextMenuEvent, QKeySequence, QShortcut
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import (
    QWebEnginePage,
    QWebEnginePermission,
    QWebEngineProfile,
    QWebEngineScript,
    QWebEngineSettings,
    QWebEngineUrlRequestInfo,
    QWebEngineUrlRequestInterceptor,
    QWebEngineUrlRequestJob,
    QWebEngineUrlScheme,
    QWebEngineUrlSchemeHandler,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import QMainWindow, QMenu

from .bridge import Bridge

SCHEME = "lorexisvault"
ORIGIN = f"{SCHEME}://app"
START = f"{ORIGIN}/index.html"
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'none'; object-src 'none'"
)
_TYPES = {
    ".css": b"text/css",
    ".html": b"text/html",
    ".js": b"text/javascript",
    ".png": b"image/png",
    ".svg": b"image/svg+xml",
    ".txt": b"text/plain",
    ".woff2": b"font/woff2",
}
_BACKGROUND = "#0d1117"
"""Shown until the interface has painted."""


def register_scheme() -> None:
    """Call before the application object exists."""
    scheme = QWebEngineUrlScheme(SCHEME.encode())
    scheme.setSyntax(QWebEngineUrlScheme.Syntax.Host)
    # Script modules need a scheme that takes part in cross-origin checks.
    scheme.setFlags(QWebEngineUrlScheme.Flag.SecureScheme | QWebEngineUrlScheme.Flag.CorsEnabled)
    QWebEngineUrlScheme.registerScheme(scheme)


def is_bundled(url: QUrl) -> bool:
    """Whether an address belongs to the application."""
    return (
        url.isValid()
        and url.scheme() == SCHEME
        and url.authority(QUrl.ComponentFormattingOption.FullyEncoded) == "app"
    )


class Interface(QWebEngineUrlSchemeHandler):
    """Serves the files of the built interface, and nothing else.

    The list of files is made once, so no address can lead out of the
    directory.
    """

    def __init__(self, directory: Path, parent: QObject) -> None:
        super().__init__(parent)
        self.files = {
            f"/{path.relative_to(directory).as_posix()}": path
            for path in directory.rglob("*")
            if path.is_file() and path.suffix in _TYPES
        }

    def requestStarted(self, job: QWebEngineUrlRequestJob) -> None:  # noqa: N802
        url = job.requestUrl()
        path = self.files.get(url.path())
        if job.requestMethod() != b"GET":
            job.fail(QWebEngineUrlRequestJob.Error.RequestDenied)
        elif path is None or not is_bundled(url):
            job.fail(QWebEngineUrlRequestJob.Error.UrlNotFound)
        else:
            body = QBuffer(job)
            body.setData(self._content(path))
            body.open(QIODevice.OpenModeFlag.ReadOnly)
            job.reply(_TYPES[path.suffix], body)

    def _content(self, path: Path) -> bytes:
        content = path.read_bytes()
        if path.suffix != ".html":
            return content
        # Qt does not apply a policy that comes as a header of its own schemes.
        before, head, after = content.partition(b"<head>")
        if not head:
            raise ValueError("the page has no head for its policy")
        policy = f'<meta http-equiv="Content-Security-Policy" content="{CONTENT_SECURITY_POLICY}">'
        return before + head + policy.encode() + after


class _OnlyBundled(QWebEngineUrlRequestInterceptor):
    """Refuses every request that leaves the application."""

    def interceptRequest(self, info: QWebEngineUrlRequestInfo) -> None:  # noqa: N802
        if not is_bundled(info.requestUrl()):
            info.block(True)


class _Page(QWebEnginePage):
    def acceptNavigationRequest(  # noqa: N802
        self, url: QUrl | str, _: QWebEnginePage.NavigationType, __: bool
    ) -> bool:
        return is_bundled(QUrl(url))

    def createWindow(self, _: QWebEnginePage.WebWindowType) -> QWebEnginePage:  # noqa: N802
        return None  # type: ignore[return-value] # No page means no window.

    def chooseFiles(  # noqa: N802
        self, *_: object
    ) -> list[str]:
        return []

    def javaScriptConsoleMessage(self, *_: object) -> None:  # noqa: N802
        """A message could quote what the page holds, so it is not printed."""


class _View(QWebEngineView):
    def contextMenuEvent(self, event: QContextMenuEvent) -> None:  # noqa: N802
        """Offer editing only, without the browser's own entries."""
        action, request = QWebEnginePage.WebAction, self.lastContextMenuRequest()
        if request.isContentEditable():
            offered = [action.Undo, action.Redo, action.Cut, action.Copy, action.Paste]
            offered.append(action.SelectAll)
        elif request.selectedText():
            offered = [action.Copy]
        else:
            return
        menu = QMenu(self)
        menu.addActions([self.page().action(item) for item in offered])
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(event.globalPos())


def _web_channel_script() -> QWebEngineScript:
    """Qt's own client library, in the version that matches."""
    file = QFile(":/qtwebchannel/qwebchannel.js")
    if not file.open(QIODevice.OpenModeFlag.ReadOnly):
        raise RuntimeError("the web channel library is missing")
    script = QWebEngineScript()
    script.setName("qwebchannel")
    script.setSourceCode(bytes(file.readAll().data()).decode())
    script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
    script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
    script.setRunsOnSubFrames(False)
    return script


def _restrict(settings: QWebEngineSettings) -> None:
    attribute = QWebEngineSettings.WebAttribute
    for item in (
        attribute.AutoLoadIconsForPage,
        attribute.DnsPrefetchEnabled,
        attribute.ErrorPageEnabled,
        attribute.FullScreenSupportEnabled,
        attribute.HyperlinkAuditingEnabled,
        attribute.JavascriptCanAccessClipboard,
        attribute.JavascriptCanOpenWindows,
        attribute.JavascriptCanPaste,
        attribute.LocalContentCanAccessFileUrls,
        attribute.LocalContentCanAccessRemoteUrls,
        attribute.LocalStorageEnabled,
        attribute.NavigateOnDropEnabled,
        attribute.PdfViewerEnabled,
        attribute.PluginsEnabled,
        attribute.ScreenCaptureEnabled,
        attribute.WebGLEnabled,
    ):
        settings.setAttribute(item, False)


class Window(QMainWindow):
    """Shows the interface in a profile that stores nothing on the disk."""

    def __init__(self, directory: Path, bridge: Bridge) -> None:
        super().__init__()
        self.on_lock: Callable[[], None] = lambda: None
        """Called when the window was minimized or its page ended."""
        self.on_close: Callable[[], bool] = lambda: True
        """Called when the user closes the window. Returns whether it may
        close at once."""
        self.setWindowTitle("LorexisVault")
        self.resize(1180, 760)
        self.setMinimumSize(720, 520)

        # Without a name, nothing of it is written to the disk.
        profile = QWebEngineProfile(self)
        profile.setUrlRequestInterceptor(_OnlyBundled(profile))
        profile.installUrlSchemeHandler(SCHEME.encode(), Interface(directory, profile))
        profile.downloadRequested.connect(lambda download: download.cancel())
        self._profile = profile
        self._view = _View(self)
        self._page = page = _Page(profile, self._view)
        page.setBackgroundColor(QColor(_BACKGROUND))
        page.permissionRequested.connect(QWebEnginePermission.deny)
        page.renderProcessTerminated.connect(self._page_ended)
        _restrict(page.settings())
        channel = QWebChannel(page)
        channel.registerObject("bridge", bridge)
        page.setWebChannel(channel)
        page.scripts().insert(_web_channel_script())
        self._view.setPage(page)
        self._view.setAcceptDrops(False)
        self.setCentralWidget(self._view)
        self._add_zoom_keys()

    def load(self) -> None:
        self._page.load(QUrl(START))

    def dispose(self) -> None:
        """Delete the page before its profile, as Qt requires."""
        self._view.setPage(None)  # type: ignore[arg-type]
        self._page.deleteLater()

    def protect(self, hide: bool) -> None:
        """Ask the system to leave the window out of screen captures. Only
        Windows can do so."""
        if sys.platform == "win32":
            import ctypes

            exclude_from_capture, no_affinity = 0x11, 0
            affinity = exclude_from_capture if hide else no_affinity
            ctypes.WinDLL("user32").SetWindowDisplayAffinity(
                ctypes.c_void_p(int(self.winId())), affinity
            )

    def _add_zoom_keys(self) -> None:
        def add(keys: Iterable[QKeySequence], change: Callable[[float], float]) -> None:
            for key in keys:
                shortcut = QShortcut(key, self)
                shortcut.activated.connect(
                    lambda: self._page.setZoomFactor(change(self._page.zoomFactor()))
                )

        bound = QKeySequence.keyBindings
        zoom_in = [*bound(QKeySequence.StandardKey.ZoomIn), QKeySequence("Ctrl+=")]
        add(dict.fromkeys(zoom_in), lambda factor: min(factor * 1.1, 5.0))
        add(bound(QKeySequence.StandardKey.ZoomOut), lambda factor: max(factor / 1.1, 0.25))
        add([QKeySequence("Ctrl+0")], lambda _: 1.0)

    def _page_ended(self, *_: object) -> None:
        self.on_lock()
        self._page.load(QUrl(START))

    def changeEvent(self, event: QEvent) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and self.isMinimized():
            self.on_lock()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        if self.on_close():
            event.accept()
        else:
            event.ignore()
