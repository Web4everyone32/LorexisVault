"""The real window and browser engine, without a screen.

Needs the built interface: run ``npm run build`` in ``apps/desktop`` first.
"""

import json
import os
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from lorexisvault.application import LockReason, SecretText

REQUIRED = os.environ.get("LOREXIS_REQUIRE_DESKTOP_CHECKS") == "1"
"""Fail instead of skipping if something is missing."""

if not REQUIRED:
    pytest.importorskip("PySide6.QtWebEngineWidgets")

# ruff: noqa: E402
from PySide6.QtCore import QByteArray, QCoreApplication, QEvent, QUrl
from PySide6.QtNetwork import QHostAddress, QTcpServer
from PySide6.QtWidgets import QApplication

from lorexisvault.desktop import app as desktop
from lorexisvault.desktop.window import START, is_bundled

pytestmark = pytest.mark.xdist_group("qt")


def wait[T](what: str, check: Callable[[], T], seconds: float = 4) -> T:
    """Run the event loop until ``check`` returns something true."""
    end = time.monotonic() + seconds
    while not (value := check()):
        assert time.monotonic() < end, f"timed out waiting for {what}"
        QCoreApplication.processEvents()
        time.sleep(0.005)
    return value


class Running:
    """The application as it starts, with settings in a directory of its own."""

    def __init__(self) -> None:
        self.app = desktop.App()
        self.page = self.app.window._page
        self.app.start()
        self.wait_for_interface()

    def wait_for_interface(self) -> None:
        wait("the interface", lambda: self.run("return !!document.querySelector('main h1')"))

    def run(self, body: str) -> Any:
        """The result of an asynchronous function in the page."""
        answers: list[str] = []
        self.page.runJavaScript(
            f"""(async () => {{{body}}})().then(
                (value) => {{ window.testAnswer = JSON.stringify([value ?? null]); }},
                (error) => {{ window.testAnswer = JSON.stringify(["error: " + error]); }});"""
        )

        def read() -> bool:
            self.page.runJavaScript("window.testAnswer ?? ''", 0, answers.append)
            return any(answers)

        wait("an answer of the page", read)
        self.page.runJavaScript("delete window.testAnswer")
        return json.loads(next(filter(None, answers)))[0]


@pytest.fixture(scope="module")
def running(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Running]:
    if not REQUIRED and not desktop.INTERFACE.is_dir():
        pytest.skip("the interface is not built")
    with pytest.MonkeyPatch.context() as patch:
        home = tmp_path_factory.mktemp("home")
        for name in ("APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
            patch.setenv(name, str(home))
        patch.setenv("QT_QPA_PLATFORM", "offscreen")
        desktop.clean_environment()
        desktop._prepare_engine()
        application = QApplication(["test"])
        running = Running()
        yield running
        running.app.window.hide()
        running.app.window.dispose()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        application.processEvents()


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        (START, True),
        ("lorexisvault://app/assets/a.js", True),
        ("lorexisvault://other/index.html", False),
        ("lorexisvault://app@other/index.html", False),
        ("lorexisvault://user@app/index.html", False),
        ("lorexisvault://app:80/index.html", False),
        ("https://app/index.html", False),
        ("file:///index.html", False),
        ("data:text/html,x", False),
        ("about:blank", False),
        ("", False),
    ],
)
def test_only_the_bundled_address_counts_as_ours(address: str, expected: bool) -> None:
    assert is_bundled(QUrl(address)) is expected


def test_the_page_reaches_the_service(running: Running) -> None:
    assert running.run("return document.querySelector('main').textContent").count("vault")
    assert running.run("return Object.keys(window.qt)") == ["webChannelTransport"]


def test_the_page_sees_one_object_with_one_method(running: Running) -> None:
    members = running.run(
        """return new Promise((done) => new QWebChannel(window.qt.webChannelTransport, (channel) =>
            done([Object.keys(channel.objects), Object.keys(channel.objects.bridge)])));"""
    )
    objects, names = members
    assert objects == ["bridge"]
    helpers = {"propertyUpdate", "signalEmitted", "unwrapProperties", "unwrapQObject"}
    # What Qt itself gives every object.
    helpers |= {"deleteLater", "destroyed", "objectName", "objectNameChanged"}
    own = {name.split("(")[0] for name in names if not name.startswith("__")} - helpers
    assert own == {"call", "replied", "happened"}


def test_the_policy_of_the_page_is_enforced(running: Running) -> None:
    found = running.run(
        """const refused = [];
        const hear = ({ effectiveDirective }) => refused.push(effectiveDirective);
        document.addEventListener("securitypolicyviolation", hear);
        const script = document.createElement("script");
        script.textContent = "window.inlineRan = true";
        const style = document.createElement("style");
        style.textContent = "body { --inline: 1 }";
        document.head.append(script, style);
        await fetch("/index.html").catch(() => null);
        new Image().src = "data:image/png;base64,AAAA";
        const frame = document.createElement("iframe");
        frame.src = "/index.html";
        document.body.append(frame);
        await new Promise((next) => setTimeout(next, 200));
        for (const added of [script, style, frame]) added.remove();
        return [window.inlineRan ?? false, [...new Set(refused)].sort()];"""
    )
    assert found == [
        False,
        ["connect-src", "frame-src", "img-src", "script-src-elem", "style-src-elem"],
    ]


def test_nothing_is_requested_from_elsewhere(running: Running) -> None:
    # A server on this computer, which the engine could reach if it tried.
    server = QTcpServer()
    assert server.listen(QHostAddress(QHostAddress.SpecialAddress.LocalHost))
    host = f"127.0.0.1:{server.serverPort()}"
    running.run(
        f"""
        new Image().src = "http://{host}/";
        const frame = document.createElement("iframe");
        frame.src = "http://{host}/";
        const link = document.createElement("link");
        link.rel = "preconnect";
        link.href = "http://{host}/";
        document.body.append(frame, link);
        await fetch("http://{host}/").catch(() => null);
        navigator.sendBeacon("http://{host}/");
        try {{ new WebSocket("ws://{host}/") }} catch {{}}
        const urls = ["turn:{host}?transport=tcp"];
        const peer = new RTCPeerConnection({{
            iceServers: [{{ urls, username: "a", credential: "b" }}],
        }});
        peer.createDataChannel("x");
        await peer.setLocalDescription();
        await new Promise((next) => setTimeout(next, 500));
        for (const added of [frame, link]) added.remove();
        peer.close();"""
    )
    # The same through the engine, which no content policy covers.
    running.page.load(QUrl(f"http://{host}/"))
    running.page.download(QUrl(f"http://{host}/"), "file")
    end = time.monotonic() + 1
    wait("a moment", lambda: time.monotonic() > end)
    assert not server.hasPendingConnections()
    assert running.page.url() == QUrl(START)
    server.close()


def test_the_page_cannot_leave_or_open_windows(running: Running) -> None:
    assert running.run("return window.open('/index.html') === null") is True
    running.run("location.href = 'data:text/html,left'; return 1")
    running.run("location.href = 'file:///'; return 1")
    assert running.page.url() == QUrl(START)
    missing = running.app.window._page.profile().urlSchemeHandler(QByteArray(b"file"))
    assert missing is None


def test_only_known_files_are_served(running: Running) -> None:
    handler = running.page.profile().urlSchemeHandler(QByteArray(b"lorexisvault"))
    files: dict[str, Path] = handler.files  # type: ignore[attr-defined]
    assert "/index.html" in files
    for path in files.values():
        assert path.is_relative_to(desktop.INTERFACE)


def test_the_browser_keeps_nothing(running: Running) -> None:
    profile = running.page.profile()
    assert profile.isOffTheRecord()
    assert running.run("try { return typeof localStorage } catch { return 'refused' }") in {
        "refused",
        "object",
    }
    held = running.run("try { return localStorage?.length ?? 0 } catch { return 0 }")
    assert held == 0


def test_a_lock_reaches_the_page_as_an_event(running: Running) -> None:
    running.run(
        """window.heard = [];
        return new Promise((done) => new QWebChannel(window.qt.webChannelTransport, (channel) => {
            channel.objects.bridge.happened.connect((...values) => window.heard.push(values));
            done(true);
        }));"""
    )
    running.app.bridge.notify(LockReason.IDLE)
    wait("the event", lambda: running.run("return window.heard.length"))
    assert running.run("return window.heard") == [["session-locked", '"idle"']]


def test_minimizing_locks_only_if_the_user_asked_for_that(running: Running, tmp_path: Path) -> None:
    shell, window = running.app.shell, running.app.window
    shell.choose_new_vault(tmp_path / "main.lvault")
    shell.create_vault(SecretText("synthetic passphrase"))
    window.showMinimized()
    QCoreApplication.processEvents()
    time.sleep(0.2)
    assert shell.unlocked
    window.showNormal()
    settings = running.run(
        """const transport = window.qt.webChannelTransport;
        return new Promise((done) => new QWebChannel(transport, (channel) => {
            const { bridge } = channel.objects;
            bridge.replied.connect((number, succeeded, value) => {
                if (number === -1) {
                    const settings = { ...JSON.parse(value), lockOnMinimize: true };
                    bridge.call(-2, "settings_set", JSON.stringify({ settings }));
                } else if (number === -2) done([succeeded, JSON.parse(value).lockOnMinimize]);
            });
            bridge.call(-1, "settings_get", "{}");
        }));"""
    )
    assert settings == [True, True]
    assert shell.unlocked
    window.showMinimized()
    wait("the lock", lambda: not shell.unlocked)
    window.showNormal()


def test_closing_locks_before_the_window_is_gone(running: Running) -> None:
    """Near the end, because it ends the application."""
    quit_: list[bool] = []
    application = QCoreApplication.instance()
    assert application is not None
    application.aboutToQuit.connect(lambda: quit_.append(True))
    shell = running.app.shell
    shell.unlock(SecretText("synthetic passphrase"))
    assert not running.app.window.close()
    assert running.app.window.isHidden()
    wait("the lock", lambda: not shell.unlocked)


def test_locking_goes_on_if_the_page_deletes_the_bridge(running: Running) -> None:
    running.run(
        """const transport = window.qt.webChannelTransport;
        return new Promise((done) => new QWebChannel(transport, (channel) => {
            channel.objects.bridge.deleteLater();
            setTimeout(done, 200);
        }));"""
    )
    shell = running.app.shell
    shell.unlock(SecretText("synthetic passphrase"))
    shell.lock()
    assert not shell.unlocked


if sys.platform == "win32":

    def test_the_debugging_variables_are_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
        for name in ("QTWEBENGINE_REMOTE_DEBUGGING", "QTWEBENGINE_CHROMIUM_FLAGS"):
            monkeypatch.setenv(name, "1")
        desktop.clean_environment()
        assert not [name for name in os.environ if "WEBENGINE" in name]
