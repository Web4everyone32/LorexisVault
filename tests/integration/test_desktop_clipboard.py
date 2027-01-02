"""When copied values leave the clipboard."""

import sys
import time

import pytest

from lorexisvault.desktop.clipboard import Cleared, UnavailableError

from .desktop import Clipboard

LIMIT = 30


@pytest.fixture
def clip() -> Clipboard:
    return Clipboard()


def test_clears_after_the_limit(clip: Clipboard) -> None:
    clip.keeper.copy("synthetic", LIMIT)
    clip.clock.pass_(29)
    assert clip.keeper.tick() is Cleared.NOTHING
    assert clip.board.holds("synthetic")
    clip.clock.pass_(1)
    assert clip.keeper.tick() is Cleared.REMOVED
    assert clip.board.holds(None)
    assert clip.keeper.tick() is Cleared.NOTHING


def test_a_newer_copy_restarts_the_time(clip: Clipboard) -> None:
    clip.keeper.copy("first", LIMIT)
    clip.clock.pass_(20)
    clip.keeper.copy("second", LIMIT)
    clip.clock.pass_(20)
    assert clip.keeper.tick() is Cleared.NOTHING
    clip.clock.pass_(10)
    assert clip.keeper.tick() is Cleared.REMOVED


def test_leaves_another_programs_contents_alone(clip: Clipboard) -> None:
    clip.keeper.copy("synthetic", LIMIT)
    clip.board.contents = "someone else"
    clip.clock.pass_(30)
    assert clip.keeper.tick() is Cleared.REPLACED
    assert clip.board.holds("someone else")
    # An image or an empty clipboard has no text.
    clip.keeper.copy("synthetic", LIMIT)
    clip.board.contents = None
    assert clip.keeper.clear() is Cleared.REPLACED


def test_never_reads_the_clipboard_without_a_copy(clip: Clipboard) -> None:
    clip.board.contents = "someone else"
    clip.clock.pass_(1000)
    assert clip.keeper.tick() is Cleared.NOTHING
    assert clip.keeper.clear() is Cleared.NOTHING
    assert clip.board.reads == 0
    assert clip.board.holds("someone else")


def test_time_asleep_counts(clip: Clipboard) -> None:
    clip.keeper.copy("synthetic", LIMIT)
    clip.clock.sleep(3600)
    assert clip.keeper.tick() is Cleared.REMOVED
    # Setting the clock back does not extend the limit.
    clip.keeper.copy("synthetic", LIMIT)
    clip.clock.pass_(LIMIT)
    clip.clock.set_back(7200)
    assert clip.keeper.tick() is Cleared.REMOVED


def test_retries_while_the_clipboard_is_held(clip: Clipboard) -> None:
    clip.keeper.copy("synthetic", LIMIT)
    clip.board.refuse = True
    assert clip.keeper.clear() is Cleared.FAILED
    assert clip.keeper.tick() is Cleared.FAILED
    clip.board.refuse = False
    assert clip.keeper.tick() is Cleared.REMOVED


def test_a_failed_copy_leaves_nothing_behind(clip: Clipboard) -> None:
    clip.board.fail_after_set = True
    with pytest.raises(UnavailableError):
        clip.keeper.copy("synthetic", LIMIT)
    assert clip.board.holds(None)


def test_a_refused_copy_still_clears_the_older_one(clip: Clipboard) -> None:
    clip.keeper.copy("first", LIMIT)
    clip.board.refuse = True
    with pytest.raises(UnavailableError):
        clip.keeper.copy("second", LIMIT)
    assert clip.board.holds("first")
    clip.board.refuse = False
    assert clip.keeper.tick() is Cleared.REMOVED


def test_recognises_text_cut_at_a_nul(clip: Clipboard) -> None:
    clip.keeper.copy("before\0after", LIMIT)
    clip.board.contents = "before"
    assert clip.keeper.clear() is Cleared.REMOVED


def test_the_keeper_does_not_keep_the_value(clip: Clipboard) -> None:
    clip.keeper.copy("synthetic", LIMIT)
    assert "synthetic" not in repr(vars(clip.keeper))


if sys.platform == "win32":
    import ctypes

    def test_a_held_clipboard_is_reported_soon(monkeypatch: pytest.MonkeyPatch) -> None:
        # Without touching the contents of the real clipboard.
        from lorexisvault.desktop import system_clipboard

        class Held:
            def OpenClipboard(self, _: object) -> int:  # noqa: N802
                return 0

        monkeypatch.setattr(system_clipboard, "_user32", Held())
        board = system_clipboard.WindowsBoard()
        start = time.monotonic()
        for use in (board.text, board.clear, lambda: board.set("synthetic")):
            with pytest.raises(UnavailableError):
                use()
        assert time.monotonic() - start < 5
        assert ctypes.sizeof(ctypes.c_wchar) == 2
