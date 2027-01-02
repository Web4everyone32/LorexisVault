"""Collects the third-party notices that Qt publishes for its libraries.

    python scripts/qt_notices.py

Writes packaging/licenses/qt.txt. The wheels of Qt for Python do not contain
these texts, so this is the one script that needs a network. Run it after every
Qt update and review the difference; scripts/notices.py refuses a file for
another version.
"""

import html
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from pathlib import Path
from urllib.parse import urljoin

OUTPUT = Path(__file__).parents[1] / "packaging" / "licenses" / "qt.txt"
SITE = "https://doc.qt.io/"
INDEXES = ("qt-6/licenses-used-in-qt.html", "qt-6/qtwebengine-licensing.html")
# Modules that the packages contain. Pages of other modules are left out.
MODULES = {
    "qtcore",
    "qtdbus",
    "qtgui",
    "qtimageformats",
    "qtnetwork",
    "qtopengl",
    "qtpositioning",
    "qtprintsupport",
    "qtqml",
    "qtquick",
    "qtquickcontrols",
    "qtserialport",
    "qtsvg",
    "qttest",
    "qtwaylandcompositor",
    "qtwebchannel",
    "qtwebengine",
    "qtwidgets",
}
GITHUB = "https://raw.githubusercontent.com/"
# Pages that Qt links but does not have, by the end of their names, and where
# the license is instead.
ELSEWHERE = {
    "-dav1d-is-an-av1-decoder.html": "https://code.videolan.org/videolan/dav1d/-/raw/master/COPYING",
    "-libavif-library-for-encoding-and-decoding-avif-files.html": (
        f"{GITHUB}AOMediaCodec/libavif/main/LICENSE"
    ),
    "-libpng.html": f"{GITHUB}pnggroup/libpng/libpng16/LICENSE",
    "-nvidia-control-x-extension-library.html": (
        f"{GITHUB}NVIDIA/nvidia-settings/main/src/libXNVCtrl/NVCtrl.h"
    ),
    "-re2-an-efficient-principled-regular-expression-library.html": (
        f"{GITHUB}google/re2/main/LICENSE"
    ),
}


def fetch(address: str) -> tuple[str, str]:
    request = urllib.request.Request(address, headers={"User-Agent": "notices-collector"})
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return answer.url, answer.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        # Reported with every other one at the end.
        return address, f"HTTP {error.code}"


def plain(markup: str) -> str:
    """The text of a page's article, with the line breaks of its blocks."""
    markup = re.sub(r"(?is)<(script|style|nav)\b.*?</\1>", "", markup)
    pieces = re.split(r"(?is)(<pre\b.*?</pre>)", markup)
    for index, piece in enumerate(pieces):
        if index % 2 == 0:
            piece = re.sub(r"\s+", " ", piece)
            piece = re.sub(r"(?i)</(p|h\d|li|tr|div|table)>|<br\s*/?>", "\n", piece)
        pieces[index] = html.unescape(re.sub(r"<[^>]*>", "", piece))
    lines = (line.rstrip() for line in "\n".join(pieces).splitlines())
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
    return html.unescape(text)


def main() -> None:
    qt = version("PySide6_Essentials")
    pages: dict[str, str] = {}
    for index in INDEXES:
        address, markup = fetch(SITE + index)
        # The list of the browser engine names no version.
        found = re.search(r"Qt (\d+\.\d+\.\d+)", markup)
        if found[1] != qt if found else "webengine" not in index:
            sys.exit(f"error: {address} describes Qt {found and found[1]}, not {qt}")
        for name in re.findall(r'href="([^"#]*(?:attribution|3rdparty)[^"#]*\.html)"', markup):
            page = urljoin(address, name)
            module = page.rsplit("/", 1)[1].split("-", 1)[0]
            for end, other in ELSEWHERE.items():
                if module == "qtwebengine" and page.endswith(end):
                    page = other
            if module in MODULES:
                pages[page.rsplit("/", 1)[1]] = page
    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(fetch, (pages[name] for name in sorted(pages))))
    missing = [address for address, markup in answers if markup.startswith("HTTP ")]
    if missing:
        sys.exit("error: not found:\n" + "\n".join(missing))
    texts = []
    rule = "-" * 78
    for address, markup in answers:
        if address in ELSEWHERE.values():
            # Of source code only the comment at its start.
            text = markup.split("*/")[0] if address.endswith(".h") else markup
            texts.append(f"{rule}\n{address}\n\n{text.strip()}")
            continue
        title = re.search(r'(?is)<h1 class="title"[^>]*>(.*?)</h1>(.*)', markup)
        if title is None:
            sys.exit(f"error: {address} has another layout")
        body = re.split(r'(?i)<!-- @@@|<div class="[^"]*(?:footer|copyright)', title[2])[0]
        text = plain(body).removeprefix("Project Homepage").strip()
        if len(text) < 80:
            sys.exit(f"error: {address} has no text")
        texts.append(f"{rule}\n{plain(title[1])}\n{address}\n\n{text}")
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    head = (
        f"Third-party code in Qt {qt} and Qt WebEngine, as published by The Qt Company\n"
        f"at {SITE}. The engine contains parts of Chromium.\n\n"
    )
    OUTPUT.write_text(head + "\n\n".join(texts) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {OUTPUT.name}: {len(texts)} notices for Qt {qt}")


if __name__ == "__main__":
    main()
