# Replaces PyInstaller's own hook, which collects every QML module. The
# interface is a web page and uses none.
from PyInstaller.utils.hooks.qt import add_qt6_dependencies

hiddenimports, binaries, datas = add_qt6_dependencies(__file__)
