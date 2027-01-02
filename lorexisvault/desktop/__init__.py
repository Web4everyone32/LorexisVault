"""The desktop application: one window that shows the bundled interface.

The interface reaches the vault only through the commands in
:mod:`.commands`. ADR 0011 holds the rules. Only :mod:`.app`, :mod:`.bridge`,
:mod:`.dialogs`, :mod:`.system_clipboard`, and :mod:`.window` use Qt.
"""
