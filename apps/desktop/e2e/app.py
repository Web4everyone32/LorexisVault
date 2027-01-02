"""The application with a debugging port, for the end-to-end test.

Packages do not contain this file. The application itself drops the variable
that opens the port.
"""

import os
import sys
import traceback
from pathlib import Path

if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).parents[3]))

from lorexisvault.desktop import commands
from lorexisvault.desktop.app import end_process, start

_run = commands.Commands._run


def _reported(self: commands.Commands, name: str, arguments: str) -> object:
    """Say why a command failed, which the application never does. The vaults
    of this test are synthetic."""
    try:
        return _run(self, name, arguments)
    except Exception as error:
        print(f"{name} failed:", file=sys.stderr)
        cause: BaseException | None = error
        while cause is not None:
            # Also the causes that the application left out on purpose.
            traceback.print_exception(cause, chain=False)
            cause = cause.__context__
        raise


commands.Commands._run = _reported  # type: ignore[method-assign]

os.environ["QTWEBENGINE_REMOTE_DEBUGGING"] = f"127.0.0.1:{int(os.environ['LOREXIS_E2E_PORT'])}"
Path(os.environ["LOREXIS_E2E_PID"]).write_text(str(os.getpid()))
end_process(start(sys.argv[:1]))
