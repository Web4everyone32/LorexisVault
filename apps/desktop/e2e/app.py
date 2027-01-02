"""The application with a debugging port, for the end-to-end test.

Packages do not contain this file. The application itself drops the variable
that opens the port.
"""

import os
import sys
from pathlib import Path

if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).parents[3]))

from lorexisvault.desktop.app import end_process, start

os.environ["QTWEBENGINE_REMOTE_DEBUGGING"] = f"127.0.0.1:{int(os.environ['LOREXIS_E2E_PORT'])}"
Path(os.environ["LOREXIS_E2E_PID"]).write_text(str(os.getpid()))
end_process(start(sys.argv[:1]))
