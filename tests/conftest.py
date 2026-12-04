"""The service root on ``sys.path``, so every launch form runs the same suite.

``pytest`` starts the interpreter with the directory holding its console script — ``.venv/bin`` —
as the first entry of ``sys.path``, and its default prepend import mode then adds each test
module's own base directory: ``tests/``, the first directory above a test module without an
``__init__.py``. Neither of them is the service root, so the test modules' ``from app.main import
...`` fails when the suite is launched as ``pytest``, which is the form the AAP and the runbook
name. Launched as ``python -m pytest`` the same suite runs, because that form begins with the
working directory — the service root — already on the path.

This module is imported before any test module in its directory, so putting that same absolute
path at the front of ``sys.path`` here makes the console-script form resolve ``app`` as the
``python -m pytest`` form does. The entry is added only when it is absent, so a launch that
already carries the service root keeps exactly the path it has today, whether it received it from
the working directory or from ``PYTHONPATH``.
"""

import sys
from pathlib import Path

SERVICE_ROOT = str(Path(__file__).resolve().parents[1])

if SERVICE_ROOT not in sys.path:
    sys.path.insert(0, SERVICE_ROOT)
