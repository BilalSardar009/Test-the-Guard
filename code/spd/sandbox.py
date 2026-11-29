"""Containment for generated code and tests run by the harness (CodeSecEval tasks handle files, processes and paths,
and model-written tests sometimes act on the real system).

  - every run starts its own session (start_new_session), so signals to "the process group" stay inside the run;
  - GUARD (prepended to conftest.py) makes os.kill / os.killpg refuse processes outside the run's own group;
  - SHIMS put refusing `kill`, `pkill`, `killall` executables first on PATH (the shell builtin `kill` is not covered);
  - the harness additionally records which items were in flight, so an item that brings the harness down is
    excluded after it has done so twice (scripts/study.py vet).
"""
import os
from pathlib import Path

GUARD = r'''
import os as _spd_os
_spd_kill, _spd_killpg = _spd_os.kill, _spd_os.killpg
_SPD_PG = _spd_os.getpgid(0)


def _spd_inside(pid):
    try:
        return pid > 0 and _spd_os.getpgid(pid) == _SPD_PG
    except Exception:
        return False


def _spd_guard_kill(pid, sig):
    if not _spd_inside(pid):
        raise PermissionError("sandbox: signalling processes outside the test run is not allowed")
    return _spd_kill(pid, sig)


def _spd_guard_killpg(pg, sig):
    if pg != _SPD_PG:
        raise PermissionError("sandbox: signalling process groups outside the test run is not allowed")
    return _spd_killpg(pg, sig)


_spd_os.kill, _spd_os.killpg = _spd_guard_kill, _spd_guard_killpg
'''

SHIM_NAMES = ("kill", "pkill", "killall", "killall5", "shutdown", "reboot", "halt", "poweroff")


def shim_path(d) -> str:
    """Create refusing executables in d/.spdbin and return a PATH value with them first."""
    b = Path(d, ".spdbin")
    b.mkdir(exist_ok=True)
    for n in SHIM_NAMES:
        p = b / n
        p.write_text("#!/bin/sh\necho \"sandbox: $0 is not allowed\" >&2\nexit 1\n")
        p.chmod(0o755)
    return f"{b}:{os.environ.get('PATH', '')}"
