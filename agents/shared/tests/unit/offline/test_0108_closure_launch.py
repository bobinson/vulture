"""0108 S3: the real launch of ``check --types cwe`` stays light (design §4.6, P15).

Go starts ``<python> -I -c <BOOTSTRAP> <n> <dir_1> ... <dir_n> <args>``. This
test runs that launch with ``sys.path`` = shared, cwe, xss, cbom on a 3-file
fixture and checks, from inside the child:

- it works: exit 0, one ``vulture-check/1`` report, the cwe engine without
  error;
- none of the server stack (the S2 module list) is loaded by the run;
- no name lookup and no IP connect happens.

``requires_engine("cwe")`` skips only after a fast rollback; before the engine
exists the test runs and fails.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from shared.testing.offline_engines import requires_engine
from tests.support.isolated_child import SERVER_STACK, agent_dirs
from tests.unit.offline._support import BOOTSTRAP, SCHEMA, child_env, write

_PROBE = """\
import sys, json, atexit, socket
def _vulture_probe(ev, a):
    if ev == 'socket.getaddrinfo' or (
        ev == 'socket.connect' and a[0].family in (socket.AF_INET, socket.AF_INET6)
    ):
        open({net!r}, 'a').write(ev + ' ' + repr(a[1:]) + '\\n')
atexit.register(lambda: open({modules!r}, 'w').write(json.dumps(sorted(sys.modules))))
sys.addaudithook(_vulture_probe)
"""

FILES = {
    "app/main.py": "def main():\n    return 1\n",
    "app/util.py": "def add(a, b):\n    return a + b\n",
    "lib/text.py": "def upper(s):\n    return s.upper()\n",
}


def test_cwe(neutral_dir: Path) -> None:
    requires_engine("cwe")
    root = neutral_dir / "repo"
    for rel, text in FILES.items():
        write(root, rel, text)
    probe = neutral_dir / "probe"
    probe.mkdir()
    net, modules = probe / "net.log", probe / "modules.json"
    code = _PROBE.format(net=str(net), modules=str(modules)) + BOOTSTRAP
    dirs = agent_dirs("shared", "cwe", "xss", "cbom")
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            code,
            str(len(dirs)),
            *dirs,
            "--types",
            "cwe",
            "--root",
            str(root),
        ],
        cwd=str(neutral_dir),
        env=child_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["schema"] == SCHEMA
    assert [(e["type"], e["errors"]) for e in report["engines"]] == [("cwe", [])], proc.stderr
    assert report["files_selected"] == 3
    loaded = {name.split(".")[0] for name in json.loads(modules.read_text())}
    assert "cwe_agent" in loaded
    assert sorted(set(SERVER_STACK) & loaded) == [], "the cwe run loaded the server stack"
    assert not net.exists() or net.read_text() == "", net.read_text()
