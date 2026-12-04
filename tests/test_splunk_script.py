"""Plumbing test for tools/splunk_lab_run.sh against a MOCK Splunk (tests/mock_splunk/).
It proves the script loads each dataset once, extracts the [all_alerts] search, saves the
exports and runs the checker. It does NOT test Splunk's search semantics -- only a run
against real Splunk (LAB.md) does that."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MOCK = ROOT / "tests" / "mock_splunk"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def test_splunk_lab_script_against_mock(tmp_path):
    port = free_port()
    env = dict(os.environ, MOCK_STATE=str(tmp_path), MOCK_PORT=str(port), SPLUNK_HOME=str(tmp_path),
               SPLUNK_CLI=str(MOCK / "splunk"), SPLUNK_USER="admin", SPLUNK_PASS="x",
               SPLUNK_MGMT=f"http://127.0.0.1:{port}", SPLUNK_LAB_OUT=str(tmp_path / "out"))
    srv = subprocess.Popen([sys.executable, str(MOCK / "server.py")], env=env)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close(); break
            except OSError:
                time.sleep(0.1)
        for _ in range(2):  # second run must not double-load
            r = subprocess.run(["bash", str(ROOT / "tools/splunk_lab_run.sh")], env=env,
                               capture_output=True, text=True, timeout=120)
            assert r.returncode == 0, r.stdout + r.stderr
            assert "PASS" in r.stdout
        assert (tmp_path / "cli.log").read_text().count("add oneshot") == 3
        for ds in ("v1", "v2", "v3"):
            assert (tmp_path / "out" / f"all_alerts_{ds}.csv").exists()
        assert "MOCK" in (tmp_path / "out" / "splunk_version.txt").read_text()
    finally:
        srv.terminate()
    assert not (ROOT / "results" / "splunk").exists(), "a test must never write fake Splunk results into the repo"
