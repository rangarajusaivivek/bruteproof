"""MOCK Splunk REST API for tests only. Answers searches from the reference engine,
so it tests the run script's plumbing, never Splunk's search semantics."""
import csv, io, os, re, sys, urllib.parse
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
STATE = Path(os.environ["MOCK_STATE"])
from detection.engine import parse, run_rules
from validate_rules import tuned_config
DS = {"linux": "v1", "linux_v2": "v2", "linux_v3": "v3"}
state = {"macro": "linux"}
def loaded(idx):
    f = STATE / f"loaded_{idx}"
    return f.read_text().strip() if f.exists() else None
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, body, code=200):
        self.send_response(code); self.end_headers(); self.wfile.write(body.encode())
    def do_GET(self): self.send("ok")
    def do_POST(self):
        q = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        if "conf-macros" in self.path:
            state["macro"] = re.search(r"index=(\S+)", q["definition"][0]).group(1); return self.send("ok")
        s = q["search"][0]
        if m := re.match(r'search index=(\S+) sourcetype="sshd:auth" \| stats count$', s):
            f = loaded(m.group(1)); n = len(parse(f)) if f else 0
            return self.send(f'"count"\n"{n}"\n')
        f = loaded(state["macro"])
        if "stats count by EventType" in s:
            ev = parse(f); fa = sum(e.result == "Failed" for e in ev)
            return self.send(f'"EventType","count"\n"Accepted password","{len(ev)-fa}"\n"Failed password","{fa}"\n')
        assert "append [ search" in s and "account_success_after_distributed_failures" in s, s[:200]
        ds = Path(f).parent
        out = io.StringIO(); w = csv.writer(out)
        w.writerow(["rule", "severity", "src_ip", "user", "first_alert", "first_alert_epoch", "hits", "detail"])
        for a in run_rules(parse(f), tuned_config(ds)):
            w.writerow([a.rule, a.severity, a.key[0], a.key[1] if len(a.key) > 1 else "*", "", a.first_ts.timestamp(), a.hits, a.detail])
        self.send(out.getvalue())
HTTPServer(("127.0.0.1", int(os.environ["MOCK_PORT"])), H).serve_forever()
