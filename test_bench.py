"""Vérifie bench.py de bout en bout contre un faux serveur OpenAI en streaming. `python test_bench.py`"""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import bench


class FakeLLM(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if body["model"] == "boom":
            self.send_error(500)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        time.sleep(0.05)  # "prefill"
        for _ in range(body["max_tokens"]):
            self.wfile.write(b'data: {"choices":[{"delta":{"content":"x"}}]}\n\n')
            time.sleep(0.002)
        usage = {"prompt_tokens": len(body["messages"][0]["content"].split()), "completion_tokens": body["max_tokens"]}
        self.wfile.write(f'data: {json.dumps({"choices": [], "usage": usage})}\n\ndata: [DONE]\n\n'.encode())

    def log_message(self, *a):
        pass


srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeLLM)
threading.Thread(target=srv.serve_forever, daemon=True).start()
args = SimpleNamespace(url=f"http://127.0.0.1:{srv.server_port}/v1", model="m", api_key=None, timeout=10,
                       no_ignore_eos=False, requests=8, slo_ttft=500, slo_tpot=50, gpu_ssh=None, label="t")

assert bench.pct([1, 2, 3, 4, 5], 50) == 3 and bench.pct([7], 99) == 7 and bench.pct([], 50) is None

r = bench.run_point(args, "chat_court", 200, 20, 4, 1.0)
assert r["errors"] == 0 and r["out_tok_mean"] == 20, r
assert 50 <= r["ttft_p50_ms"] < 400 and r["tpot_p50_ms"] < 50, r
assert r["slo_pct"] == 100 and r["out_tok_s"] > 0 and set(r) <= set(bench.FIELDS), r

args.model = "boom"
r = bench.run_point(args, "chat_court", 200, 20, 2, 1.0)
assert r["errors"] == r["requests"] and r["slo_pct"] == 0 and "500" in r["first_error"], r
# Export Excel : CSV d'une mesure réussie + une ratée -> xlsx bien formé, capacité calculée.
import csv, os, tempfile, zipfile
import xml.etree.ElementTree as ET
import to_excel

ok_row = bench.run_point(SimpleNamespace(**{**vars(args), "model": "m"}), "chat_court", 200, 20, 4, 1.0)
d = tempfile.mkdtemp()
with open(os.path.join(d, "r.csv"), "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=bench.FIELDS)
    w.writeheader()
    w.writerows([ok_row, r])
x = to_excel.convert([os.path.join(d, "r.csv")], os.path.join(d, "r.xlsx"))
with zipfile.ZipFile(x) as z:
    for n in z.namelist():
        ET.fromstring(z.read(n))  # XML valide
cap = to_excel.capacity([{k: to_excel.num(v) for k, v in row.items()} for row in csv.DictReader(open(os.path.join(d, "r.csv"), encoding="utf-8"))], 95)
by_model = {c[3]: c for c in cap[1:]}
assert by_model["m"][7] == 4 and by_model["boom"][7] == 0, cap
print("OK")
