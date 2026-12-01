#!/usr/bin/env python3
"""Benchmark d'un serveur d'inférence OpenAI-compatible (vLLM, SGLang, llama.cpp, litellm...).

Python 3.9+, stdlib uniquement : tourne sur Windows comme sur Linux.

    python bench.py --url http://IP:8000/v1 --model Qwen/Qwen3-14B
    python bench.py --url ... --model ... --scenarios chat_court --concurrency 1,8,32 \
        --gpu-ssh user@IP --label "vllm 0.11 fp8"

Pour chaque scénario x concurrence : TTFT / TPOT / ITL / E2E (P50/P90/P95/P99), débits,
erreurs, % de requêtes dans le SLO, et GPU (via nvidia-smi en SSH). Résultats ajoutés à results.csv.
"""
import argparse
import csv
import json
import os
import random
import statistics
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import to_excel

SCENARIOS = {  # nom: (tokens en entrée, tokens en sortie)
    "chat_court": (200, 200),
    "chat_long": (2000, 500),
    "rag": (8000, 800),
    "generation_longue": (500, 2000),
}
METRICS = [f"{m}_p{p}_ms" for m in ("ttft", "tpot", "itl", "e2e") for p in (50, 90, 95, 99)]
FIELDS = ("date label server gpu_name model scenario concurrency in_tok_mean out_tok_mean requests errors duration_s "
          "req_s out_tok_s total_tok_s slo_pct goodput_req_s").split() + METRICS + (
          "gpu_n gpu_util_pct vram_max_mib vram_total_mib power_w_total temp_max_c out_tok_per_w first_error").split()
VOCAB = ("the server model token request answer data time system value network memory cache "
         "user query result batch queue process thread vector layer weight input output").split()


def pct(values, p):
    """Percentile p (0-100), interpolation linéaire. None si vide."""
    if not values:
        return None
    if len(values) == 1:
        return values[0]
    return statistics.quantiles(values, n=100, method="inclusive")[p - 1]


def make_prompt(n_words):
    # Préfixe aléatoire : chaque prompt est unique, le prefix caching ne fausse pas le TTFT.
    words = [str(random.random())] + random.choices(VOCAB, k=max(1, int(n_words)))
    return "Continue this text with a long story. " + " ".join(words)


# Pas de proxy : sous Windows la détection de proxy d'urllib ajoute jusqu'à ~1 s au TTFT.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def one_request(args, prompt, max_tokens):
    body = {"model": args.model, "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens, "temperature": 0, "stream": True,
            "stream_options": {"include_usage": True}}
    if not args.no_ignore_eos:
        body["ignore_eos"] = True  # force la longueur de sortie (vLLM, SGLang, llama.cpp)
    headers = {"Content-Type": "application/json"}
    if args.api_key:
        headers["Authorization"] = f"Bearer {args.api_key}"
    req = urllib.request.Request(args.url.rstrip("/") + "/chat/completions",
                                 data=json.dumps(body).encode(), headers=headers)
    t0 = time.perf_counter()
    stamps, usage = [], None
    try:
        with OPENER.open(req, timeout=args.timeout) as resp:
            for line in resp:
                if not line.startswith(b"data:"):
                    continue
                data = line[5:].strip()
                if data == b"[DONE]":
                    break
                chunk = json.loads(data)
                usage = chunk.get("usage") or usage
                for choice in chunk.get("choices") or []:
                    delta = choice.get("delta") or {}
                    # reasoning_content : modèles "thinking" (Qwen3, DeepSeek-R1...)
                    if delta.get("content") or delta.get("reasoning_content") or delta.get("reasoning"):
                        stamps.append(time.perf_counter())
    except Exception as e:  # HTTP 4xx/5xx, timeout, connexion coupée, JSON invalide
        return {"ok": False, "error": repr(e)[:200]}
    if not stamps:
        return {"ok": False, "error": "aucun token reçu"}
    e2e = time.perf_counter() - t0
    ttft = stamps[0] - t0
    out_tok = (usage or {}).get("completion_tokens") or len(stamps)
    return {"ok": True, "ttft": ttft, "e2e": e2e, "out_tok": out_tok,
            "in_tok": (usage or {}).get("prompt_tokens") or 0,
            "tpot": (e2e - ttft) / (out_tok - 1) if out_tok > 1 else None,
            "itl": [b - a for a, b in zip(stamps, stamps[1:])]}


class GpuSampler:
    """nvidia-smi -l 1 sur l'hôte (en SSH ou local) pendant le run."""
    QUERY = "name,index,utilization.gpu,memory.used,memory.total,power.draw,temperature.gpu"

    def __init__(self, target):
        cmd = ["nvidia-smi", f"--query-gpu={self.QUERY}", "--format=csv,noheader,nounits", "-l", "1"]
        if target != "local":
            cmd = ["ssh", "-o", "BatchMode=yes", target] + cmd
        self.rows, self.name = [], ""
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            # "[N/A]" (mémoire unifiée DGX Spark / GB10...) -> None
            vals = [v.strip() for v in line.split(",")]
            if len(vals) == 7:
                self.name = vals[0]
                self.rows.append([float(v) if v.replace(".", "", 1).isdigit() else None for v in vals[1:]])

    def stop(self):
        self.proc.terminate()
        col = lambda i: [r[i] for r in self.rows if r[i] is not None]
        n_gpu = len(set(col(0))) or 1
        mean = lambda xs: round(statistics.fmean(xs), 1) if xs else None
        power = mean(col(4))
        return {"gpu_name": f"{n_gpu}x {self.name}" if n_gpu > 1 else self.name,
                "gpu_n": n_gpu, "gpu_util_pct": mean(col(1)),
                "vram_max_mib": max(col(2), default=None), "vram_total_mib": max(col(3), default=None),
                "power_w_total": round(power * n_gpu) if power else None,
                "temp_max_c": max(col(5), default=None)}


def run_point(args, scenario, n_in, n_out, conc, words_per_token):
    n_req = max(args.requests, conc * 4)
    prompts = [make_prompt(n_in * words_per_token) for _ in range(n_req)]
    gpu = GpuSampler(args.gpu_ssh) if args.gpu_ssh else None
    t0 = time.perf_counter()
    with ThreadPoolExecutor(conc) as ex:
        res = list(ex.map(lambda p: one_request(args, p, n_out), prompts))
    dur = time.perf_counter() - t0
    ok = [r for r in res if r["ok"]]
    ms = lambda xs, p: round(pct(xs, p) * 1000, 1) if xs else None
    ttft = [r["ttft"] for r in ok]
    tpot = [r["tpot"] for r in ok if r["tpot"] is not None]
    itl = [x for r in ok for x in r["itl"]]
    e2e = [r["e2e"] for r in ok]
    in_tok, out_tok = sum(r["in_tok"] for r in ok), sum(r["out_tok"] for r in ok)
    slo_ok = sum(1 for r in ok if r["ttft"] * 1000 <= args.slo_ttft
                 and (r["tpot"] or 0) * 1000 <= args.slo_tpot)
    row = {"date": datetime.now().isoformat(timespec="seconds"), "label": args.label,
           "server": urllib.parse.urlparse(args.url).netloc,
           "model": args.model, "scenario": scenario, "concurrency": conc,
           "in_tok_mean": round(in_tok / len(ok)) if ok else None,
           "out_tok_mean": round(out_tok / len(ok)) if ok else None,
           "requests": n_req, "errors": n_req - len(ok), "duration_s": round(dur, 1),
           "req_s": round(len(ok) / dur, 2), "out_tok_s": round(out_tok / dur),
           "total_tok_s": round((in_tok + out_tok) / dur),
           "slo_pct": round(100 * slo_ok / n_req, 1), "goodput_req_s": round(slo_ok / dur, 2)}
    for name, xs in (("ttft", ttft), ("tpot", tpot), ("itl", itl), ("e2e", e2e)):
        for p in (50, 90, 95, 99):
            row[f"{name}_p{p}_ms"] = ms(xs, p)
    row.update(gpu.stop() if gpu else {})
    if row.get("power_w_total"):
        row["out_tok_per_w"] = round(row["out_tok_s"] / row["power_w_total"], 2)
    if len(ok) < n_req:
        row["first_error"] = next(r["error"] for r in res if not r["ok"])
    return row


def show(r):
    f = lambda k: "/".join(str(r.get(f"{k}_p{p}_ms")) for p in (50, 90, 99))
    print(f"  c={r['concurrency']:<4} err {r['errors']}/{r['requests']}  in/out {r['in_tok_mean']}/{r['out_tok_mean']}"
          f"  | TTFT {f('ttft')}  TPOT {f('tpot')}  E2E {f('e2e')} ms (P50/P90/P99)"
          f"  | {r['out_tok_s']} tok/s out, {r['total_tok_s']} tot, {r['req_s']} req/s"
          f"  | SLO {r['slo_pct']}%" + (f"  | GPU {r['gpu_util_pct']}% {r['power_w_total']}W "
          f"VRAM {r['vram_max_mib']}/{r['vram_total_mib']} MiB" if "gpu_n" in r else ""))
    if r.get("first_error"):
        print(f"         1re erreur : {r['first_error']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:8000/v1", help="base OpenAI, finit par /v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--api-key", default=os.environ.get("OPENAI_API_KEY"))
    ap.add_argument("--scenarios", default=",".join(SCENARIOS), help=f"parmi {','.join(SCENARIOS)}")
    ap.add_argument("--concurrency", default="1,2,4,8,16,32,64")
    ap.add_argument("--requests", type=int, default=40, help="requêtes min par point (au moins 4x la concurrence)")
    ap.add_argument("--slo-ttft", type=float, default=500, help="ms")
    ap.add_argument("--slo-tpot", type=float, default=50, help="ms")
    ap.add_argument("--slo-target", type=float, default=95, help="%% de requêtes dans le SLO pour la capacité")
    ap.add_argument("--max-error-pct", type=float, default=10, help="arrête la montée en charge au-delà")
    ap.add_argument("--timeout", type=float, default=600)
    ap.add_argument("--gpu-ssh", help="user@hote pour nvidia-smi, ou 'local'")
    ap.add_argument("--no-ignore-eos", action="store_true", help="si le serveur refuse le paramètre ignore_eos")
    ap.add_argument("--label", default="", help="ex. 'vllm 0.11 / fp8 / TP2' pour comparer des configs")
    ap.add_argument("--out", default="results.csv")
    args = ap.parse_args()

    # Échauffement + calibrage mots -> tokens du tokenizer du modèle.
    cal = one_request(args, make_prompt(1000), 16)
    if not cal["ok"]:
        raise SystemExit(f"Échec de la requête de test : {cal['error']}")
    words_per_token = 1000 / cal["in_tok"] if cal["in_tok"] else 1.0
    print(f"OK, {cal['in_tok']} tokens pour 1000 mots, TTFT à vide {cal['ttft'] * 1000:.0f} ms")

    rows = []
    for name in args.scenarios.split(","):
        n_in, n_out = SCENARIOS[name]
        print(f"\n== {name} ({n_in} in / {n_out} out)")
        for conc in map(int, args.concurrency.split(",")):
            r = run_point(args, name, n_in, n_out, conc, words_per_token)
            rows.append(r)
            show(r)
            new = not os.path.exists(args.out)
            with open(args.out, "a", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=FIELDS)
                if new:
                    w.writeheader()
                w.writerow(r)
            if 100 * r["errors"] / r["requests"] > args.max_error_pct:
                print("  trop d'erreurs, arrêt de la montée en charge")
                break

    print(f"\n== Capacité : concurrence max avec >= {args.slo_target}% des requêtes "
          f"sous TTFT {args.slo_ttft:.0f} ms et TPOT {args.slo_tpot:.0f} ms")
    for name in dict.fromkeys(r["scenario"] for r in rows):
        good = [r for r in rows if r["scenario"] == name and r["slo_pct"] >= args.slo_target]
        best = max(good, key=lambda r: r["concurrency"], default=None)
        print(f"  {name:<18} " + (f"{best['concurrency']} utilisateurs, {best['out_tok_s']} tok/s, "
                                  f"{best['req_s']} req/s" if best else "SLO jamais tenu"))
    print("\nExcel :", to_excel.convert([args.out], Path(args.out).with_suffix(".xlsx"), args.slo_target))


if __name__ == "__main__":
    main()
