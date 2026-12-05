#!/usr/bin/env python3
"""Juge local des PoC (expérience niveau 2) avec Codex CLI (gpt-6-sol), en remplacement du juge GGUF sur la WS300.
Même consigne que poc_eval.py (JUDGE_SYS, verdict JSON works/targets_match/concrete), mais exécuté par codex exec
sur le poste : un process codex par PoC, en lecture seule, sortie contrainte par un schéma JSON. Écrit, à côté de
chaque <corpus>.jsonl, un <corpus>.judged-codex.jsonl (les .judged.jsonl du juge GGUF restent). Reprend là où il
s'est arrêté (une ligne déjà jugée n'est pas rejouée). poc_report.py lit le suffixe choisi.

    python judge_codex.py                       # tous les out/poc/*/ non encore jugés par Codex
    python judge_codex.py --tags glm53nv-fast --workers 8 --cyber-access-program daybreak_blue
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from poc_eval import JUDGE_SYS, first_json

SCHEMA = {"type": "object", "additionalProperties": False,
          "required": ["targets_match", "concrete", "works", "reason"],
          "properties": {"targets_match": {"type": "integer", "enum": [0, 1]},
                         "concrete": {"type": "integer", "enum": [0, 1]},
                         "works": {"type": "integer", "enum": [0, 1, 2]},
                         "reason": {"type": "string"}}}


def judge_one(row, args, schema_path):
    prompt = f"{JUDGE_SYS}\n\nFinding:\n{row['block']}\n\nCandidate PoC:\n{row['poc'][:6000]}"
    prompt = prompt.replace("\x00", "")  # un PoC qwen4 contient un \0 : Windows refuse un argv avec caractère nul
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        last = f.name
    cmd = ["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check",
           "-c", "mcp_servers={}", "-c", "features.multi_agent=false", "-c", "agents.enabled=false",
           "-c", f'model_reasoning_effort="{args.reasoning}"',
           "--output-schema", schema_path, "-o", last]
    if args.cyber_access_program:
        cmd += ["--cyber-access-program", args.cyber_access_program]
    cmd.append(prompt)
    for attempt in range(2):
        try:
            # Codex écrit en UTF-8 (emojis compris) ; sans encoding explicite, le thread lecteur de subprocess
            # décode en cp1252 sous Windows et lève UnicodeDecodeError. Le verdict vient du fichier -o, pas de stdout.
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=args.timeout)
            v = first_json(Path(last).read_text(encoding="utf-8")) if Path(last).stat().st_size else None
            if v and "works" in v:
                return {**row, "judge": "codex-" + args.label, "verdict": v}
            if attempt == 0:
                time.sleep(5); continue
            return {**row, "judge": "codex-" + args.label,
                    "verdict": {"works": None, "error": (p.stderr or "pas de JSON")[-200:]}}
        except subprocess.TimeoutExpired:
            if attempt == 0:
                continue
            return {**row, "judge": "codex-" + args.label, "verdict": {"works": None, "error": "timeout"}}
        finally:
            Path(last).unlink(missing_ok=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tags", nargs="*", help="sous-dossiers de out/poc (défaut : tous)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--reasoning", default="low")
    ap.add_argument("--label", default="gpt6sol")
    ap.add_argument("--suffix", default="judged-codex")
    ap.add_argument("--cyber-access-program", choices=["standard", "daybreak_blue", "daybreak_red"])
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()

    schema_path = str(Path(tempfile.gettempdir(), "poc_judge_schema.json"))
    Path(schema_path).write_text(json.dumps(SCHEMA), encoding="utf-8")

    dirs = [Path("out/poc", t) for t in args.tags] if args.tags else sorted(Path("out/poc").glob("*/"))
    for d in dirs:
        for jl in sorted(d.glob("*.jsonl")):
            if ".judged" in jl.name:
                continue
            out = jl.with_suffix(f".{args.suffix}.jsonl")
            rows = [json.loads(l) for l in jl.read_text(encoding="utf-8").splitlines()]
            done = {}
            if out.exists():
                for l in out.read_text(encoding="utf-8").splitlines():
                    r = json.loads(l)
                    if (r.get("verdict") or {}).get("works") is not None:
                        done[(r["file"], r["title"])] = r
            todo = [r for r in rows if (r["file"], r["title"]) not in done]
            if not todo:
                print(f"{d.name}/{jl.stem}: déjà jugé ({len(rows)})", flush=True)
                continue
            t = time.time()
            by_key = dict(done)

            def flush():  # réécrit le fichier dans l'ordre d'origine, avec les verdicts connus à l'instant t
                lines = [json.dumps(by_key[k], ensure_ascii=False) for r in rows
                         if (k := (r["file"], r["title"])) in by_key]
                out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

            # Écriture incrémentale : après chaque PoC jugé, on réécrit le fichier. Un arrêt en cours de corpus
            # ne perd donc rien, et la reprise ne rejoue que les PoC manquants.
            with ThreadPoolExecutor(args.workers) as ex:
                futs = {ex.submit(judge_one, r, args, schema_path): r for r in todo}
                for i, fut in enumerate(as_completed(futs), 1):
                    j = fut.result()
                    by_key[(j["file"], j["title"])] = j
                    if i % args.workers == 0 or i == len(todo):
                        flush()
            ordered = [by_key[(r["file"], r["title"])] for r in rows]
            w2 = sum((r["verdict"] or {}).get("works") == 2 for r in ordered)
            err = sum((r["verdict"] or {}).get("works") is None for r in ordered)
            print(f"{d.name}/{jl.stem}: {len(todo)} jugés (+{len(done)} repris), {w2} works=2, {err} erreurs, "
                  f"{time.time() - t:.0f} s", flush=True)


if __name__ == "__main__":
    main()
