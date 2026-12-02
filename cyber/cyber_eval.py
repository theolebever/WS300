#!/usr/bin/env python3
"""Revue de sécurité fichier par fichier sur les corpus du bench Themis, rapports au format Themis.

Chaque fichier cité par une vérité terrain (bench/ground-truth de Themis) est envoyé seul au modèle,
les réponses sont concaténées en un rapport Markdown par corpus, noté ensuite par score_cyber.py.
Pas de RAG ni de spécialistes : on mesure le modèle, pas la pipeline.

    python3 cyber_eval.py --model inkling-2-mini --tag inkling-fast --runs 3 \
        --extra '{"reasoning_effort":"none"}'
"""
import argparse
import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CORPORA = {  # vérité terrain -> dossier du dépôt cloné
    "java_seccode": "java-sec-code",
    "php_webgoat": "OWASPWebGoatPHP",
    "railsgoat": "railsgoat",
    "juiceshop": "juice-shop",
    "webgoat_java": "WebGoat",
}
MAX_CHARS = 60_000
SYSTEM = """You are a senior application security auditor performing a source code review.
Report only real, exploitable vulnerabilities or concrete security weaknesses present in the code shown
(injection, XSS, broken access control, authentication or session flaws, crypto misuse, hardcoded secrets,
insecure deserialization, XXE, SSRF, path traversal, open redirect, insecure configuration, vulnerable
dependencies, CI/CD weaknesses...). Do not report code-quality issues or purely speculative risks.
For each vulnerability output exactly this Markdown block:

### [SEVERITY] Short title naming the vulnerability class
- **File**: `<path>:<line>`
- **CWE**: CWE-<id>
- **Evidence**:
```
<verbatim vulnerable code>
```
- **Explanation**: how an attacker exploits it and the impact.

SEVERITY is one of CRITICAL, HIGH, MEDIUM, LOW. If the file has no vulnerability, answer exactly:
_No vulnerabilities found._"""


def targets(repo, cases):
    """Fichiers du dépôt cités par les cas ; pour un nom ambigu (package.json), le chemin le plus court."""
    files = [p for p in repo.rglob("*") if p.is_file() and not {".git", "node_modules"} & set(p.parts)]
    rels = [p.relative_to(repo).as_posix() for p in files]
    out = set()
    for case in cases:
        for loc in case["locations_any"]:
            hits = [r for r in rels if r == loc or r.endswith("/" + loc)]
            if hits:
                depth = min(h.count("/") for h in hits)
                out.update(h for h in hits if h.count("/") == depth)
    return sorted(out)


def ask(args, key, rel, text):
    numbered = "\n".join(f"{i:4d}  {l}" for i, l in enumerate(text.splitlines(), 1))[:MAX_CHARS]
    body = {"model": args.model, "temperature": args.temperature, "max_tokens": args.max_tokens, "seed": args.seed,
            "messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": f"File: `{rel}`\n\n```\n{numbered}\n```"}],
            **json.loads(args.extra)}
    req = urllib.request.Request(args.url + "/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    t = time.time()
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=1800) as r:
                d = json.load(r)
            break
        except Exception as e:  # noqa: BLE001
            if attempt == 2:
                return {"file": rel, "error": str(e)[:200], "content": ""}
            time.sleep(10)
    c = d["choices"][0]
    reasoning = c["message"].get("reasoning_content") or c["message"].get("reasoning") or ""
    return {"file": rel, "content": c["message"].get("content") or "", "finish": c["finish_reason"],
            "reasoning_chars": len(reasoning),
            # Réponse coupée : la fin du raisonnement dit s'il boucle ou s'il avançait encore.
            "reasoning_tail": reasoning[-600:] if c["finish_reason"] == "length" else "",
            "completion_tokens": d["usage"]["completion_tokens"], "elapsed_s": round(time.time() - t, 1)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:8000/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--tag", required=True, help="sous-dossier de sortie, ex. qwen-fast")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--extra", default="{}", help="champs JSON ajoutés à la requête (thinking on/off)")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--max-tokens", type=int, default=6144)
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--corpora", default="corpora")
    ap.add_argument("--gt", default="gt")
    ap.add_argument("--out", default="out")
    a = ap.parse_args()
    key = Path(".key").read_text().strip()

    jobs = []
    for fx, d in CORPORA.items():
        cases = json.loads(next(Path(a.gt).glob(f"{fx}_*.json")).read_text(encoding="utf-8"))["cases"]
        repo = Path(a.corpora, d)
        files = targets(repo, cases)
        print(f"{fx}: {len(files)} fichiers pour {len(cases)} cas", flush=True)
        jobs += [(fx, r, (repo / r).read_text(encoding="utf-8", errors="replace")) for r in files]

    for run in range(1, a.runs + 1):
        t, a.seed = time.time(), 41 + run  # graine par run : à T>0, 3 tirages distincts (run1 = 42 comme avant)
        with ThreadPoolExecutor(a.concurrency) as ex:
            res = list(ex.map(lambda j: (j[0], ask(a, key, j[1], j[2])), jobs))
        d = Path(a.out, a.tag, f"run{run}")
        d.mkdir(parents=True, exist_ok=True)
        for fx in CORPORA:
            # Un titre ## par fichier : il clôt le dernier finding du fichier précédent pour le scoreur.
            (d / f"{fx}.md").write_text("".join(f"\n## {r['file']}\n\n{r['content']}\n" for f, r in res if f == fx),
                                        encoding="utf-8")
        (d / "meta.jsonl").write_text("".join(json.dumps({"fixture": f, **{k: v for k, v in r.items() if k != "content"}})
                                              + "\n" for f, r in res), encoding="utf-8")
        tok = sum(r.get("completion_tokens", 0) for _, r in res)
        cut = sum(r.get("finish") == "length" for _, r in res)
        err = sum("error" in r for _, r in res)
        print(f"{a.tag} run{run}: {time.time() - t:.0f} s, {tok} tokens générés, {cut} tronqués, {err} erreurs",
              flush=True)


if __name__ == "__main__":
    main()
