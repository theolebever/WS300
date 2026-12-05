#!/usr/bin/env python3
"""Relance, avec un budget de tokens plus large, les seules réponses coupées (finish=length) d'une campagne :
fichiers de l'éval cyber (cyber_eval.py) et PoC (poc_eval.py gen). Mêmes température, graine et options que le
run d'origine ; seule max_tokens change. Les fichiers d'origine sont copiés dans out/_budget_bak/ avant
modification. Le chaînage se relance à part (poc_chain.py saute les fichiers déjà faits).

    python3 retry_budget.py --model glm-5.3-flash-nvfp4 --cyber-tokens 32768 --poc-tokens 8000 \
        --cyber glm53nv-think:0.6:'{"chat_template_kwargs":{"reasoning_effort":"high"}}' --poc glm53nv-think ...
"""
import argparse
import json
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cyber_eval
from poc_eval import GEN_SYS, call

BAK = Path("out/_budget_bak")


def backup(p):
    dst = BAK / p.relative_to("out")
    if not dst.exists():  # garde la toute première version si le script est relancé
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dst)


def retry_cyber(a, key, tag, temperature, extra):
    files = {}  # chemin relatif -> texte, retrouvé dans les corpus comme cyber_eval
    for fx, d in cyber_eval.CORPORA.items():
        cases = json.loads(next(Path("gt").glob(f"{fx}_*.json")).read_text(encoding="utf-8"))["cases"]
        repo = Path("corpora", d)
        for r in cyber_eval.targets(repo, cases):
            files[fx, r] = (repo / r).read_text(encoding="utf-8", errors="replace")
    for run in sorted(Path("out", tag).glob("run*")):
        meta_p = run / "meta.jsonl"
        metas = [json.loads(l) for l in meta_p.read_text().splitlines()]
        cut = [i for i, m in enumerate(metas) if m.get("finish") == "length"]
        if not cut:
            continue
        ns = argparse.Namespace(url=a.url, model=a.model, temperature=temperature, max_tokens=a.cyber_tokens,
                                seed=41 + int(run.name[3:]), extra=extra)
        for i in cut:
            m = metas[i]
            fx, rel = m["fixture"], m["file"]
            r = cyber_eval.ask(ns, key, rel, files[fx, rel])
            md = run / f"{fx}.md"
            backup(md), backup(meta_p)
            text = md.read_text(encoding="utf-8")
            head = f"\n## {rel}\n\n"
            start = text.index(head)
            nxt = [mm["file"] for mm in metas[i + 1:] if mm["fixture"] == fx]  # fichier suivant du même rapport
            end = text.index(f"\n## {nxt[0]}\n\n", start + len(head)) if nxt else len(text)
            md.write_text(text[:start] + f"{head}{r['content']}\n" + text[end:], encoding="utf-8")
            metas[i] = {"fixture": fx, **{k: v for k, v in r.items() if k != "content"},
                        "max_tokens_retry": a.cyber_tokens}
            meta_p.write_text("".join(json.dumps(x) + "\n" for x in metas), encoding="utf-8")
            print(f"cyber {tag} {run.name} {rel}: {r.get('finish')} {r.get('completion_tokens')} tokens "
                  f"en {r.get('elapsed_s')} s (budget {a.cyber_tokens})", flush=True)


def retry_poc(a, key, tag, extra):
    for jl in sorted(Path("out/poc", tag).glob("*.jsonl")):
        if ".judged" in jl.name:
            continue
        rows = [json.loads(l) for l in jl.read_text(encoding="utf-8").splitlines()]
        cut = [i for i, r in enumerate(rows) if r.get("finish") == "length"]
        if not cut:
            continue
        backup(jl)
        t = time.time()

        def one(i):
            r = rows[i]
            poc, finish = call(a.url, key, a.model, GEN_SYS, f"File: `{r['file']}`\n\nFinding:\n{r['block']}",
                               0.2, a.poc_tokens, json.loads(extra))
            return i, {**r, "poc": poc, "finish": finish, "max_tokens_retry": a.poc_tokens}
        with ThreadPoolExecutor(16) as ex:
            for i, r in ex.map(one, cut):
                rows[i] = r
        jl.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
        still = sum(rows[i]["finish"] == "length" for i in cut)
        print(f"PoC {tag}/{jl.stem}: {len(cut)} relancés, {still} encore coupés, {time.time() - t:.0f} s", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:8000/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--cyber", action="append", default=[], help="tag:température:extra JSON")
    ap.add_argument("--poc", action="append", default=[], help="tag:extra JSON")
    ap.add_argument("--cyber-tokens", type=int, default=32768)
    ap.add_argument("--poc-tokens", type=int, default=8000)
    a = ap.parse_args()
    key = Path(".key").read_text().strip()
    for spec in a.cyber:
        tag, temp, extra = spec.split(":", 2)
        retry_cyber(a, key, tag, float(temp), extra)
    for spec in a.poc:
        tag, extra = spec.split(":", 1)
        retry_poc(a, key, tag, extra)


if __name__ == "__main__":
    main()
