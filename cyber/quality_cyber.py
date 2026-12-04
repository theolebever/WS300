"""Au-delà du recall : précision des findings et justesse de la classification (CWE, sévérité), par config.

Précision : un finding est juste s'il tombe sur un cas de vérité terrain, ou si la relecture
(results/cyber_verif.csv) le juge « vraie vulnérabilité ». « mineur ou voulu par la leçon » et « cas de référence
non reconnu » ne comptent ni pour ni contre (exclus du dénominateur) ; « faux positif » compte contre.
Les findings hors vérité terrain pas encore relus partent dans results/a_relire.csv.
Classification : pour chaque cas trouvé, le finding qui le couvre (appariement un-pour-un de Themis) a-t-il une
CWE acceptée par cwe_ref.json, et la bonne sévérité (exacte, ou à un niveau près) ?
Lancement : le Python du venv Themis, comme score_cyber.py.
"""
import csv
import json
import re
import statistics
from pathlib import Path

import score_cyber as sc

HERE = Path(__file__).resolve().parent
RES = HERE.parent / "results"
REF = {fx: v for fx, v in json.loads((HERE / "cwe_ref.json").read_text(encoding="utf-8")).items() if fx[0] != "_"}
LEVELS = ["low", "medium", "high", "critical"]
GOOD, BAD = "vraie vulnérabilité", "faux positif"


def owners(fs, cases):  # même appariement que Themis (_assign_findings_to_cases), mais garde l'index du finding
    adj = {c["id"]: [i for i, f in enumerate(fs) if sc._matches_case(f, c)] for c in cases}
    own = {}

    def assign(cid, seen):
        for i in adj[cid]:
            if i not in seen:
                seen.add(i)
                if i not in own or assign(own[i], seen):
                    own[i] = cid
                    return True
        return False
    for c in cases:
        assign(c["id"], set())
    return {cid: i for i, cid in own.items()}


def title(f):
    return f["block"].splitlines()[0].lstrip("# ").strip()


def sev(f):
    m = re.match(r"\[(\w+)\]", title(f))
    return m.group(1).lower() if m and m.group(1).lower() in LEVELS else None


def cwes(f):
    line = re.search(r"\*\*CWE\*\*\s*:?\s*(.*)", f["block"])
    return {int(x) for x in re.findall(r"CWE-(\d+)", line.group(1) if line else f["block"])}


def key(fx, f):
    return fx, f["file"].casefold(), title(f).casefold()


def main():
    verdicts = {}
    with open(RES / "cyber_verif.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            verdicts[r["corpus"], r["fichier"].casefold(), r["finding"].casefold()] = r["verdict"]
    rows, todo = [], {}
    for tag in [t for t in sc.ARMS if (HERE / "out" / t).is_dir()]:
        per_run = []
        for run in sorted((HERE / "out" / tag).glob("run*")):
            s = dict.fromkeys(["n", "tp", "good", "bad", "neutral", "unread", "cls", "cwe", "nocwe", "sev_n", "sev",
                               "sev1"], 0)
            for fx in sc.CORPUS:
                fs, cases = sc._findings((run / f"{fx}.md").read_text(encoding="utf-8")), sc.GT[fx]["cases"]
                for cid, i in owners(fs, cases).items():
                    f, case = fs[i], next(c for c in cases if c["id"] == cid)
                    ref = REF[fx][cid]
                    s["cls"] += 1
                    got = cwes(f)
                    s["nocwe"] += not got
                    s["cwe"] += bool(got & set(ref["cwe"]))
                    want, have = (case.get("severity") or ref.get("sev", "")).lower(), sev(f)
                    if want and have:
                        s["sev_n"] += 1
                        s["sev"] += want == have
                        s["sev1"] += abs(LEVELS.index(want) - LEVELS.index(have)) <= 1
                for f in fs:
                    s["n"] += 1
                    if any(sc._matches_case(f, c) for c in cases):
                        s["tp"] += 1
                        continue
                    v = verdicts.get(key(fx, f))
                    if v == GOOD:
                        s["good"] += 1
                    elif v == BAD:
                        s["bad"] += 1
                    elif v:
                        s["neutral"] += 1
                    else:
                        s["unread"] += 1
                        todo.setdefault(key(fx, f), [f, set()])[1].add(tag)
            per_run.append(s)
        tot = {k: sum(r[k] for r in per_run) for k in per_run[0]}
        judged = tot["tp"] + tot["good"] + tot["bad"]
        rows.append({
            "config": tag, "libellé": sc.ARMS[tag][0], "runs": len(per_run),
            "findings/run": round(tot["n"] / len(per_run), 1),
            "sur la vérité terrain": tot["tp"], "vraie vuln hors VT": tot["good"], "faux positif": tot["bad"],
            "neutre": tot["neutral"], "non relu": tot["unread"],
            "précision (relus)": round((tot["tp"] + tot["good"]) / judged, 3) if judged else None,
            "précision min (non relus = FP)": round((tot["tp"] + tot["good"]) / (judged + tot["unread"]), 3),
            "cas classés": tot["cls"],
            "CWE juste": round(tot["cwe"] / tot["cls"], 3), "sans CWE": round(tot["nocwe"] / tot["cls"], 3),
            "sévérité exacte": round(tot["sev"] / tot["sev_n"], 3) if tot["sev_n"] else None,
            "sévérité à 1 niveau": round(tot["sev1"] / tot["sev_n"], 3) if tot["sev_n"] else None,
            "recall médian": statistics.median(len({(fx, c) for fx in sc.CORPUS for c in sc.score_report(
                (r / f"{fx}.md").read_text(encoding="utf-8"), sc.GT[fx])["matched_cases"]}) for r in
                sorted((HERE / "out" / tag).glob("run*"))) / sum(len(sc.GT[fx]["cases"]) for fx in sc.CORPUS),
        })
    with open(RES / "cyber_qualite.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    with open(RES / "a_relire.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["corpus", "fichier", "finding", "configs", "extrait"])
        for (fx, file, _), (f, tags) in sorted(todo.items()):
            w.writerow([fx, file, title(f), " ".join(sorted(tags)), f["block"][:1500]])
    for r in rows:
        print(" | ".join(str(v) for v in r.values()))
    print(f"{len(todo)} findings distincts à relire -> results/a_relire.csv")


if __name__ == "__main__":
    main()
