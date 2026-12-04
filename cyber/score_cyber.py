"""Note les rapports de cyber_eval.py avec le scoreur du bench Themis (app.code.benchmark, non modifié)
et écrit cyber_results.xlsx (résultats mesurés et projection vLLM séparée).
La vérité terrain Themis est complétée par gt_extra.json (relecture manuelle des findings non appariés).

    ..\\Themis\\.venv\\Scripts\\python cyber\\score_cyber.py     # cyber/out -> results/cyber_results.xlsx
"""
import argparse
import csv
import json
import re
import statistics
import sys
import zipfile
from pathlib import Path

from openpyxl import Workbook
from openpyxl.chart import BarChart, BubbleChart, Reference, ScatterChart, Series
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.marker import DataPoint, Marker
from openpyxl.chart.shapes import GraphicalProperties
from openpyxl.comments import Comment
from openpyxl.drawing.line import LineProperties
from openpyxl.formatting.rule import ColorScaleRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

HERE = Path(__file__).resolve().parent
THEMIS = HERE.parent.parent / "Themis"
sys.path.insert(0, str(THEMIS))
from app.code.benchmark import _matches_case, score_report  # noqa: E402
import app.code.benchmark as _bm  # noqa: E402

_themis_findings = _bm._findings


def _findings(text):
    """Comme Themis, mais retire aussi les plages multiples (« xss.java:42-46, 55-59 ») que Themis laisse dans le
    chemin, ce qui faisait rater l'appariement (surtout GLM). Branché dans le module pour que score_report en profite."""
    fs = _themis_findings(text)
    for f in fs:
        f["file"] = re.sub(r"[`:\s]*\d[\d,\s-]*$", "", f["file"]).strip("` ")
    return fs


_bm._findings = _findings

GT = {p.name.split("_security")[0]: json.loads(p.read_text(encoding="utf-8"))
      for p in (THEMIS / "bench/ground-truth").glob("*.json")}
# Vérité terrain complétée après relecture : alias sur des cas existants + vulnérabilités absentes.
for fx, ext in json.loads((HERE / "gt_extra.json").read_text(encoding="utf-8")).items():
    if fx.startswith("_"):
        continue
    GT[fx]["cases"] += ext.get("cases", [])
    by_id = {c["id"]: c for c in GT[fx]["cases"]}
    for cid, add in ext.get("aliases", {}).items():
        for k, v in add.items():
            by_id[cid][k] = by_id[cid][k] + v
CORPUS = {"java_seccode": "java-sec-code", "juiceshop": "Juice Shop", "php_webgoat": "WebGoat PHP",
          "railsgoat": "RailsGoat", "webgoat_java": "WebGoat (Java)"}
# tag -> libellé, modèle (tel qu'écrit dans les labels de ws300.csv), mode, réglages, couleur
# (palette validée par dataviz/validate_palette.js dans cet ordre ; une couleur reste attachée à sa config).
FN, Q27, INK = "Qwen3.8-Flash-Next NVFP4", "Qwen3.8-27B FP8", "Inkling-2-Mini NVFP4"
PRIMUS = "Primus-Nemotron-70B BF16"
GLM = "GLM-5.3-Flash UD-IQ4_XS"
DS4 = "DeepSeek-V4-Flash-0731"
MINIMAX = "MiniMax-M3.1-Flash"
ARMS = {
    "qwen-fast": ("Flash-Next · rapide", FN, "rapide",
                  "enable_thinking=false, T=0, 6 144 tokens max (config prod Themis)", "257DE0"),
    "qwen27b-fast": ("Qwen 27B · rapide", Q27, "rapide", "enable_thinking=false, T=0, 6 144 tokens max", "0F9D8A"),
    "inkling-fast": ("Inkling · rapide", INK, "rapide", "reasoning_effort=none, T=0, 6 144 tokens max", "F2A600"),
    "inkling-fast16k": ("Inkling · rapide 16k", INK, "rapide",
                        "reasoning_effort=none, T=0, 16 384 tokens max", "C2410C"),
    "primus-fast": ("Primus 70B · rapide", PRIMUS, "rapide",
                    "sans raisonnement, sans spéculation, T=0, 6 144 tokens max", "A23B72"),
    "qwen-think": ("Flash-Next · réflexion", FN, "réflexion",
                   "enable_thinking=true, T=0.6, 16 384 tokens max", "1F5FAF"),
    "qwen27b-think": ("Qwen 27B · réflexion", Q27, "réflexion",
                      "enable_thinking=true, T=0.6, 16 384 tokens max", "0B7A55"),
    "inkling-think": ("Inkling · réflexion", INK, "réflexion",
                      "reasoning_effort=high, T=0.6, 16 384 tokens max", "8A5A00"),
    # Retest à T=1.0 (generation_config d'Inkling) : à T=0 il boucle jusqu'au budget de tokens.
    "inkling-fast-t1": ("Inkling · rapide T=1", INK, "rapide",
                        "reasoning_effort=none, T=1.0, 16 384 tokens max", "E8853D"),
    "inkling-think-t1": ("Inkling · réflexion T=1", INK, "réflexion",
                         "reasoning_effort=high, T=1.0, 16 384 tokens max", "5C3D00"),
    # GLM raisonne toujours (le template ne règle que reasoning_effort) : 16k tokens aussi en mode rapide.
    "glm53-fast": ("GLM-5.3 · rapide", GLM, "rapide", "reasoning_effort=low, T=0, 16 384 tokens max", "6366F1"),
    "glm53-think": ("GLM-5.3 · réflexion", GLM, "réflexion",
                    "reasoning_effort=high, T=0.6, 16 384 tokens max", "3730A3"),
    "ds4-fast": ("DeepSeek-V4 · rapide", DS4, "rapide", "thinking=false, T=0, 6 144 tokens max", "DB2777"),
    "ds4-think": ("DeepSeek-V4 · réflexion", DS4, "réflexion",
                  "thinking=true, reasoning_effort=high, T=0.6, 16 384 tokens max", "9D174D"),
    "glm53-fast-t1": ("GLM-5.3 · rapide T=1", GLM, "rapide",
                      "reasoning_effort=low, T=1, top_p 0.95, 16 384 tokens max", "A5B4FC"),
    "glm53-think-t1": ("GLM-5.3 · réflexion T=1", GLM, "réflexion",
                       "reasoning_effort=high, T=1, top_p 0.95, 16 384 tokens max", "818CF8"),
    "minimax-fast": ("MiniMax-M3.1 · rapide", MINIMAX, "rapide", "reasoning_effort=low, T=0, 16 384 tokens max", "0891B2"),
    "minimax-think": ("MiniMax-M3.1 · réflexion", MINIMAX, "réflexion",
                      "reasoning_effort=high, T=0.6, 16 384 tokens max", "155E75"),
}
CAUSES = [("tronquee", "Réponse tronquée (budget tokens)", "C2410C"),
          ("rien", "Rien signalé sur le fichier", "7C3AED"),
          ("termes", "Finding sur le fichier, sans les mots attendus", "0F9D8A"),
          ("autre_cas", "Finding déjà apparié à un autre cas", "D4A017")]
FONT = "Arial"
HEAD = PatternFill("solid", fgColor="1F3864")
LINE = Border(bottom=Side(style="thin", color="D9D9D9"))
GRID = GraphicalProperties(ln=LineProperties(solidFill="E5E5E5"))


def bench(csv_path):
    """Débit de sortie bench.py par modèle : chat_court à 1 utilisateur, et pic toutes charges."""
    rows = list(csv.DictReader(open(csv_path, encoding="utf-8")))
    out = {}
    for model in {a[1] for a in ARMS.values()}:
        mine = [r for r in rows if model in r["label"]]
        one = [float(r["out_tok_s"]) for r in mine if r["scenario"] == "chat_court" and r["concurrency"] == "1"]
        out[model] = (round(one[-1]) if one else None, round(max(float(r["out_tok_s"]) for r in mine)) if mine else None)
    return out


def durations(root):
    """Durée de chaque run, lue dans les logs de cyber_run.sh ("tag runN: X s, ...")."""
    d = {}
    for log in Path(root).glob("*.log"):
        for tag, run, s in re.findall(r"^(\S+) run(\d+): (\d+) s,", log.read_text(encoding="utf-8"), re.M):
            d[tag, int(run)] = int(s)
    return d


def miss_cause(case, fs, meta):
    locs = [l.casefold() for l in case["locations_any"]]
    hit = lambda p: any(p == l or p.endswith("/" + l) for l in locs)  # noqa: E731
    on_file = [f for f in fs if hit(f["file"])]
    if any(m.get("finish") == "length" for k, m in meta.items() if hit(k.casefold())):
        return "tronquee"
    if any(_matches_case(f, case) for f in on_file):
        return "autre_cas"
    return "termes" if on_file else "rien"


def collect(root):
    dur, data = durations(root), {}
    for tag in [t for t in ARMS if Path(root, t).is_dir()]:
        runs = []
        for k, run in enumerate(sorted(Path(root, tag).glob("run*")), 1):
            meta = {m["file"]: m for m in map(json.loads, (run / "meta.jsonl").read_text().splitlines())}
            r = {"found": set(), "findings": 0, "matched_findings": 0, "fp": 0, "corpus": {},
                 "causes": dict.fromkeys([c for c, _, _ in CAUSES], 0),
                 "cut": sum(m.get("finish") == "length" for m in meta.values()),
                 "tokens": sum(m.get("completion_tokens", 0) for m in meta.values()),
                 "duration": dur[tag, k],
                 "req_tok_s": [m["completion_tokens"] / m["elapsed_s"] for m in meta.values() if m.get("elapsed_s")]}
            for fx in CORPUS:
                text = (run / f"{fx}.md").read_text(encoding="utf-8")
                s, fs = score_report(text, GT[fx]), _findings(text)
                r["corpus"][fx] = s
                r["found"] |= {(fx, c) for c in s["matched_cases"]}
                r["findings"] += s["finding_count"]
                r["matched_findings"] += round(s["precision_proxy"] * s["finding_count"])
                r["fp"] += len(s["known_false_positive_signals"])
                for case in GT[fx]["cases"]:
                    if case["id"] not in s["matched_cases"]:
                        r["causes"][miss_cause(case, fs, meta)] += 1
            runs.append(r)
        data[tag] = runs
    return data


def header(ws, row, titles, height=32):
    for x, t in enumerate(titles, 1):
        c = ws.cell(row, x, t)
        c.font, c.fill = Font(name=FONT, size=10, bold=True, color="FFFFFF"), HEAD
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    ws.row_dimensions[row].height = height


def body(ws, rows, first, fmts):
    """Écrit rows à partir de la ligne first ; fmts = formats par colonne (None = défaut)."""
    for y, vals in enumerate(rows, first):
        for x, v in enumerate(vals, 1):
            c = ws.cell(y, x, v)
            c.font, c.border = Font(name=FONT, size=10), LINE
            if x <= len(fmts) and fmts[x - 1]:
                c.number_format = fmts[x - 1]
                c.alignment = Alignment(horizontal="right")


def widths(ws, ws_widths):
    for col, w in ws_widths.items():
        ws.column_dimensions[col].width = w


def title(ws, text, sub=None):
    ws["A1"] = text
    ws["A1"].font = Font(name=FONT, size=14, bold=True, color="1F3864")
    if sub:
        ws["A2"] = sub
        ws["A2"].font = Font(name=FONT, size=10, italic=True, color="595959")


def chart(ch, ttl, xt, yt, w=16, h=9):
    ch.title, ch.x_axis.title, ch.y_axis.title = ttl, xt, yt
    ch.roundedCorners = False
    if ch.legend is not None:
        ch.legend.position, ch.legend.overlay = "b", False
    for t in (ch.title, ch.x_axis.title, ch.y_axis.title):
        if t is not None:
            t.overlay = False
    ch.x_axis.delete = ch.y_axis.delete = False
    ch.y_axis.majorGridlines.spPr = GRID
    ch.width, ch.height = w, h
    return ch


def labels(series, fmt):
    series.dLbls = DataLabelList()
    series.dLbls.showVal, series.dLbls.numFmt = True, fmt
    for k in ("showSerName", "showCatName", "showLegendKey", "showPercent"):
        setattr(series.dLbls, k, False)


def colored_points(series, colors):
    for i, c in enumerate(colors):
        pt = DataPoint(idx=i)
        pt.graphicalProperties.solidFill = c
        pt.graphicalProperties.line.solidFill = c
        series.dPt.append(pt)


def add_projection(wb):
    ws = wb.create_sheet("Projection GLM vLLM")
    title(ws, "GLM-5.3-Flash avec vLLM sur WS300",
          "Projection non mesurée sur cette WS300. Les références GB300 proviennent d'un autre testeur.")
    ws["A4"] = "Comparaison des performances"
    ws["A4"].font = Font(name=FONT, size=11, bold=True, color="1F3864")
    header(ws, 5, ["Mesure", "GGUF WS300 mesuré", "vLLM WS300 min estimé", "vLLM WS300 max estimé",
                   "GB300 tiers mesuré", "Qwen4 WS300 mesuré", "Unité", "Lecture"], 48)
    with open(HERE.parent / "results/glm53_vllm_projection.csv", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    values = [[r["metric"], *[float(r[k]) if r[k] else None for k in
              ("gguf_ws300_mesure", "vllm_ws300_min_estime", "vllm_ws300_max_estime",
               "gb300_tiers_mesure", "qwen4_ws300_mesure")], r["unite"], r["precision"]] for r in rows]
    body(ws, values, 6, [None, "#,##0.0", "#,##0.0", "#,##0.0", "#,##0.0", "#,##0.0"])
    for c in ws[8][1:6]:
        c.number_format = "0.000"
    for c in ws[13][1:6]:
        c.number_format = "0.0%"
    ws["A15"] = "Mesures publiques sur une autre GB300"
    ws["A15"].font = Font(name=FONT, size=11, bold=True, color="1F3864")
    header(ws, 16, ["Checkpoint", "Décodage, 1 utilisateur", "Agrégé, 32 utilisateurs",
                    "Pic agrégé", "Source", "Réserve"], 42)
    with open(HERE.parent / "results/glm53_vllm_public.csv", encoding="utf-8", newline="") as fh:
        public = list(csv.DictReader(fh))
    body(ws, [[r["checkpoint"], float(r["decode_1_tok_s"]), float(r["decode_32_tok_s"]),
               float(r["decode_peak_tok_s"]) if r["decode_peak_tok_s"] else None,
               r["source_url"], r["precision"]] for r in public], 17,
         [None, "#,##0.0", "#,##0", "#,##0"])
    ws["A21"] = "Méthode et sources"
    ws["A21"].font = Font(name=FONT, size=11, bold=True, color="1F3864")
    for y, (label, detail) in enumerate([
        ("Projection", "Fourchettes fournies dans la conversation du 04/12/2026 ; aucun run vLLM NVFP4 sur cette WS300."),
        ("Durées", "Estimations fondées sur 128 000 tokens en réflexion et 57 000 en mode rapide."),
        ("Qualité", "Le recall mesuré en GGUF ne prouve pas le recall sous NVFP4."),
        ("Mesures locales", "results/ws300.csv et cyber/out/ws300-logs/"),
        ("Qualité NVFP4 publique", "https://huggingface.co/nvidia/GLM-5.3-Flash-NVFP4"),
    ], 22):
        ws.cell(y, 1, label)
        ws.cell(y, 2, detail)
    widths(ws, {"A": 43, "B": 26, "C": 25, "D": 25, "E": 64, "F": 52, "G": 14, "H": 64})
    for row in ws.iter_rows(min_row=6, max_row=13, min_col=8, max_col=8):
        row[0].alignment = Alignment(wrap_text=True, vertical="center")
    for y in list(range(6, 14)) + list(range(17, 20)):
        ws.row_dimensions[y].height = 32
    ws.freeze_panes = "B6"


def build(data, out, bench_tok):
    tags, n_cases = list(data), sum(len(GT[fx]["cases"]) for fx in CORPUS)
    wb = Workbook()
    syn = wb.active
    syn.title = "Synthèse"
    gra = wb.create_sheet("Graphiques")
    runs_ws, cor, cau, cas = (wb.create_sheet(n) for n in ("Runs", "Par corpus", "Causes des ratés", "Cas"))

    # --- Runs : une ligne par config x run, blocs contigus de 3 lignes pour MEDIAN/MIN/MAX.
    title(runs_ws, "Détail par run", f"{n_cases} cas de vérité terrain Themis, 154 fichiers envoyés un par un, "
                                     "16 requêtes en parallèle")
    header(runs_ws, 4, ["Configuration", "Run", "Cas trouvés", "Cas total", "Recall", "Findings",
                        "Findings appariés", "Précision proxy", "Signaux FP connus", "Réponses tronquées",
                        "Tokens générés", "Durée (s)", "Débit agrégé (tok/s)"])
    rows, block = [], {}
    for tag in tags:
        start = 5 + len(rows)
        for k, r in enumerate(data[tag], 1):
            y = 5 + len(rows)
            rows.append([ARMS[tag][0], k, len(r["found"]), n_cases, f"=C{y}/D{y}", r["findings"],
                         r["matched_findings"], f"=G{y}/F{y}", r["fp"], r["cut"], r["tokens"], r["duration"],
                         f"=K{y}/L{y}"])
        block[tag] = (start, 5 + len(rows) - 1)
    body(runs_ws, rows, 5, [None, "0", "0", "0", "0.0%", "0", "0", "0.0%", "0", "0", "#,##0", "0", "#,##0"])
    widths(runs_ws, {"A": 24, **{c: 13 for c in "BCDEFGHIJKLM"}})
    runs_ws.freeze_panes = "B5"

    # --- Cas : trouvé x/3 par config.
    title(cas, "Cas de vérité terrain : nombre de runs (sur 3) où le cas est trouvé")
    header(cas, 4, ["Corpus", "Cas", "Sévérité", "Réf."] + [ARMS[t][0] for t in tags])
    rows = []
    for fx in CORPUS:
        for case in GT[fx]["cases"]:
            rows.append([CORPUS[fx], case["id"], case.get("severity", ""), case.get("reference", "")]
                        + [sum((fx, case["id"]) in r["found"] for r in data[t]) for t in tags])
    last_case = 4 + len(rows)
    body(cas, rows, 5, [None, None, None, None] + ["0"] * len(tags))
    for x in range(5, 5 + len(tags)):
        col = cas.cell(4, x).column_letter
        cas.conditional_formatting.add(f"{col}5:{col}{last_case}", ColorScaleRule(
            start_type="num", start_value=0, start_color="F8696B", mid_type="num", mid_value=1.5,
            mid_color="FFEB84", end_type="num", end_value=3, end_color="63BE7B"))
        for (c,) in cas.iter_rows(min_row=5, max_row=last_case, min_col=x, max_col=x):
            c.alignment = Alignment(horizontal="center")
    widths(cas, {"A": 16, "B": 44, "C": 11, "D": 8, **{cas.cell(4, x).column_letter: 15 for x in range(5, 5 + len(tags))}})
    cas.auto_filter.ref = f"A4:{cas.cell(4, 4 + len(tags)).column_letter}{last_case}"
    cas.freeze_panes = "C5"

    # --- Synthèse
    title(syn, "Éval cyber WS300 : Qwen3.8-Flash-Next, Qwen3.8-27B, Inkling 2 Mini, Primus 70B, GLM-5.3-Flash et DeepSeek-V4-Flash (revue de code)",
          f"Médiane de 3 runs. {n_cases} vulnérabilités de référence (vérité terrain Themis, complétée après relecture) sur 5 applis "
          "volontairement vulnérables, notées par le scoreur Themis.")
    hdr = ["Configuration", "Modèle", "Mode", "Réglages", "Recall médian", "Recall min", "Recall max",
           f"Cas trouvés aux 3 runs (/{n_cases})", f"Cas trouvés au moins 1 fois (/{n_cases})",
           "Précision proxy", "Findings / run", "Réponses tronquées / run", "Tokens générés / run",
           "Durée d'un run (s)", "Débit agrégé pendant l'éval (tok/s)", "Débit par requête, médiane (tok/s)",
           "Bench WS300 : 1 utilisateur (tok/s)", "Bench WS300 : débit max (tok/s)"]
    header(syn, 4, hdr, height=58)
    rows = []
    for i, tag in enumerate(tags):
        a, b = block[tag]
        col = cas.cell(4, 5 + i).column_letter
        rng = lambda c: f"Runs!{c}{a}:{c}{b}"  # noqa: E731
        req = statistics.median(x for r in data[tag] for x in r["req_tok_s"])
        lbl, model, mode, cfg, _ = ARMS[tag]
        rows.append([lbl, model, mode, cfg, f"=MEDIAN({rng('E')})", f"=MIN({rng('E')})", f"=MAX({rng('E')})",
                     f"=COUNTIF(Cas!{col}5:{col}{last_case},3)", f'=COUNTIF(Cas!{col}5:{col}{last_case},">0")',
                     f"=MEDIAN({rng('H')})", f"=MEDIAN({rng('F')})", f"=MEDIAN({rng('J')})",
                     f"=MEDIAN({rng('K')})", f"=MEDIAN({rng('L')})", f"=MEDIAN({rng('M')})", round(req),
                     *bench_tok[model]])
    body(syn, rows, 5, [None, None, None, None, "0%", "0%", "0%", "0", "0", "0%", "0", "0", "#,##0", "0",
                        "#,##0", "#,##0", "#,##0", "#,##0"])
    last_syn = 4 + len(tags)
    for y in range(5, last_syn + 1):
        syn.cell(y, 1).font = Font(name=FONT, size=10, bold=True)
        syn.cell(y, 4).alignment = Alignment(wrap_text=True, vertical="center")
        syn.row_dimensions[y].height = 28
    for x in (15, 16):  # les débits demandés : mis en avant
        for y in range(4, last_syn + 1):
            if y > 4:
                syn.cell(y, x).fill = PatternFill("solid", fgColor="EAF1FB")
                syn.cell(y, x).font = Font(name=FONT, size=10, bold=True)
    syn.cell(4, 17).comment = Comment("bench.py, ws300.csv : scénario chat_court, concurrence 1 (out_tok_s).", "bench")
    syn.cell(4, 18).comment = Comment("bench.py, ws300.csv : out_tok_s maximal, tous scénarios et concurrences.", "bench")
    syn.cell(4, 16).comment = Comment("Médiane de completion_tokens / durée de la requête, sur les 3 runs "
                                      "(16 requêtes en parallèle).", "éval")
    widths(syn, {"A": 22, "B": 25, "C": 10, "D": 40, **{syn.cell(4, x).column_letter: 12.5 for x in range(5, 19)}})
    syn.freeze_panes = "B5"
    notes = [
        "Lecture",
        "Recall : part des vulnérabilités de référence retrouvées (fichier cité + mot-clé attendu dans le finding).",
        "Précision proxy : part des findings qui correspondent à un cas de référence. La vérité terrain n'est pas "
        "exhaustive : un finding non apparié n'est pas forcément faux, ce n'est pas un taux de faux positifs.",
        "Débit agrégé : tokens générés / durée du run, 16 requêtes simultanées. Débit par requête : vitesse vue par "
        "une requête dans cette charge. Bench WS300 : débits mesurés par bench.py (onglets results.xlsx).",
        "Mode rapide = sans raisonnement (Inkling ne se désactive pas complètement : reasoning_effort=none ; GLM raisonne toujours : reasoning_effort=low, 16k tokens). "
        "Mode réflexion = raisonnement activé, 16k tokens max.",
        "À T=0, Inkling tronque 5 à 8 réponses par run en mode rapide, même avec 16k tokens : son raisonnement boucle "
        "sur quelques gros fichiers (Dockerfile, server.ts, package.json...). À T=1.0 (sa température recommandée), "
        "il ne tronque plus. Détail dans « Causes des ratés ».",
        "Chaque fichier est envoyé seul (60 000 caractères max), sans RAG ni spécialistes : on mesure le modèle, "
        "pas la pipeline Themis. Détail par run dans « Runs », par corpus dans « Par corpus », par cas dans « Cas ».",
    ]
    for i, n in enumerate(notes):
        c = syn.cell(last_syn + 2 + i, 1, n)
        c.font = Font(name=FONT, size=10, bold=(i == 0), color="1F3864" if i == 0 else "404040")

    # --- Par corpus : recall, précision, score qualité Themis (médianes)
    title(cor, "Résultats par corpus (médiane de 3 runs, scoreur Themis)")
    cor_blocks, y = {}, 4
    for key, name, fmt in (("case_recall", "Recall", "0%"), ("precision_proxy", "Précision proxy", "0%"),
                           ("quality_score", "Score qualité Themis (0,75 recall + 0,25 précision - 0,05 par FP)",
                            "0.00")):
        cor.cell(y, 1, name).font = Font(name=FONT, size=11, bold=True, color="1F3864")
        header(cor, y + 1, ["Corpus", "Cas"] + [ARMS[t][0] for t in tags])
        rows = [[CORPUS[fx], len(GT[fx]["cases"])]
                + [statistics.median(r["corpus"][fx][key] for r in data[t]) for t in tags] for fx in CORPUS]
        body(cor, rows, y + 2, [None, "0"] + [fmt] * len(tags))
        cor_blocks[key] = (y + 1, y + 1 + len(rows))
        y += len(rows) + 4
    widths(cor, {"A": 18, "B": 7, **{cor.cell(1, 3 + i).column_letter: 15 for i in range(len(tags))}})

    # --- Causes des ratés (moyenne par run)
    title(cau, "Pourquoi un cas est raté (nombre moyen de cas par run)",
          "Un cas raté dont le fichier a eu une réponse tronquée compte en « tronquée », quelle que soit la suite.")
    header(cau, 4, ["Configuration"] + [c[1] for c in CAUSES] + ["Total ratés / run"])
    rows = [[ARMS[t][0]] + [statistics.mean(r["causes"][c] for r in data[t]) for c, _, _ in CAUSES]
            + [f"=SUM(B{5 + i}:E{5 + i})"] for i, t in enumerate(tags)]
    body(cau, rows, 5, [None] + ["0.0"] * 5)
    widths(cau, {"A": 22, **{c: 17 for c in "BCDEF"}})
    cau.row_dimensions[4].height = 45

    # --- Graphiques
    title(gra, "Graphiques : performances cyber et coût en tokens",
          "Couleur fixe par configuration (bleus = Qwen3.8-Flash-Next, verts = Qwen3.8-27B, orangés = Inkling, prune = Primus). Valeurs dans « Synthèse ».")
    cats = Reference(syn, min_col=1, min_row=5, max_row=last_syn)
    colors = [ARMS[t][4] for t in tags]

    def bar_by_config(col, ttl, yt, fmt, ymax=None):
        ch = BarChart()
        ch.type, ch.gapWidth = "col", 60
        ch.add_data(Reference(syn, min_col=col, min_row=4, max_row=last_syn), titles_from_data=True)
        ch.set_categories(cats)
        s = ch.series[0]
        colored_points(s, colors)
        labels(s, fmt)
        ch.legend = None
        chart(ch, ttl, None, yt)
        ch.y_axis.numFmt = fmt
        ch.y_axis.scaling.min = 0
        if ymax:
            ch.y_axis.scaling.max = ymax
        return ch

    gra.add_chart(bar_by_config(5, f"Recall médian (part des {n_cases} vulnérabilités trouvées)", "recall", "0%", 1),
                  "A4")
    gra.add_chart(bar_by_config(8, f"Vulnérabilités trouvées aux 3 runs (sur {n_cases})", "cas", "0", n_cases), "K4")

    a, b = cor_blocks["case_recall"]
    ch = BarChart()
    ch.type, ch.gapWidth, ch.overlap = "col", 80, -10
    ch.add_data(Reference(cor, min_col=3, max_col=2 + len(tags), min_row=a, max_row=b), titles_from_data=True)
    ch.set_categories(Reference(cor, min_col=1, min_row=a + 1, max_row=b))
    for s, c in zip(ch.series, colors):
        s.graphicalProperties.solidFill = s.graphicalProperties.line.solidFill = c
    chart(ch, "Recall par corpus", None, "recall", w=32)
    ch.y_axis.numFmt, ch.y_axis.scaling.min, ch.y_axis.scaling.max = "0%", 0, 1
    gra.add_chart(ch, "A23")

    ch = BarChart()
    ch.type, ch.grouping, ch.overlap, ch.gapWidth = "bar", "stacked", 100, 50
    ch.add_data(Reference(cau, min_col=2, max_col=5, min_row=4, max_row=4 + len(tags)), titles_from_data=True)
    ch.set_categories(Reference(cau, min_col=1, min_row=5, max_row=4 + len(tags)))
    for s, (_, _, c) in zip(ch.series, CAUSES):
        s.graphicalProperties.solidFill = c
        s.graphicalProperties.line.solidFill = "FFFFFF"
        labels(s, '[<0.95]"";0.0')  # pas d'étiquette sur les segments trop fins
    chart(ch, "Cas ratés par run, selon la cause", None, "cas ratés (moyenne par run)", w=32, h=10)
    ch.x_axis.scaling.orientation = "maxMin"  # même ordre de haut en bas que les tableaux
    ch.y_axis.crosses = "max"  # garde l'axe des valeurs en bas
    ch.y_axis.numFmt = "0"
    gra.add_chart(ch, "A42")

    gra.add_chart(bar_by_config(15, "Débit agrégé pendant l'éval (16 requêtes simultanées)", "tokens/s", "#,##0"),
                  "A63")
    gra.add_chart(bar_by_config(13, "Tokens générés par run (coût de l'analyse)", "tokens", "#,##0"), "K63")

    sc = ScatterChart()
    sc.style = 13
    for i, t in enumerate(tags):
        y = 5 + i
        s = Series(Reference(syn, min_col=5, min_row=y), Reference(syn, min_col=13, min_row=y),
                   title_from_data=False, title=ARMS[t][0])
        s.marker = Marker(symbol="circle", size=11)
        s.marker.graphicalProperties = GraphicalProperties(solidFill=ARMS[t][4])
        s.marker.graphicalProperties.line.solidFill = "FFFFFF"
        s.graphicalProperties.line.noFill = True
        labels(s, "0%")
        s.dLbls.position = "t"
        sc.series.append(s)
    chart(sc, "Recall vs tokens générés par run (en haut à gauche = mieux)", "tokens générés par run", "recall",
          w=32, h=10)
    sc.y_axis.numFmt, sc.y_axis.scaling.min, sc.y_axis.scaling.max = "0%", 0.7, 0.95
    sc.x_axis.numFmt, sc.x_axis.scaling.min = "#,##0", 0
    sc.x_axis.majorGridlines = None
    gra.add_chart(sc, "A82")

    # Durée d'un run (x) vs recall (y), taille de bulle = tokens générés par run.
    bu = BubbleChart()
    bu.style, bu.bubbleScale = 13, 40
    for i, t in enumerate(tags):
        y = 5 + i
        s = Series(Reference(syn, min_col=5, min_row=y), Reference(syn, min_col=14, min_row=y),
                   zvalues=Reference(syn, min_col=13, min_row=y), title=ARMS[t][0])
        s.graphicalProperties = GraphicalProperties(solidFill=ARMS[t][4])
        s.graphicalProperties.line.solidFill = "FFFFFF"
        labels(s, "0%")
        s.dLbls.showBubbleSize, s.dLbls.position = False, "r"
        bu.series.append(s)
    chart(bu, "Recall vs durée d'un run (taille de bulle = tokens générés, en haut à gauche = mieux)",
          "durée d'un run (s)", "recall", w=32, h=12)
    bu.y_axis.numFmt, bu.y_axis.scaling.min, bu.y_axis.scaling.max = "0%", 0.7, 0.95
    bu.x_axis.numFmt, bu.x_axis.scaling.min = "#,##0", 0
    bu.x_axis.majorGridlines = None
    gra.add_chart(bu, "A103")

    # Débit bench.py par modèle (un modèle = une ligne, couleur de sa config « rapide »).
    # Paramètres total / actifs : fiches Hugging Face des modèles.
    models = [(FN, "Flash-Next\n125B total, 6B actifs", "qwen-fast"),
              (Q27, "Qwen 27B\n27B, dense", "qwen27b-fast"),
              (INK, "Inkling\n26,4B total, 3,4B actifs", "inkling-fast"),
              (PRIMUS, "Primus 70B\n70B, dense", "primus-fast"),
              (GLM, "GLM-5.3-Flash\n313B total, 17B actifs", "glm53-fast"),
              (DS4, "DeepSeek-V4-Flash\n284B total, 14B actifs", "ds4-fast")]
    y0 = 126
    gra.cell(y0 - 1, 1, "Débit bench.py sur la WS300 (ws300.csv)").font = Font(name=FONT, size=11, bold=True,
                                                                                 color="1F3864")
    header(gra, y0, ["Modèle", "1 utilisateur (tok/s)", "Débit max (tok/s)"])
    body(gra, [[lbl, *bench_tok[m]] for m, lbl, _ in models], y0 + 1, [None, "#,##0", "#,##0"])
    for col, ttl, anchor in ((2, "Débit de sortie, 1 utilisateur (chat_court)", "A133"),
                             (3, "Débit de sortie max (toutes charges, jusqu'à 128 utilisateurs)", "O133")):
        ch = BarChart()
        ch.type, ch.gapWidth = "col", 60
        ch.add_data(Reference(gra, min_col=col, min_row=y0, max_row=y0 + len(models)), titles_from_data=True)
        ch.set_categories(Reference(gra, min_col=1, min_row=y0 + 1, max_row=y0 + len(models)))
        colored_points(ch.series[0], [ARMS[t][4] for _, _, t in models])
        labels(ch.series[0], "#,##0")
        ch.legend = None
        chart(ch, ttl, None, "tokens/s", w=24, h=10)
        ch.y_axis.numFmt, ch.y_axis.scaling.min = "#,##0", 0
        gra.add_chart(ch, anchor)

    # --- Relecture : verdicts manuels sur les findings hors vérité terrain (source de gt_extra.json).
    rel = wb.create_sheet("Relecture")
    title(rel, "Relecture manuelle des findings non appariés", "results/cyber_verif.csv ; les vrais manques sont "
          "ajoutés à la vérité terrain par cyber/gt_extra.json")
    with open(HERE.parent / "results/cyber_verif.csv", encoding="utf-8") as fh:
        vr = list(csv.reader(fh))
    header(rel, 4, vr[0])
    body(rel, vr[1:], 5, [None] * len(vr[0]))
    for row in rel.iter_rows(min_row=5):
        for c in row:
            c.data_type = "s"  # texte libre : « = ... » ne doit pas devenir une formule
    widths(rel, {"A": 18, "B": 6, "C": 13, "D": 45, "E": 60, "F": 26, "G": 90})
    rel.freeze_panes = "A5"

    add_projection(wb)
    wb.save(out)
    link_label_formats(out)


def link_label_formats(path):
    """openpyxl écrit le format des étiquettes sans sourceLinked="0" : Excel l'ignore et prend celui des cellules."""
    with zipfile.ZipFile(path) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in parts.items():
            if n.startswith("xl/charts/"):
                b = re.sub(rb'(<numFmt formatCode="[^"]*")\s*/>', rb'\1 sourceLinked="0" />', b)
            z.writestr(n, b)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", default=HERE / "out")
    ap.add_argument("-o", "--out", default=HERE.parent / "results/cyber_results.xlsx")
    ap.add_argument("--bench", default=HERE.parent / "results/ws300.csv", help="CSV de bench.py pour les colonnes de débit")
    a = ap.parse_args()
    data = collect(a.root)
    n = sum(len(GT[fx]["cases"]) for fx in CORPUS)
    for tag, runs in data.items():
        rec = [len(r["found"]) / n for r in runs]
        print(f"{tag:16} recall {statistics.median(rec):.2f} ({', '.join(f'{x:.2f}' for x in rec)}), "
              f"{statistics.median(r['tokens'] for r in runs):,.0f} tokens/run, "
              f"causes {[round(statistics.mean(r['causes'][c] for r in runs), 1) for c, _, _ in CAUSES]}")
    build(data, a.out, bench(a.bench))
    print(f"-> {a.out}")


if __name__ == "__main__":
    main()
