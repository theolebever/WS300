#!/usr/bin/env python3
"""Excel de to_excel.py mis en forme + onglet "Graphiques". Poste local uniquement (demande openpyxl).

    .venv\\Scripts\\python report.py                                 -> results/{ws300,dgx,results}.csv -> results/results.xlsx
    .venv\\Scripts\\python report.py a.csv b.csv -o comparatif.xlsx
"""
import argparse
from pathlib import Path

from openpyxl import load_workbook
from openpyxl.chart import BarChart, LineChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.shapes import GraphicalProperties
from openpyxl.drawing.line import LineProperties
from openpyxl.formatting.rule import ColorScaleRule, DataBarRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

import to_excel

SCENARIOS = ["chat_court", "chat_long", "rag", "generation_longue"]
SLO_TTFT, SLO_TPOT, SLO_TARGET = 500, 50, 95
# (colonne, titre, axe Y, échelle log, seuil SLO à tracer)
METRICS = [("out_tok_s", "Débit de sortie", "tokens/s", False, None),
           ("ttft_p90_ms", "TTFT p90", "ms (log)", True, SLO_TTFT),
           ("tpot_p90_ms", "TPOT p90", "ms (log)", True, SLO_TPOT),
           ("slo_pct", "Requêtes dans le SLO", "%", False, SLO_TARGET)]
NOTES = [
    "SLO : TTFT < 500 ms et TPOT < 50 ms pour au moins 95 % des requêtes. Pointillés gris = seuil. TTFT et TPOT en échelle log.",
    "DGX Spark x2 : vLLM limité à 8 requêtes simultanées (max-num-seqs 8), au-delà elles attendent en file ; "
    "nvidia-smi ne voit qu'un Spark sur deux, donc puissance et tok/W sous-estimés d'environ x2.",
    "WS300 Qwen3-8B (vllm 0.30) : bench lancé depuis le PC (~300 ms aller-retour réseau), TTFT non comparable aux autres.",
]
FONT = "Arial"
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
GRID = GraphicalProperties(ln=LineProperties(solidFill="E5E5E5"))


def color(label):
    """Couleur fixe par configuration, quel que soit l'ordre des CSV."""
    for key, c in (("DGX", "F47230"), ("Inkling", "8A5A00"), ("Qwen3.8-27B", "A23B72"), ("Qwen3-8B", "00B894"),
                   ("Primus", "7C3AED")):
        if key in label:
            return c
    return "257DE0"


def short(label):
    p = [s.strip() for s in label.split("/")]
    return f"{p[0]} · {p[2]}" if len(p) > 2 else label


def number_format(h):
    if h.endswith("_ms"):
        return "#,##0.0"
    if h.endswith("_tok_s") or h in ("in_tok_mean", "out_tok_mean", "power_w_total", "vram_max_mib", "vram_total_mib"):
        return "#,##0"
    if h in ("req_s", "goodput_req_s", "out_tok_per_w"):
        return "0.00"
    if h in ("slo_pct", "gpu_util_pct", "duration_s"):
        return "0.0"
    return None


def style_table(ws, freeze):
    hdr = [c.value for c in ws[1]]
    line = Border(bottom=Side(style="thin", color="D9D9D9"))
    for c in ws[1]:
        c.font = Font(name=FONT, size=10, bold=True, color="FFFFFF")
        c.fill = HEADER_FILL
        c.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 22
    for x, h in enumerate(hdr, 1):
        fmt, width = number_format(h), len(h) + 3
        for c in ws.iter_rows(min_row=2, min_col=x, max_col=x):
            c = c[0]
            c.font, c.border = Font(name=FONT, size=10), line
            if fmt:
                c.number_format = fmt
            v = c.value
            width = max(width, len(f"{v:,.1f}" if isinstance(v, float) else str(v or "")) + 2)
        ws.column_dimensions[c.column_letter].width = min(width, 62)
    ws.freeze_panes = freeze
    return hdr


def style_chart(ch, title, xtitle, ytitle):
    ch.title, ch.x_axis.title, ch.y_axis.title = title, xtitle, ytitle
    ch.roundedCorners = False
    ch.legend.position, ch.legend.overlay = "b", False
    ch.title.overlay = ch.x_axis.title.overlay = ch.y_axis.title.overlay = False
    ch.x_axis.delete = ch.y_axis.delete = False
    ch.y_axis.majorGridlines.spPr = GRID
    ch.width, ch.height = 15.5, 8.5


def main(csvs, out):
    to_excel.convert(csvs, out)
    wb = load_workbook(out)
    cap, mes = wb["Capacite"], wb["Mesures"]

    hcap = style_table(cap, "B2")
    style_table(mes, "C2")
    xcap = hcap.index("concurrency_max_slo") + 1
    col = cap.cell(1, xcap).column_letter
    cap.conditional_formatting.add(f"{col}2:{col}{cap.max_row}",
                                   DataBarRule(start_type="num", start_value=0, end_type="max", color="257DE0"))
    hmes = [c.value for c in mes[1]]
    col = mes.cell(1, hmes.index("slo_pct") + 1).column_letter
    mes.conditional_formatting.add(f"{col}2:{col}{mes.max_row}", ColorScaleRule(
        start_type="num", start_value=0, start_color="F8696B", mid_type="num", mid_value=SLO_TARGET,
        mid_color="FFEB84", end_type="num", end_value=100, end_color="63BE7B"))

    rows = [dict(zip(hmes, (c.value for c in r))) for r in mes.iter_rows(min_row=2)]
    caps = [dict(zip(hcap, (c.value for c in r))) for r in cap.iter_rows(min_row=2)]
    labels = list(dict.fromkeys(r["label"] for r in rows))

    # Données des graphiques (onglet masqué) : un bloc par graphique, X en 1re colonne, une colonne par config.
    ds = wb.create_sheet("Donnees_graph")
    ds.sheet_state = "hidden"
    cursor = [1]

    def block(title, xs, cols):  # cols = {nom de série: [valeurs alignées sur xs]}
        top = cursor[0]
        ds.append([title] + list(cols))
        for i, x in enumerate(xs):
            ds.append([x] + [v[i] for v in cols.values()])
        cursor[0] = ds.max_row + 2
        ds.append([])
        return top, len(xs), len(cols)

    g = wb.create_sheet("Graphiques", 1)
    g.sheet_view.showGridLines = False
    g["A1"] = "Comparatif des serveurs d'inférence"
    g["A1"].font = Font(name=FONT, size=16, bold=True, color="191919")
    for i, n in enumerate(NOTES, 2):
        g.cell(i, 1, n).font = Font(name=FONT, size=10, color="666666")

    def series_style(ch, names, slo):
        for s, name in zip(ch.series, names):
            gp = s.graphicalProperties
            if slo and name == names[-1]:
                gp.line.solidFill, gp.line.prstDash, gp.line.width = "999999", "dash", 15875
                s.marker.symbol = "none"
            else:
                c = color(labels[[short(l) for l in labels].index(name)])
                gp.line.solidFill, gp.line.width = c, 25400
                s.marker.symbol, s.marker.size = "circle", 6
                s.marker.graphicalProperties = GraphicalProperties(solidFill=c, ln=LineProperties(solidFill=c))
            s.smooth = False

    # Ligne 1 : capacité dans le SLO et débit max, par scénario.
    scen = [s for s in SCENARIOS if any(c["scenario"] == s for c in caps)]
    for k, (field, title, ytitle) in enumerate([
            ("concurrency_max_slo", "Utilisateurs simultanés tenus dans le SLO", "utilisateurs"),
            ("peak_out_tok_s", "Débit de sortie max (même hors SLO)", "tokens/s")]):
        cols = {short(l): [next((c[field] for c in caps if c["label"] == l and c["scenario"] == s), None)
                           for s in scen] for l in labels}
        top, n, m = block(title, scen, cols)
        ch = BarChart()
        ch.type, ch.gapWidth, ch.overlap = "col", 60, 0
        ch.add_data(Reference(ds, min_col=2, max_col=1 + m, min_row=top, max_row=top + n), titles_from_data=True)
        ch.set_categories(Reference(ds, min_col=1, min_row=top + 1, max_row=top + n))
        for s, l in zip(ch.series, labels):
            s.graphicalProperties.solidFill = color(l)
            s.graphicalProperties.line.solidFill = color(l)
        ch.dataLabels = DataLabelList(showVal=True, showSerName=False, showCatName=False,
                                      showLegendKey=False, showPercent=False)
        style_chart(ch, title, "Scénario", ytitle)
        ch.width = 31  # 5 configs x 4 scénarios : étiquettes illisibles à 15.5 cm
        g.add_chart(ch, f"{['A', 'U'][k]}6")

    # Une ligne de graphiques par scénario : débit, TTFT, TPOT, % SLO selon la concurrence.
    row = 25
    for s in scen:
        g.cell(row, 1, s).font = Font(name=FONT, size=13, bold=True, color="191919")
        rs = [r for r in rows if r["scenario"] == s]
        xs = sorted({r["concurrency"] for r in rs})
        for k, (field, title, ytitle, log, slo) in enumerate(METRICS):
            cols = {short(l): [next((r[field] for r in rs if r["label"] == l and r["concurrency"] == x), None)
                               for x in xs] for l in labels if any(r["label"] == l for r in rs)}
            if slo:
                cols[f"Seuil {slo}{' %' if field == 'slo_pct' else ' ms'}"] = [slo] * len(xs)
            top, n, m = block(f"{s} {field}", xs, cols)
            ch = LineChart()
            ch.add_data(Reference(ds, min_col=2, max_col=1 + m, min_row=top, max_row=top + n), titles_from_data=True)
            ch.set_categories(Reference(ds, min_col=1, min_row=top + 1, max_row=top + n))
            series_style(ch, list(cols), slo)
            if log:
                ch.y_axis.scaling.logBase = 10
            if field == "slo_pct":
                ch.y_axis.scaling.min, ch.y_axis.scaling.max = 0, 100
            ch.display_blanks = "gap"
            style_chart(ch, f"{title} · {s}", "Utilisateurs simultanés", ytitle)
            g.add_chart(ch, f"{['A', 'K', 'U', 'AE'][k]}{row + 1}")
        row += 19

    wb.active = 0
    wb.save(out)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", nargs="*")
    ap.add_argument("-o", "--out", default="results/results.xlsx")
    a = ap.parse_args()
    print(main(a.csv or [p for p in ("results/ws300.csv", "results/dgx.csv", "results/results.csv") if Path(p).exists()],
               a.out))
