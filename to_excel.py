#!/usr/bin/env python3
"""Fusionne un ou plusieurs results.csv (un par serveur, ou un seul cumulé) en un classeur Excel.

    python to_excel.py results.csv                        -> results.xlsx
    python to_excel.py ws300.csv dgx.csv -o comparatif.xlsx

Onglet "Capacite" : une ligne par (label, GPU, modèle, scénario) = le tableau de comparaison.
Onglet "Mesures"  : toutes les mesures brutes, filtrables (une ligne par point de concurrence).
Stdlib uniquement : un .xlsx n'est qu'un zip de XML.
"""
import argparse
import csv
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

CAPACITY_COLS = ["label", "gpu_name", "server", "model", "scenario", "in_tok_mean", "out_tok_mean",
                 "concurrency_max_slo", "out_tok_s", "total_tok_s", "req_s", "ttft_p90_ms", "tpot_p90_ms",
                 "e2e_p90_ms", "out_tok_per_w", "peak_out_tok_s", "peak_concurrency", "max_concurrency_tested"]


def num(v):
    if v in ("", None):
        return None
    for cast in (int, float):
        try:
            return cast(v)
        except ValueError:
            pass
    return v


def capacity(rows, slo_target):
    """Par configuration : plus forte concurrence où >= slo_target % des requêtes tiennent le SLO."""
    groups = {}
    for r in rows:
        groups.setdefault((r["label"], r["gpu_name"], r["server"], r["model"], r["scenario"]), []).append(r)
    out = []
    for key, rs in groups.items():
        good = [r for r in rs if (r["slo_pct"] or 0) >= slo_target]
        best = max(good, key=lambda r: r["concurrency"], default={})
        peak = max(rs, key=lambda r: r["out_tok_s"] or 0)
        out.append(dict(zip(CAPACITY_COLS[:5], key),
                        in_tok_mean=peak["in_tok_mean"], out_tok_mean=peak["out_tok_mean"],
                        concurrency_max_slo=best.get("concurrency", 0),
                        **{k: best.get(k) for k in CAPACITY_COLS[8:15]},
                        peak_out_tok_s=peak["out_tok_s"], peak_concurrency=peak["concurrency"],
                        max_concurrency_tested=max(r["concurrency"] for r in rs)))
    return [CAPACITY_COLS] + [[c[k] for k in CAPACITY_COLS] for c in out]


def col(i):
    s = ""
    i += 1
    while i:
        i, rem = divmod(i - 1, 26)
        s = chr(65 + rem) + s
    return s


def sheet_xml(table):
    lines = []
    for y, row in enumerate(table, 1):
        cells = []
        for x, v in enumerate(row):
            ref, style = f"{col(x)}{y}", ' s="1"' if y == 1 else ""
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                cells.append(f'<c r="{ref}"{style}><v>{v}</v></c>')
            elif v is not None:
                cells.append(f'<c r="{ref}"{style} t="inlineStr"><is><t>{escape(str(v))}</t></is></c>')
        lines.append(f'<row r="{y}">{"".join(cells)}</row>')
    widths = "".join(f'<col min="{x + 1}" max="{x + 1}" width="{max(len(str(h)), 8) + 3}" customWidth="1"/>'
                     for x, h in enumerate(table[0]))
    last = f"{col(len(table[0]) - 1)}{len(table)}"
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft"'
            ' state="frozen"/></sheetView></sheetViews>'
            f'<cols>{widths}</cols><sheetData>{"".join(lines)}</sheetData>'
            f'<autoFilter ref="A1:{last}"/></worksheet>')


def write_xlsx(path, sheets):
    ns = "http://schemas.openxmlformats.org"
    names = list(sheets)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   f'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="{ns}/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument'
                   '.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument'
                   '.spreadsheetml.styles+xml"/>'
                   + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/'
                             'vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                             for i in range(1, len(names) + 1)) + "</Types>")
        z.writestr("_rels/.rels",
                   f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{ns}/package/2006/relationships">'
                   f'<Relationship Id="rId1" Type="{ns}/officeDocument/2006/relationships/officeDocument"'
                   ' Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml",
                   f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{ns}/spreadsheetml/2006/main"'
                   f' xmlns:r="{ns}/officeDocument/2006/relationships"><sheets>'
                   + "".join(f'<sheet name="{n}" sheetId="{i}" r:id="rId{i}"/>' for i, n in enumerate(names, 1))
                   + "</sheets><definedNames>"
                   + "".join(f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i}" hidden="1">'
                             f"'{n}'!$A$1:${col(len(sheets[n][0]) - 1)}${len(sheets[n])}</definedName>"
                             for i, n in enumerate(names))
                   + "</definedNames></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels",
                   f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{ns}/package/2006/relationships">'
                   + "".join(f'<Relationship Id="rId{i}" Type="{ns}/officeDocument/2006/relationships/worksheet"'
                             f' Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(names) + 1))
                   + f'<Relationship Id="rId{len(names) + 1}" Type="{ns}/officeDocument/2006/relationships/styles"'
                   ' Target="styles.xml"/></Relationships>')
        # Style 1 = en-tête en gras sur fond gris.
        z.writestr("xl/styles.xml",
                   f'<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="{ns}/spreadsheetml/2006/main">'
                   '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
                   '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
                   '<fills count="3"><fill><patternFill patternType="none"/></fill>'
                   '<fill><patternFill patternType="gray125"/></fill>'
                   '<fill><patternFill patternType="solid"><fgColor rgb="FFD9D9D9"/></patternFill></fill></fills>'
                   '<borders count="1"><border/></borders>'
                   '<cellStyleXfs count="1"><xf/></cellStyleXfs>'
                   '<cellXfs count="2"><xf xfId="0"/><xf xfId="0" fontId="1" fillId="2" applyFont="1"'
                   ' applyFill="1"/></cellXfs>'
                   '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
                   '</styleSheet>')
        for i, n in enumerate(names, 1):
            z.writestr(f"xl/worksheets/sheet{i}.xml", sheet_xml(sheets[n]))


def convert(csv_paths, xlsx_path, slo_target=95):
    rows = []
    for p in csv_paths:
        with open(p, newline="", encoding="utf-8") as fh:
            rows += [{k: num(v) for k, v in r.items()} for r in csv.DictReader(fh)]
    if not rows:
        raise SystemExit("aucune mesure dans les CSV")
    for r in rows:  # clés de regroupement jamais vides
        for k in ("label", "gpu_name", "server"):
            r[k] = "" if r.get(k) is None else str(r[k])
    header = list(rows[0])
    write_xlsx(xlsx_path, {"Capacite": capacity(rows, slo_target),
                           "Mesures": [header] + [[r.get(k) for k in header] for r in rows]})
    return xlsx_path


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", nargs="+")
    ap.add_argument("-o", "--out", help="défaut : <premier csv>.xlsx")
    ap.add_argument("--slo-target", type=float, default=95, help="%% de requêtes dans le SLO")
    a = ap.parse_args()
    print(convert(a.csv, a.out or str(Path(a.csv[0]).with_suffix(".xlsx")), a.slo_target))
