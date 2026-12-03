# Exporte en PNG les graphiques de l'onglet « Graphiques » de cyber_results.xlsx (pour le README).
#   pwsh cyber\export_graphs.ps1 [-Xlsx results\cyber_results.xlsx] [-Out docs\img]
param([string]$Xlsx = "$PSScriptRoot\..\results\cyber_results.xlsx", [string]$Out = "$PSScriptRoot\..\docs\img")
# Dans l'ordre de l'onglet ; $null = pas repris dans le README (doublon des tableaux).
$names = 'recall', $null, 'recall-par-corpus', 'causes-rates', $null, $null, 'recall-vs-tokens', 'recall-vs-duree', 'debit-1-utilisateur', 'debit-max'
New-Item -ItemType Directory -Force $Out | Out-Null
$xl = New-Object -ComObject Excel.Application   # instance séparée : n'interfère pas avec un classeur ouvert
$xl.DisplayAlerts = $false
try {
    $wb = $xl.Workbooks.Open((Resolve-Path $Xlsx).Path, 0, $true)
    $charts = $wb.Worksheets.Item('Graphiques').ChartObjects()
    for ($i = 1; $i -le $charts.Count; $i++) {
        if (-not $names[$i - 1]) { continue }
        $f = Join-Path (Resolve-Path $Out).Path "$($names[$i - 1]).png"
        [void]$charts.Item($i).Activate()   # sans ça, Excel exporte parfois un PNG vide
        [void]$charts.Item($i).Chart.Export($f)
        $f
    }
    $wb.Close($false)
} finally { $xl.Quit(); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($xl) }
