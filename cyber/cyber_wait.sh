#!/bin/bash
# Depuis WSL : attend la fin de cyber_run.sh sur la WS300 puis rapatrie résultats, logs et nouvelles lignes de ws300.csv.
export SSH_AUTH_SOCK=~/.ssh/agent.sock
H=ws300@59.120.21.64
cd "$(dirname "$0")"
while ssh -n -o BatchMode=yes $H 'pgrep -f [c]yber_run.sh >/dev/null'; do sleep 30; done
ssh -n -o BatchMode=yes $H 'tail -8 $(ls -t bench/cyber/*.log | head -1)'
mkdir -p out
# Les logs donnent la durée de chaque run (débit agrégé dans score_cyber.py).
scp -rq -o BatchMode=yes "$H:bench/cyber/out/*" "$H:bench/cyber/*.log" out/
# Le ws300.csv distant peut ne contenir que les derniers runs : on ajoute ses lignes absentes du CSV local.
t=$(mktemp)
if scp -q -o BatchMode=yes $H:bench/ws300.csv "$t" 2>/dev/null; then
  tail -n +2 "$t" | grep -vxFf ../results/ws300.csv >> ../results/ws300.csv || true
fi
rm -f "$t"
