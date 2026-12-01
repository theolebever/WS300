#!/bin/bash
# Depuis WSL : attend la fin de cyber_run.sh sur la WS300 puis rapatrie résultats, logs et ws300.csv.
export SSH_AUTH_SOCK=~/.ssh/agent.sock
H=ws300@59.120.21.64
cd "$(dirname "$0")"
while ssh -n -o BatchMode=yes $H 'pgrep -f [c]yber_run.sh >/dev/null'; do sleep 30; done
ssh -n -o BatchMode=yes $H 'tail -8 $(ls -t bench/cyber/*.log | head -1)'
mkdir -p cyber_out
# Les logs donnent la durée de chaque run (débit agrégé dans score_cyber.py).
scp -rq -o BatchMode=yes "$H:bench/cyber/out/*" "$H:bench/cyber/*.log" cyber_out/
scp -q -o BatchMode=yes $H:bench/ws300.csv .
