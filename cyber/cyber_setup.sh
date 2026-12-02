#!/bin/bash
# Depuis WSL : copie bench.py, cyber_eval.py + vérités terrain Themis sur la WS300 et clone les corpus publics.
# ~/bench/.key (clé API de vLLM) doit déjà exister sur la machine.
set -euo pipefail
export SSH_AUTH_SOCK=~/.ssh/agent.sock
H=ws300@59.120.21.64
cd "$(dirname "$0")/../.."   # dossier Dev : Test WS300/ et Themis/ côte à côte
ssh -o BatchMode=yes $H 'mkdir -p bench/cyber/gt bench/cyber/corpora'
scp -q -o BatchMode=yes "Test WS300/bench.py" "Test WS300/to_excel.py" $H:bench/
scp -q -o BatchMode=yes "Test WS300/cyber/cyber_eval.py" "Test WS300/cyber/cyber_run.sh" $H:bench/cyber/
ssh -o BatchMode=yes $H "sed -i 's/\r$//' bench/cyber/cyber_run.sh && chmod +x bench/cyber/cyber_run.sh"
scp -q -o BatchMode=yes Themis/bench/ground-truth/*.json $H:bench/cyber/gt/
# WebGoat épinglé au commit des runs du 30/11 : le dépôt a bougé le 01/12.
ssh -o BatchMode=yes $H 'cd bench/cyber && ln -sf ../.key .key && cd corpora &&
  for r in JoyChou93/java-sec-code OWASP/OWASPWebGoatPHP OWASP/railsgoat juice-shop/juice-shop WebGoat/WebGoat; do
    [ -d "$(basename $r)" ] || git clone -q --depth 1 https://github.com/$r
  done
  git -C WebGoat fetch -q --depth 1 origin 4e98f1c && git -C WebGoat -c advice.detachedHead=false checkout -q 4e98f1c
  du -sh *; for d in *; do echo $d $(git -C $d rev-parse --short HEAD); done'
