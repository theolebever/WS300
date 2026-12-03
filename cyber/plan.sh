#!/bin/bash
# Planning du 03-04/12 sur la WS300 (machine rendue le vendredi 4 à 18 h, heure de Paris). Deux files :
#   - téléchargements à la suite (le débit total plafonne à ~10 Mo/s), chaque modèle prêt crée ~/models/.ready-<nom> ;
#   - tests GPU à la suite, chacun avec une heure limite (heure de Paris ; la machine est en CST, +7 h).
# Une étape qui dépasse sa limite est arrêtée (les paliers déjà mesurés restent dans ws300.csv), une étape qui
# échoue n'arrête pas les suivantes.
# Lancement : cd ~/bench/cyber && nohup setsid ./plan.sh > plan.log 2>&1 < /dev/null &
cd "$(dirname "$0")"
log() { echo "$(date '+%F %T') $*"; }
left() { echo $(( $(TZ=Europe/Paris date -d "$1" +%s) - $(date +%s) )); }  # secondes jusqu'à une heure de Paris
HF=~/vllm-venv/bin/hf

get() {  # nom, arguments de hf download
  local name=$1; shift
  [ -f ~/models/.ready-$name ] && return 0
  for t in 1 2 3 4 5; do
    log "téléchargement $name (essai $t)"
    "$HF" download "$@" >> "dl_$name.log" 2>&1 && { touch ~/models/.ready-$name; log "$name téléchargé, $(df -h --output=avail / | tail -1) libres"; return 0; }
    sleep 60
  done
  log "ÉCHEC du téléchargement de $name"; return 1
}
downloads() {
  until grep -q DONE ~/models/GLM-5.3-Flash-GGUF/dl.log; do sleep 60; done
  until [ -x "$HF" ]; do sleep 60; done
  get ds4 deepseek-ai/DeepSeek-V4-Flash-0731
  get minimax MiniMaxAI/MiniMax-M3.1-Flash
  get ds41 unsloth/DeepSeek-V4.1-Flash-1017-GGUF --local-dir ~/models/DeepSeek-V4.1-Flash-GGUF \
    --include "UD-IQ3_XXS/*-0000[1-6]-of-00007.gguf" "engram/*IQ4_NL*"
  log "téléchargements terminés"
}

wait_ready() {  # nom, heure limite
  until [ -f ~/models/.ready-$1 ]; do
    [ "$(left "$2")" -le 0 ] && { log "ABANDON $1 : pas téléchargé avant $2"; return 1; }
    sleep 60
  done
}
step() {  # heure limite, mode de cyber_run.sh
  [ "$(left "$1")" -le 0 ] && { log "SAUTÉ $2 : limite $1 déjà passée"; return 1; }
  log "DÉBUT $2 (limite $1)"
  setsid ./cyber_run.sh "$2" > "cyber_$2.log" 2>&1 < /dev/null &
  local pid=$!
  while kill -0 $pid 2>/dev/null; do
    if [ "$(left "$1")" -le 0 ]; then
      log "LIMITE atteinte, arrêt de $2"; kill -TERM -- -$pid; sleep 30; kill -KILL -- -$pid 2>/dev/null
    fi
    sleep 30
  done
  wait $pid; log "FIN $2 (code $?)"
  ./cyber_run.sh stop >/dev/null 2>&1
}

pgrep -f "hf download" >/dev/null || downloads > dl_queue.log 2>&1 &  # la file de la 1re version continue sinon
until grep -q DONE ~/models/GLM-5.3-Flash-GGUF/dl.log; do
  pgrep -f "bash dl.sh" >/dev/null || { log "ARRÊT : le téléchargement de GLM s'est arrêté sans DONE"; exit 1; }
  sleep 60
done
[ "$(git -C corpora/WebGoat rev-parse --short=7 HEAD)" = 4e98f1c ] || { log "ARRÊT : WebGoat pas sur 4e98f1c"; exit 1; }
# Relancé à 14 h : l'éval GLM (lancée par la 1re version) va bien plus vite que prévu, on l'attend puis le bench
# GLM prend le créneau où DeepSeek-V4-Flash se télécharge encore, au lieu de laisser le GPU vide.
while pgrep -f "cyber_run.sh glm53-cyber" >/dev/null; do sleep 60; done
[ -d out/glm53-think/run3 ] || step "2026-12-04 08:00" glm53-cyber
step "2026-12-04 00:30" glm53-bench
wait_ready ds4 "2026-12-04 06:00" && step "2026-12-04 08:00" ds4
wait_ready minimax "2026-12-04 10:00" && step "2026-12-04 10:45" minimax
wait_ready ds41 "2026-12-04 13:00" && { step "2026-12-04 15:45" ds41-cyber; step "2026-12-04 16:45" ds41-bench; }
log "PLANNING TERMINÉ"
