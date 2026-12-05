#!/bin/bash
# Planning du 05/12 sur la WS300 : attend le téléchargement de GLM-5.3-Flash NVFP4 (lancé à la main, sans xet),
# puis enchaîne toute la campagne déjà passée sur le GGUF :
#   1. cyber_run.sh glm53nv : vLLM pip + MTP3, éval réflexion et rapide, bench, T=1.0, PoC, chaînage ;
#   2. cyber_run.sh poc-judge : jugement des nouveaux PoC par GLM GGUF (même juge que les runs précédents).
# Lancement : cd ~/bench/cyber && nohup setsid ./plan_nvfp4.sh >> plan_nvfp4.log 2>&1 < /dev/null &
cd "$(dirname "$0")"
log() { echo "$(date '+%F %T') $*"; }
M=~/models/GLM-5.3-Flash-NVFP4
complete() {  # 33 fichiers de poids + index (hf ne renomme un fichier qu'une fois complet ; les .incomplete
  # restants peuvent dater de la 1re tentative xet bloquée, ils ne prouvent rien)
  [ "$(ls $M/model-*-of-00033.safetensors 2>/dev/null | wc -l)" = 33 ] && [ -f $M/model.safetensors.index.json ]
}
for t in 1 2 3 4 5 6; do
  while pgrep -f "[h]f download nvidia/GLM-5.3-Flash-NVFP4" >/dev/null; do sleep 60; done
  complete && break
  log "téléchargement incomplet, relance (essai $t)"
  HF_HUB_DISABLE_XET=1 ~/.local/bin/hf download nvidia/GLM-5.3-Flash-NVFP4 --local-dir $M >> ~/models/dl_glm53_nvfp4.log 2>&1
done
complete || { log "ARRÊT : NVFP4 incomplet après 6 essais"; exit 1; }
log "NVFP4 téléchargé ($(du -sh $M | cut -f1)), $(df -h --output=avail / | tail -1) libres"

for mode in glm53nv poc-judge; do
  log "DÉBUT $mode"
  ./cyber_run.sh $mode > cyber_nvfp4_$mode.log 2>&1 < /dev/null  # cyber_poc-judge.log du 04/12 conservé
  log "FIN $mode (code $?)"
done
./cyber_run.sh stop >/dev/null 2>&1
log "PLANNING NVFP4 TERMINÉ"
