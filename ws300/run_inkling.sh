#!/bin/bash
# Enchaîne sur la WS300, sans dépendre de la connexion SSH :
#   attend la fin de run_qwen38.sh, du pull de l'image nightly et du téléchargement d'Inkling 2 Mini,
#   puis conteneur vllm-bench (recette vLLM GB300 : TP1, DSpark 7 tokens) -> même bench, ajouté à ws300.csv.
# Lancement : cd ~/bench && nohup setsid ./run_inkling.sh > run_inkling.log 2>&1 < /dev/null &
# Clé API : ~/bench/.key (chmod 600).
set -euo pipefail
cd "$(dirname "$0")"
MODEL=thinkingmachines/Inkling-2-Mini
NAME=inkling-2-mini
IMAGE=vllm/vllm-openai:nightly  # vLLM >= 0.35 requis, pas encore sorti
MIN_FREE_GB=20
KEY=$(cat .key)
log() { echo "$(date '+%F %T') $*"; }

log "attente de la fin du bench Qwen3.8 et des téléchargements"
while pgrep -f "^/bin/bash ./run_qwen38.sh" >/dev/null || pgrep -f "^docker pull $IMAGE" >/dev/null \
      || [ "$(docker inspect -f '{{.State.Running}}' hf-dl-inkling 2>/dev/null)" = true ]; do
  sleep 60
done

for try in 1 2 3; do docker image inspect "$IMAGE" >/dev/null 2>&1 && break; log "pull $IMAGE (essai $try)"; docker pull "$IMAGE" || sleep 60; done
docker image inspect "$IMAGE" >/dev/null

# hf download reprend les fichiers partiels et ne refait rien si tout est là.
for try in 1 2 3 4 5; do
  log "vérification/téléchargement de $MODEL (essai $try)"
  docker rm -f hf-dl-inkling >/dev/null 2>&1 || true
  docker run -d --name hf-dl-inkling -v "$HOME/.cache/huggingface:/root/.cache/huggingface" \
    --entrypoint hf "$IMAGE" download "$MODEL" >/dev/null
  while [ "$(docker inspect -f '{{.State.Running}}' hf-dl-inkling)" = true ]; do
    free=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
    if [ "$free" -lt "$MIN_FREE_GB" ]; then
      docker stop hf-dl-inkling >/dev/null; log "ARRÊT : plus que ${free} Go libres"; exit 1
    fi
    sleep 30
  done
  rc=$(docker inspect -f '{{.State.ExitCode}}' hf-dl-inkling)
  docker logs hf-dl-inkling 2>&1 | tail -n 2; docker rm hf-dl-inkling >/dev/null
  [ "$rc" = 0 ] && break
  [ "$try" = 5 ] && { log "téléchargement en échec"; exit 1; }
  sleep 60
done
VERSION=$(docker run --rm --entrypoint python3 "$IMAGE" -c 'import vllm; print(vllm.__version__)' 2>/dev/null | tail -1)
log "modèle prêt, vLLM $VERSION, $(df -h --output=avail / | tail -1) libres"

docker rm -f vllm-bench >/dev/null 2>&1 || true
docker run -d --name vllm-bench --gpus all --ipc host -p 8000:8000 --restart unless-stopped \
  -v "$HOME/.cache/huggingface:/root/.cache/huggingface" -e HF_HUB_OFFLINE=1 \
  --entrypoint vllm "$IMAGE" serve "$MODEL" --api-key "$KEY" --served-model-name "$NAME" \
  --tensor-parallel-size 1 --reasoning-parser inkling --enable-auto-tool-choice --tool-call-parser inkling \
  --speculative-config '{"method":"dspark","num_speculative_tokens":7,"draft_sample_method":"probabilistic"}' >/dev/null
log "vllm-bench démarré, attente de l'API"
for i in $(seq 240); do  # 1 h max
  curl -sf localhost:8000/health >/dev/null && break
  if [ "$(docker inspect -f '{{.State.Running}}' vllm-bench)" != true ] || [ "$i" = 240 ]; then
    log "vLLM ne démarre pas :"; docker logs --tail 40 vllm-bench 2>&1; exit 1
  fi
  sleep 15
done
log "API prête. Test de cohérence :"
curl -s localhost:8000/v1/chat/completions -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d "{\"model\":\"$NAME\",\"reasoning_effort\":\"low\",\"messages\":[{\"role\":\"user\",\"content\":\"Combien font 17*23 ? Réponds juste le nombre.\"}],\"max_tokens\":4000}" \
  | python3 -c 'import json,sys; m=json.load(sys.stdin)["choices"][0]["message"]; print("réponse :", m.get("content"))' \
  || log "test de cohérence en échec, bench lancé quand même"

python3 bench.py --url http://localhost:8000/v1 --model "$NAME" --api-key "$KEY" --gpu-ssh local \
  --concurrency 1,2,4,8,16,32,64,128 --out ws300.csv \
  --label "WS300 GB300 / vllm $VERSION / Inkling-2-Mini NVFP4 / DSpark7"
log "terminé : ~/bench/ws300.csv et ws300.xlsx"
