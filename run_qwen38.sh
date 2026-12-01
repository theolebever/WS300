#!/bin/bash
# Enchaîne sur la machine, sans dépendre de la connexion SSH :
#   téléchargement du modèle -> conteneur vllm-bench (vLLM 0.34.0) -> bench en localhost.
# Config proche des DGX Spark (vllm-fn) : même checkpoint, parsers, MTP 3 tokens (MTP standard, sans patch).
# Lancement : cd ~/bench && nohup setsid ./run_qwen38.sh > run.log 2>&1 &
# Clé API : ~/bench/.key (chmod 600).
set -euo pipefail
cd "$(dirname "$0")"
MODEL=nvidia/Qwen3.8-Flash-Next-NVFP4
NAME=qwen3.8-flash-next  # même nom servi que sur les DGX
IMAGE=vllm/vllm-openai:v0.34.0
MIN_FREE_GB=20
KEY=$(cat .key)
log() { echo "$(date '+%F %T') $*"; }

docker image inspect "$IMAGE" >/dev/null || docker pull "$IMAGE"

# hf download reprend là où il s'est arrêté : on relance en cas de coupure réseau.
for try in 1 2 3 4 5; do
  log "téléchargement de $MODEL (essai $try)"
  docker rm -f hf-dl >/dev/null 2>&1 || true
  docker run -d --name hf-dl -v "$HOME/.cache/huggingface:/root/.cache/huggingface" \
    --entrypoint hf "$IMAGE" download "$MODEL" >/dev/null
  while [ "$(docker inspect -f '{{.State.Running}}' hf-dl)" = true ]; do
    free=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
    if [ "$free" -lt "$MIN_FREE_GB" ]; then  # le disque sert aussi à etcd, Harbor...
      docker stop hf-dl >/dev/null; log "ARRÊT : plus que ${free} Go libres"; exit 1
    fi
    sleep 30
  done
  rc=$(docker inspect -f '{{.State.ExitCode}}' hf-dl)
  docker logs hf-dl 2>&1 | tail -n 2; docker rm hf-dl >/dev/null
  [ "$rc" = 0 ] && break
  [ "$try" = 5 ] && { log "téléchargement en échec"; exit 1; }
  sleep 60
done
log "modèle téléchargé, $(df -h --output=avail / | tail -1) libres"

docker rm -f vllm-bench >/dev/null 2>&1 || true
docker run -d --name vllm-bench --gpus all --ipc host -p 8000:8000 --restart unless-stopped \
  -v "$HOME/.cache/huggingface:/root/.cache/huggingface" -e HF_HUB_OFFLINE=1 \
  --entrypoint vllm "$IMAGE" serve "$MODEL" --api-key "$KEY" --served-model-name "$NAME" \
  --reasoning-parser qwen3 --enable-auto-tool-choice --tool-call-parser qwen3_coder \
  --mamba-ssm-cache-dtype bfloat16 --enable-prompt-tokens-details \
  --speculative-config '{"method":"mtp","num_speculative_tokens":3}' >/dev/null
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
  -d "{\"model\":\"$NAME\",\"messages\":[{\"role\":\"user\",\"content\":\"Combien font 17*23 ? Réponds juste le nombre.\"}],\"max_tokens\":2000}" \
  | python3 -c 'import json,sys; m=json.load(sys.stdin)["choices"][0]["message"]; print("réponse :", m.get("content"))' \
  || log "test de cohérence en échec, bench lancé quand même"

python3 bench.py --url http://localhost:8000/v1 --model "$NAME" --api-key "$KEY" --gpu-ssh local \
  --concurrency 1,2,4,8,16,32,64,128 --out ws300.csv \
  --label "WS300 GB300 / vllm 0.34.0 / Qwen3.8-Flash-Next NVFP4 / MTP3"
log "terminé : ~/bench/ws300.csv et ws300.xlsx"
