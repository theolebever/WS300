#!/bin/bash
# Sur la WS300, détaché : éval cyber des deux modèles, en basculant le conteneur vllm-bench.
# Laisse Qwen3.8 servi à la fin (état d'avant le bench Inkling).
#   ./cyber_run.sh          Inkling fast+think puis Qwen fast+think (suppose Inkling déjà servi)
#   ./cyber_run.sh budget   Inkling fast avec 16k tokens au lieu de 6144 (réponses tronquées)
#   ./cyber_run.sh qwen27b  télécharge Qwen3.8-27B FP8, bench.py (ajouté à ~/bench/ws300.csv) puis fast+think
#   ./cyber_run.sh inkling-t1  retélécharge Inkling, fast+think à T=1.0 / 16k tokens, puis remet Primus servi
#   ./cyber_run.sh primus  télécharge Llama-Primus-Nemotron-70B, bench.py puis fast ; arrête vLLM à la fin
# Lancement : cd ~/bench/cyber && nohup setsid ./cyber_run.sh [mode] > cyber_<mode>.log 2>&1 < /dev/null &
set -euo pipefail
cd "$(dirname "$0")"
KEY=$(cat .key)
log() { echo "$(date '+%F %T') $*"; }
serve() {  # image, modèle, nom servi, options vLLM...
  local image=$1 model=$2 name=$3; shift 3
  log "bascule sur $name"
  docker rm -f vllm-bench >/dev/null 2>&1 || true
  docker run -d --name vllm-bench --gpus all --ipc host -p 8000:8000 --restart unless-stopped \
    -v "$HOME/.cache/huggingface:/root/.cache/huggingface" -e HF_HUB_OFFLINE=1 \
    --entrypoint vllm "$image" serve "$model" --api-key "$KEY" --served-model-name "$name" "$@" >/dev/null
  for i in $(seq 240); do
    curl -sf localhost:8000/health >/dev/null && { log "$name prêt"; return 0; }
    [ "$(docker inspect -f '{{.State.Running}}' vllm-bench)" = true ] || break
    sleep 15
  done
  log "vLLM ne démarre pas :"; docker logs --tail 40 vllm-bench 2>&1; return 1
}
download() {  # image, modèle ; hf reprend les fichiers partiels, s'arrête sous 20 Go libres (etcd, Harbor...)
  for try in 1 2 3 4 5; do
    log "téléchargement de $2 (essai $try)"
    docker rm -f hf-dl >/dev/null 2>&1 || true
    docker run -d --name hf-dl -v "$HOME/.cache/huggingface:/root/.cache/huggingface" --entrypoint hf "$1" download "$2" >/dev/null
    while [ "$(docker inspect -f '{{.State.Running}}' hf-dl)" = true ]; do
      free=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
      [ "$free" -lt 20 ] && { docker stop hf-dl >/dev/null; log "ARRÊT : plus que ${free} Go libres"; return 1; }
      sleep 30
    done
    rc=$(docker inspect -f '{{.State.ExitCode}}' hf-dl); docker rm hf-dl >/dev/null
    [ "$rc" = 0 ] && { log "téléchargé, $(df -h --output=avail / | tail -1) libres"; return 0; }
    sleep 60
  done
  return 1
}
# Mêmes options que ws300/run_inkling.sh et ws300/run_qwen38.sh.
serve_inkling() {
  serve vllm/vllm-openai:nightly thinkingmachines/Inkling-2-Mini inkling-2-mini \
    --tensor-parallel-size 1 --reasoning-parser inkling --enable-auto-tool-choice --tool-call-parser inkling \
    --speculative-config '{"method":"dspark","num_speculative_tokens":7,"draft_sample_method":"probabilistic"}'
}
serve_qwen() {
  serve vllm/vllm-openai:v0.34.0 nvidia/Qwen3.8-Flash-Next-NVFP4 qwen3.8-flash-next \
    --reasoning-parser qwen3 --enable-auto-tool-choice --tool-call-parser qwen3_coder \
    --mamba-ssm-cache-dtype bfloat16 --enable-prompt-tokens-details \
    --speculative-config '{"method":"mtp","num_speculative_tokens":3}'
}
serve_qwen27b() {  # spéculation en argument : MTP 3 comme Flash-Next, sinon repli sans
  serve vllm/vllm-openai:v0.34.0 Qwen/Qwen3.8-27B-FP8 qwen3.8-27b \
    --reasoning-parser qwen3 --enable-auto-tool-choice --tool-call-parser qwen3_coder \
    --mamba-ssm-cache-dtype bfloat16 --enable-prompt-tokens-details "$@"
}
FAST="--temperature 0 --max-tokens 6144"
THINK="--temperature 0.6 --max-tokens 16384"
INK_FAST='{"reasoning_effort":"none"}'

case "${1:-all}" in
  all)
    python3 cyber_eval.py --model inkling-2-mini --tag inkling-fast $FAST --extra "$INK_FAST"
    python3 cyber_eval.py --model inkling-2-mini --tag inkling-think $THINK --extra '{"reasoning_effort":"high"}'
    serve_qwen
    python3 cyber_eval.py --model qwen3.8-flash-next --tag qwen-fast $FAST --extra '{"chat_template_kwargs":{"enable_thinking":false}}'
    python3 cyber_eval.py --model qwen3.8-flash-next --tag qwen-think $THINK --extra '{"chat_template_kwargs":{"enable_thinking":true}}'
    ;;
  budget)
    serve_inkling
    python3 cyber_eval.py --model inkling-2-mini --tag inkling-fast16k --temperature 0 --max-tokens 16384 --extra "$INK_FAST"
    serve_qwen
    ;;
  qwen27b)
    trap serve_qwen EXIT  # remet Flash-Next servi, même en cas d'échec
    download vllm/vllm-openai:v0.34.0 Qwen/Qwen3.8-27B-FP8
    SPEC="MTP3"
    serve_qwen27b --speculative-config '{"method":"mtp","num_speculative_tokens":3}' \
      || { SPEC="sans spéculation"; serve_qwen27b; }
    (cd .. && python3 bench.py --url http://localhost:8000/v1 --model qwen3.8-27b --api-key "$KEY" --gpu-ssh local \
      --concurrency 1,2,4,8,16,32,64,128 --out ws300.csv --label "WS300 GB300 / vllm 0.34.0 / Qwen3.8-27B FP8 / $SPEC")
    python3 cyber_eval.py --model qwen3.8-27b --tag qwen27b-fast $FAST --extra '{"chat_template_kwargs":{"enable_thinking":false}}'
    python3 cyber_eval.py --model qwen3.8-27b --tag qwen27b-think $THINK --extra '{"chat_template_kwargs":{"enable_thinking":true}}'
    ;;
  inkling-t1)  # Inkling à T=1.0 (generation_config du modèle) : à T=0 il boucle jusqu'au budget. Remet Primus à la fin
    trap 'serve vllm/vllm-openai:v0.34.0 trend-cybertron/Llama-Primus-Nemotron-70B-Instruct primus-nemotron-70b' EXIT
    download vllm/vllm-openai:nightly thinkingmachines/Inkling-2-Mini
    serve_inkling
    python3 cyber_eval.py --model inkling-2-mini --tag inkling-fast-t1 --temperature 1 --max-tokens 16384 --extra "$INK_FAST"
    python3 cyber_eval.py --model inkling-2-mini --tag inkling-think-t1 --temperature 1 --max-tokens 16384 \
      --extra '{"reasoning_effort":"high"}'
    ;;
  primus)  # Llama-Primus-Nemotron-70B (BF16) : pas de raisonnement ni de brouillon de spéculation, mode rapide seul
    M=trend-cybertron/Llama-Primus-Nemotron-70B-Instruct
    trap 'docker rm -f vllm-bench >/dev/null 2>&1 || true' EXIT  # libère le GPU à la fin
    download vllm/vllm-openai:v0.34.0 $M
    serve vllm/vllm-openai:v0.34.0 $M primus-nemotron-70b
    (cd .. && python3 bench.py --url http://localhost:8000/v1 --model primus-nemotron-70b --api-key "$KEY" --gpu-ssh local \
      --concurrency 1,2,4,8,16,32,64,128 --out ws300.csv \
      --label "WS300 GB300 / vllm 0.34.0 / Primus-Nemotron-70B BF16 / sans spéculation")
    python3 cyber_eval.py --model primus-nemotron-70b --tag primus-fast $FAST
    ;;
esac
log "terminé : ~/bench/cyber/out"
