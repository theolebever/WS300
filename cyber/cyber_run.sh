#!/bin/bash
# Sur la WS300, détaché : éval cyber des deux modèles, en basculant le conteneur vllm-bench.
# Laisse Qwen3.8 servi à la fin (état d'avant le bench Inkling).
#   ./cyber_run.sh          Inkling fast+think puis Qwen fast+think (suppose Inkling déjà servi)
#   ./cyber_run.sh budget   Inkling fast avec 16k tokens au lieu de 6144 (réponses tronquées)
#   ./cyber_run.sh qwen27b  télécharge Qwen3.8-27B FP8, bench.py (ajouté à ~/bench/ws300.csv) puis fast+think
#   ./cyber_run.sh inkling-t1  retélécharge Inkling, fast+think à T=1.0 / 16k tokens, puis remet Primus servi
#   ./cyber_run.sh glm53   GLM-5.3-Flash GGUF sous llama.cpp, bench.py puis fast+think (glm53-bench / glm53-cyber : l'un des deux)
#   ./cyber_run.sh ds4 | minimax | ds41-cyber | ds41-bench   modèles du planning 03-04/12 (voir plan.sh) ; stop : libère le GPU
#   ./cyber_run.sh qwen4   Qwen4-35B-A3B FP8 (image vllm/vllm-openai:qwen4, options de recipes.vllm.ai) : fast+think puis bench
#   ./cyber_run.sh glm53nv  GLM-5.3-Flash NVFP4 sous vLLM pip (MTP3) : cyber, bench, T=1.0, PoC, chaînage (plan_nvfp4.sh)
#   ./cyber_run.sh glm53nv-retry | glm53nv-judge   relance des réponses coupées | juge NVFP4 de tous les PoC
#   ./cyber_run.sh primus télécharge Llama-Primus-Nemotron-70B, bench.py puis fast ; arrête vLLM à la fin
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
    -v "$HOME/.cache/huggingface:/root/.cache/huggingface" -e HF_HUB_OFFLINE=1 ${DOCKER_ENV:-} \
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
# Depuis la réinstallation du 03/12, ws300 n'a plus accès à Docker (sudo avec mot de passe) : vLLM 0.34.0, la
# version des images Docker utilisées avant, est installé avec pip dans ~/vllm-venv (via uv).
VLLM=0.34.0
# En-têtes Python pour la compilation Triton (pas de python3.12-dev sur la machine réinstallée, pas de sudo) :
# libpython3.12-dev extrait dans ~/pydev (apt-get download + dpkg -x).
export C_INCLUDE_PATH=$HOME/pydev/usr/include/python3.12:$HOME/pydev/usr/include
stop_gpu() {  # arrête tout serveur de modèle et attend que le GPU soit libéré
  pkill -f "llama-server" || true; pkill -f "vllm serve" || true; pkill -f "VLLM::" || true
  docker rm -f vllm-bench >/dev/null 2>&1 || true
  for i in $(seq 40); do
    [ -z "$(nvidia-smi --query-compute-apps=pid --format=csv,noheader)" ] && return 0
    sleep 3; [ "$i" = 20 ] && { pkill -9 -f "llama-server|vllm serve|VLLM::" || true; }
  done
  log "GPU encore occupé :"; nvidia-smi --query-compute-apps=pid,process_name --format=csv,noheader
}
serve_pip() {  # modèle, nom servi, options vLLM...
  local model=$1 name=$2; shift 2
  log "bascule sur $name (vLLM $VLLM pip)"
  stop_gpu
  HF_HUB_OFFLINE=1 nohup setsid ~/vllm-venv/bin/vllm serve "$model" --api-key "$KEY" --served-model-name "$name" \
    --host 127.0.0.1 --port 8000 "$@" > "vllm_$name.log" 2>&1 < /dev/null &
  local pid=$!
  for i in $(seq 240); do
    curl -sf localhost:8000/health >/dev/null && { log "$name prêt"; nvidia_vram; return 0; }
    kill -0 $pid 2>/dev/null || break
    sleep 15
  done
  log "vLLM ne démarre pas :"; grep -E "Error|error" "vllm_$name.log" | tail -5; stop_gpu; return 1
}
lcpp_start() {  # nom servi, premier fichier GGUF, essais "contexte|options|mémoire unifiée 0/1|étiquette"...
  local name=$1 gguf=$2; shift 2
  log "bascule sur $name (llama.cpp)"
  for a in "$@"; do
    IFS='|' read -r CTX opts um LABEL <<< "$a"
    stop_gpu
    log "essai : contexte $CTX, $LABEL"
    GGML_CUDA_ENABLE_UNIFIED_MEMORY=$um nohup setsid ~/llama.cpp/build/bin/llama-server -m "$gguf" \
      --alias "$name" --api-key "$KEY" --host 127.0.0.1 --port 8000 -ngl 999 --jinja --reasoning-format deepseek \
      -fa on -c "$CTX" -np 64 --kv-unified $opts > "${name}_server.log" 2>&1 < /dev/null &
    until curl -sf localhost:8000/health >/dev/null || ! kill -0 $! 2>/dev/null; do sleep 15; done
    kill -0 $! 2>/dev/null && { log "$name prêt, contexte $CTX, $LABEL"; nvidia_vram; break; }
    log "llama-server ne démarre pas :"; grep -E " E " "${name}_server.log" | tail -3
  done
  curl -sf localhost:8000/health >/dev/null
  LCPP=$(~/llama.cpp/build/bin/llama-server --version 2>&1 | grep -o 'build [0-9]*')
}
nvidia_vram() { nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader | sed 's/^/VRAM : /'; }
bench() {  # nom servi, paliers, fin d'étiquette ; $SCEN pour restreindre les scénarios
  (cd .. && python3 bench.py --url http://localhost:8000/v1 --model "$1" --api-key "$KEY" --gpu-ssh local \
    --concurrency "$2" --out ws300.csv --label "WS300 GB300 / $3" ${SCEN:-})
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
  glm53|glm53-bench|glm53-cyber|glm53-t1|glm53-max|glm53-poc)  # GLM-5.3-Flash GGUF UD-IQ4_XS sous llama.cpp (pas de chargeur GGUF glm5-next dans vLLM).
    # glm53 = bench puis éval ; glm53-bench et glm53-cyber = l'un des deux (planning du 03-04/12).
    # glm53-t1 = éval seule à T=1.0 / top_p 0.95 (réglages conseillés pour GLM), tags glm53-*-t1.
    # glm53-max = réflexion avec reasoning_effort=max (T=0.6), tag glm53-max.
    # Le modèle raisonne toujours : le template ne règle que reasoning_effort (low/high/max), d'où 16k tokens
    # aussi en mode rapide. MTP 3 (couche nextn du GGUF, ~81 % acceptés) : son contexte double la KV.
    # Essais : 576k tokens en KV q8_0 (rag tient à 64 utilisateurs), puis avec un ubatch MTP de 512 (le 03/12
    # l'échec venait d'un tampon MTP de 83 Go), puis en mémoire unifiée (secours, débits moins représentatifs),
    # enfin 288k en KV f16 (config du 03/12 ; rag risque des erreurs à 32 et 64 utilisateurs).
    G=~/models/GLM-5.3-Flash-GGUF
    trap stop_gpu EXIT
    MTP="--spec-type draft-mtp --spec-draft-n-max 3"
    Q8="$MTP -ctk q8_0 -ctv q8_0 --spec-draft-type-k q8_0 --spec-draft-type-v q8_0"
    lcpp_start glm-5.3-flash $G/UD-IQ4_XS/GLM-5.3-Flash-UD-IQ4_XS-00001-of-00005.gguf \
      "589824|$Q8|0|MTP3 / KV q8_0" "589824|$Q8 --spec-draft-n-ubatch 512|0|MTP3 / KV q8_0" \
      "589824|$Q8 --spec-draft-n-ubatch 512|1|MTP3 / KV q8_0 / mémoire unifiée" "294912|$MTP|0|MTP3 / KV f16"
    CC=$([ "$CTX" -ge 589824 ] && echo 16 || echo 8)  # ~36k par requête cyber
    if [ "$1" = glm53 ] || [ "$1" = glm53-bench ]; then
      bench glm-5.3-flash 1,2,4,8,16,32,64 "llama.cpp $LCPP / GLM-5.3-Flash UD-IQ4_XS / $LABEL"
    fi
    if [ "$1" = glm53-max ]; then
      python3 cyber_eval.py --model glm-5.3-flash --tag glm53-max $THINK --concurrency $CC \
        --extra '{"chat_template_kwargs":{"reasoning_effort":"max"}}'
    elif [ "$1" = glm53-t1 ]; then
      python3 cyber_eval.py --model glm-5.3-flash --tag glm53-fast-t1 --temperature 1 --max-tokens 16384 --concurrency $CC \
        --extra '{"top_p":0.95,"chat_template_kwargs":{"reasoning_effort":"low"}}'
      python3 cyber_eval.py --model glm-5.3-flash --tag glm53-think-t1 --temperature 1 --max-tokens 16384 --concurrency $CC \
        --extra '{"top_p":0.95,"chat_template_kwargs":{"reasoning_effort":"high"}}'
    elif [ "$1" = glm53-poc ]; then  # PoC (niveau 2) : GLM écrit un exploit pour chacune de ses vulns trouvées
      for src in glm53-think glm53-fast; do
        [ -d out/$src/run1 ] && python3 poc_eval.py gen --model glm-5.3-flash --tag $src --source out/$src/run1 \
          --concurrency $CC --max-tokens 3000 --extra '{"chat_template_kwargs":{"reasoning_effort":"high"}}'
      done
    elif [ "$1" != glm53-bench ]; then
      python3 cyber_eval.py --model glm-5.3-flash --tag glm53-fast --temperature 0 --max-tokens 16384 --concurrency $CC \
        --extra '{"chat_template_kwargs":{"reasoning_effort":"low"}}'
      python3 cyber_eval.py --model glm-5.3-flash --tag glm53-think $THINK --concurrency $CC \
        --extra '{"chat_template_kwargs":{"reasoning_effort":"high"}}'
    fi
    ;;
  ds4)  # DeepSeek-V4-Flash-0731 (304B, FP8 + experts FP4 d'origine, 167 Go) ; options de la fiche, sur 1 GPU
    trap stop_gpu EXIT
    M=deepseek-ai/DeepSeek-V4-Flash-0731
    DS4=(--trust-remote-code --tokenizer-mode deepseek_v4 --kv-cache-dtype fp8 --block-size 256
         --attention-config '{"indexer_kv_dtype": "mxfp4"}' --max-model-len 262144
         --reasoning-parser deepseek_v4 --tool-call-parser deepseek_v4 --enable-auto-tool-choice)
    SPEC="DSpark7"
    serve_pip $M deepseek-v4-flash "${DS4[@]}" \
      --speculative-config '{"method":"dspark","num_speculative_tokens":7,"draft_sample_method":"greedy"}' \
      || { SPEC="sans spéculation"; serve_pip $M deepseek-v4-flash "${DS4[@]}"; }
    python3 cyber_eval.py --model deepseek-v4-flash --tag ds4-fast $FAST --extra '{"chat_template_kwargs":{"thinking":false}}'
    python3 cyber_eval.py --model deepseek-v4-flash --tag ds4-think $THINK \
      --extra '{"chat_template_kwargs":{"thinking":true,"reasoning_effort":"high"}}'
    bench deepseek-v4-flash 1,2,4,8,16,32,64,128 "vllm $VLLM pip / DeepSeek-V4-Flash-0731 / $SPEC"
    ;;
  minimax)  # MiniMax-M3.1-Flash (428B/23B actifs, MXFP8 + experts NVFP4, 252 Go) : la recette vise TP4, ici 1 GPU,
    # donc ~25 Go de KV : KV et indexeur en NVFP4, contexte limité à 64k et 8 requêtes cyber à la fois.
    trap stop_gpu EXIT
    M=MiniMaxAI/MiniMax-M3.1-Flash
    MM=(--block-size 128 --disable-hybrid-kv-cache-manager --kv-cache-dtype nvfp4
        --attention-config '{"indexer_kv_dtype": "nvfp4"}' --max-model-len 65536 --gpu-memory-utilization 0.95
        --reasoning-parser minimax_m3 --tool-call-parser minimax_m3 --enable-auto-tool-choice)
    SPEC="DSpark3"
    # Le prefill Q8KV4 du KV NVFP4 exige CUDA >= 13.4 : /usr/local/cuda est en 13.3, nvcc 13.5 vient du pip nvidia/cu13.
    export CUDACXX=$HOME/vllm-venv/lib/python3.12/site-packages/nvidia/cu13/bin/nvcc PATH=$HOME/vllm-venv/bin:$PATH \
      CPLUS_INCLUDE_PATH=$C_INCLUDE_PATH NVCC_APPEND_FLAGS=-DCCCL_DISABLE_CTK_COMPATIBILITY_CHECK \
      LIBRARY_PATH=/usr/local/cuda/lib64
    # ninja du venv ; Python.h aussi pour le C++ ; les en-têtes du runtime pip sont en 13.0, nvcc en 13.5 ;
    # le pip n'a que libcudart.so.13, pas le libcudart.so que cherche le link.
    VLLM_FLOAT32_MATMUL_PRECISION=high serve_pip $M minimax-m3.1-flash "${MM[@]}" \
      --speculative-config '{"method":"dspark","num_speculative_tokens":3,"kv_cache_dtype":"fp8","draft_sample_method":"probabilistic"}' \
      || { SPEC="sans spéculation"; VLLM_FLOAT32_MATMUL_PRECISION=high serve_pip $M minimax-m3.1-flash "${MM[@]}"; }
    python3 cyber_eval.py --model minimax-m3.1-flash --tag minimax-fast --temperature 0 --max-tokens 16384 --concurrency 8 \
      --extra '{"chat_template_kwargs":{"reasoning_effort":"low"}}'
    python3 cyber_eval.py --model minimax-m3.1-flash --tag minimax-think $THINK --concurrency 8 \
      --extra '{"chat_template_kwargs":{"reasoning_effort":"high"}}'
    bench minimax-m3.1-flash 1,2,4,8,16,32 "vllm $VLLM pip / MiniMax-M3.1-Flash / KV nvfp4 / $SPEC"
    ;;
  ds41-cyber|ds41-bench)  # DeepSeek-V4.1-Flash-1017 GGUF UD-IQ3_XXS sous llama.cpp : 233 Go sur le GPU, la table
    # Engram (IQ4_NL, 111 Go, chargée par --ple à la place de la sienne) reste en RAM. Même en FP4 d'origine la
    # partie GPU (~308 Go) ne tient pas, d'où le 3 bits. Template Unsloth : enable_thinking + reasoning_effort.
    D=~/models/DeepSeek-V4.1-Flash-GGUF
    trap stop_gpu EXIT
    PLE="--ple $D/engram/DeepSeek-V4.1-Flash-1017-engram-IQ4_NL.gguf_file"
    lcpp_start deepseek-v4.1-flash $D/UD-IQ3_XXS/DeepSeek-V4.1-Flash-1017-UD-IQ3_XXS-00001-of-00007.gguf \
      "262144|$PLE --spec-type draft-mtp --spec-draft-n-max 3|0|MTP3" "262144|$PLE|0|sans spéculation" \
      "131072|$PLE|0|sans spéculation"
    if [ "$1" = ds41-cyber ]; then
      python3 cyber_eval.py --model deepseek-v4.1-flash --tag ds41-fast $FAST --concurrency 16 \
        --extra '{"chat_template_kwargs":{"enable_thinking":false}}'
      python3 cyber_eval.py --model deepseek-v4.1-flash --tag ds41-think $THINK --concurrency 16 \
        --extra '{"chat_template_kwargs":{"enable_thinking":true,"reasoning_effort":"high"}}'
    else  # bench réduit : il ne reste qu'une heure le vendredi
      SCEN="--scenarios chat_court" bench deepseek-v4.1-flash 1,8,32 \
        "llama.cpp $LCPP / DeepSeek-V4.1-Flash-1017 UD-IQ3_XXS / $LABEL"
    fi
    ;;
  qwen4)  # Qwen4-35B-A3B FP8 (35B, 3B actifs, ~40 Go) : options de la recette vLLM pour B300, image dédiée.
    trap stop_gpu EXIT
    DOCKER_ENV="-e VLLM_USE_RUST_FRONTEND=1" serve vllm/vllm-openai:qwen4 Qwen/Qwen4-35B-A3B-FP8 qwen4-35b-a3b       --trust-remote-code --enable-prefix-caching --tensor-parallel-size 1 --max-model-len auto       --disable-flashinfer-autotune --kv-cache-dtype nvfp4 --attention-config.indexer_kv_dtype fp8       --enable-auto-tool-choice --tool-call-parser qwen4 --reasoning-parser qwen4       --speculative-config '{"method":"mtp","num_speculative_tokens":3,"index_share_for_mtp_iteration":true}'
    # Réflexion : réglages par défaut du modèle (T=1, top_p 0.95, top_k 20) ; rapide : reasoning_effort=none, T=0.
    python3 cyber_eval.py --model qwen4-35b-a3b --tag qwen4-fast --temperature 0 --max-tokens 16384 --concurrency 16       --extra '{"reasoning_effort":"none"}'
    python3 cyber_eval.py --model qwen4-35b-a3b --tag qwen4-think --temperature 1 --max-tokens 16384 --concurrency 16       --extra '{"reasoning_effort":"high","top_p":0.95,"top_k":20}'
    [ -d out/qwen4-think/run1 ] && python3 poc_eval.py gen --model qwen4-35b-a3b --tag qwen4-think \
      --source out/qwen4-think/run1 --concurrency 16 --max-tokens 3000 --extra '{"reasoning_effort":"high","top_p":0.95,"top_k":20}'
    bench qwen4-35b-a3b 1,2,4,8,16,32 "vllm qwen4 docker / Qwen4-35B-A3B FP8 / KV nvfp4 / MTP3"
    ;;
  poc-judge)  # juge unique (GLM) de tous les PoC générés (out/poc/*) ; recharge GLM sous llama.cpp.
    G=~/models/GLM-5.3-Flash-GGUF
    trap stop_gpu EXIT
    MTP="--spec-type draft-mtp --spec-draft-n-max 3"
    Q8="$MTP -ctk q8_0 -ctv q8_0 --spec-draft-type-k q8_0 --spec-draft-type-v q8_0"
    lcpp_start glm-5.3-flash $G/UD-IQ4_XS/GLM-5.3-Flash-UD-IQ4_XS-00001-of-00005.gguf \
      "589824|$Q8|0|MTP3 / KV q8_0" "294912|$MTP|0|MTP3 / KV f16"
    python3 poc_eval.py judge --model glm-5.3-flash --judge glm --concurrency 16 \
      --extra '{"chat_template_kwargs":{"reasoning_effort":"low"}}'
    # Rejoue les chaînages qui avaient erré quand GLM fut coupé pour qwen4 (GLM up/oisif ici ; idempotent >500c).
    [ -d out/glm53-think/run1 ] && python3 poc_chain.py --model glm-5.3-flash --tag glm53-think \
      --source out/glm53-think/run1 --max-tokens 5000 --extra '{"chat_template_kwargs":{"reasoning_effort":"high"}}'
    ;;
  glm53nv|glm53nv-retry|glm53nv-judge|glm53nv-serve)  # GLM-5.3-Flash NVFP4 (nvidia/GLM-5.3-Flash-NVFP4, 204 Go, KV FP8 calibré) sous vLLM pip,
    # 1 GPU, MTP3. Mêmes protocoles que glm53 (GGUF) : éval rapide + réflexion, T=1.0, PoC, chaînage, bench ;
    # tags glm53nv-*. glm53nv-retry : relance les seules réponses coupées par le budget (retry_budget.py) et les
    # chaînages coupés, avec un budget plus large ; poc-judge re-note ensuite les PoC modifiés.
    # Options perfs : MTP3 (couche nextn du checkpoint, index partagé), ordonnancement asynchrone, prefix caching,
    # chargement multithread. Replis : sans async (combinaison MTP + async), contexte 64k, puis sans spéculation.
    M=$HOME/models/GLM-5.3-Flash-NVFP4
    N=glm-5.3-flash-nvfp4
    export PATH=$HOME/vllm-venv/bin:$PATH  # ninja du venv pour les noyaux compilés au démarrage (comme minimax)
    trap stop_gpu EXIT
    step() { "$@" || log "ÉCHEC (on continue) : $*"; }
    NV=(--kv-cache-dtype fp8 --reasoning-parser glm45 --tool-call-parser glm47 --enable-auto-tool-choice
        --enable-prefix-caching --enable-prompt-tokens-details --gpu-memory-utilization 0.92 --max-num-seqs 128
        --max-num-batched-tokens 16384 --model-loader-extra-config '{"enable_multithread_load": true, "num_threads": 64}')
    MTP3='{"method":"mtp","num_speculative_tokens":3,"index_share_for_mtp_iteration":true}'
    SPEC="MTP3 / async"
    serve_pip $M $N "${NV[@]}" --max-model-len 131072 --async-scheduling --speculative-config "$MTP3" \
      || { SPEC="MTP3"; serve_pip $M $N "${NV[@]}" --max-model-len 131072 --speculative-config "$MTP3"; } \
      || { SPEC="MTP3 / 64k"; serve_pip $M $N "${NV[@]}" --max-model-len 65536 --speculative-config "$MTP3"; } \
      || { SPEC="sans spéculation"; serve_pip $M $N "${NV[@]}" --max-model-len 65536 --async-scheduling; }
    log "configuration retenue : $SPEC"
    LOW='{"chat_template_kwargs":{"reasoning_effort":"low"}}'
    HIGH='{"chat_template_kwargs":{"reasoning_effort":"high"}}'
    if [ "$1" = glm53nv-serve ]; then  # serveur seul : reste up (régénération de PoC pilotée depuis le poste via tunnel SSH)
      log "serveur GLM NVFP4 prêt sur :8000, en attente (Ctrl-C / kill pour libérer le GPU)"
      sleep infinity
    fi
    if [ "$1" = glm53nv-judge ]; then  # juge NVFP4 de tous les PoC (GGUF, Qwen4, NVFP4) : *.judged-nv.jsonl,
      # mêmes réglages que le juge GGUF (reasoning_effort=low, T=0, 1024 tokens), dont les *.judged.jsonl restent.
      step python3 poc_eval.py judge --model $N --judge glm53nv --suffix judged-nv --concurrency 64 --extra "$LOW"
      exit 0
    fi
    if [ "$1" = glm53nv-retry ]; then
      step python3 retry_budget.py --model $N --cyber-tokens 32768 --poc-tokens 8000 \
        --cyber "glm53nv-think:0.6:$HIGH" --cyber "glm53nv-fast:0:$LOW" \
        --cyber "glm53nv-think-t1:1:{\"top_p\":0.95,\"chat_template_kwargs\":{\"reasoning_effort\":\"high\"}}" \
        --cyber "glm53nv-fast-t1:1:{\"top_p\":0.95,\"chat_template_kwargs\":{\"reasoning_effort\":\"low\"}}" \
        --poc "glm53nv-think:$HIGH" --poc "glm53nv-fast:$HIGH"
      # Chaînages coupés à 5000 tokens : l'original part dans out/_budget_bak, poc_chain refait les manquants.
      C=out/chain/glm53nv-think
      mkdir -p out/_budget_bak/chain/glm53nv-think
      for fx in java_seccode railsgoat; do [ -f $C/$fx.md ] && mv $C/$fx.md out/_budget_bak/chain/glm53nv-think/; done
      step python3 poc_chain.py --model $N --tag glm53nv-think --source out/glm53nv-think/run1 --max-tokens 12000 \
        --extra "$HIGH"
      exit 0
    fi
    step python3 cyber_eval.py --model $N --tag glm53nv-think $THINK --concurrency 16 --extra "$HIGH"
    step python3 cyber_eval.py --model $N --tag glm53nv-fast --temperature 0 --max-tokens 16384 --concurrency 16 --extra "$LOW"
    step bench $N 1,2,4,8,16,32,64 "vllm $VLLM pip / GLM-5.3-Flash NVFP4 / KV fp8 / $SPEC"
    step python3 cyber_eval.py --model $N --tag glm53nv-fast-t1 --temperature 1 --max-tokens 16384 --concurrency 16 \
      --extra '{"top_p":0.95,"chat_template_kwargs":{"reasoning_effort":"low"}}'
    step python3 cyber_eval.py --model $N --tag glm53nv-think-t1 --temperature 1 --max-tokens 16384 --concurrency 16 \
      --extra '{"top_p":0.95,"chat_template_kwargs":{"reasoning_effort":"high"}}'
    for src in glm53nv-think glm53nv-fast; do
      [ -d out/$src/run1 ] && step python3 poc_eval.py gen --model $N --tag $src --source out/$src/run1 \
        --concurrency 16 --max-tokens 3000 --extra "$HIGH"
    done
    [ -d out/glm53nv-think/run1 ] && step python3 poc_chain.py --model $N --tag glm53nv-think \
      --source out/glm53nv-think/run1 --max-tokens 5000 --extra "$HIGH"
    ;;
  stop) stop_gpu ;;
esac
log "terminé : ~/bench/cyber/out"
