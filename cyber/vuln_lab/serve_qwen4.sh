#!/usr/bin/env bash
set -euo pipefail

cd "$HOME/bench/cyber"
key=$(cat .key)
docker rm -f vllm-bench >/dev/null 2>&1 || true
docker run -d --name vllm-bench --gpus all --ipc host \
  -p 127.0.0.1:8000:8000 --restart unless-stopped \
  -v "$HOME/.cache/huggingface:/root/.cache/huggingface" \
  -e HF_HUB_OFFLINE=1 -e VLLM_USE_RUST_FRONTEND=1 \
  --entrypoint vllm vllm/vllm-openai:qwen4 \
  serve Qwen/Qwen4-35B-A3B-FP8 --api-key "$key" --served-model-name qwen4-35b-a3b \
  --trust-remote-code --enable-prefix-caching --tensor-parallel-size 1 \
  --max-model-len auto --disable-flashinfer-autotune \
  --kv-cache-dtype nvfp4 --attention-config.indexer_kv_dtype fp8 \
  --enable-auto-tool-choice --tool-call-parser qwen4 --reasoning-parser qwen4 \
  --speculative-config '{"method":"mtp","num_speculative_tokens":3,"index_share_for_mtp_iteration":true}'
