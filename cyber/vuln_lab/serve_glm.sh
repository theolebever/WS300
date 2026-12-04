#!/usr/bin/env bash
set -euo pipefail

cd "$HOME/bench/cyber"
model="$HOME/models/GLM-5.3-Flash-GGUF/UD-IQ4_XS/GLM-5.3-Flash-UD-IQ4_XS-00001-of-00005.gguf"
server="$HOME/llama.cpp/build/bin/llama-server"
test -f "$model"
test -x "$server"
test -s .key

docker rm -f vllm-bench >/dev/null 2>&1 || true
pkill -f "$server" >/dev/null 2>&1 || true
for _ in $(seq 20); do
  if ! curl -fsS --max-time 1 http://127.0.0.1:8000/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if curl -fsS --max-time 1 http://127.0.0.1:8000/health >/dev/null 2>&1; then
  echo 'Port 8000 still occupied' >&2
  exit 1
fi
GGML_CUDA_ENABLE_UNIFIED_MEMORY=0 nohup setsid "$server" -m "$model" \
  --alias glm-5.3-flash --api-key-file "$PWD/.key" --host 127.0.0.1 --port 8000 \
  -ngl 999 --jinja --reasoning-format deepseek -fa on \
  -c 294912 -np 8 --kv-unified --spec-type draft-mtp --spec-draft-n-max 3 \
  > glm_artex_server.log 2>&1 < /dev/null &
pid=$!

for _ in $(seq 40); do
  if curl -fsS --max-time 2 http://127.0.0.1:8000/health >/dev/null 2>&1; then
    printf 'GLM ready (pid=%s)\n' "$pid"
    exit 0
  fi
  kill -0 "$pid" 2>/dev/null || break
  sleep 3
done

printf 'GLM did not become ready; see %s/glm_artex_server.log\n' "$PWD" >&2
exit 1
