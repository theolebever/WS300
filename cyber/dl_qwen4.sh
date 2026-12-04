#!/bin/bash
# Télécharge Qwen4-35B-A3B FP8 et l'image vLLM dédiée, puis crée ~/models/.ready-qwen4 (attendu par plan.sh).
cd "$(dirname "$0")"
while pgrep -f "hf download Qwen/Qwen4" >/dev/null; do sleep 30; done  # 1er téléchargement lancé à la main
for t in 1 2 3 4 5; do
  ~/vllm-venv/bin/hf download Qwen/Qwen4-35B-A3B-FP8 >> dl_qwen4.log 2>&1 && docker pull -q vllm/vllm-openai:qwen4 >> pull_qwen4.log 2>&1 \
    && { touch ~/models/.ready-qwen4; echo "$(date '+%F %T') qwen4 téléchargé (poids + image)" >> plan.log; exit 0; }
  sleep 60
done
echo "$(date '+%F %T') ÉCHEC du téléchargement de qwen4" >> plan.log
