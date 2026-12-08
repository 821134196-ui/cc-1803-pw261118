#!/usr/bin/env bash
# lab-05 一键流水线：三次独立运行采集 -> 证据包(<=48KiB) -> 复查并生成报告。
# 脚本与不可信附件目录分离；ELF 路径作为参数传给 Python，且 Python 以 -I 隔离运行。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ELF="${LAB05_ELF:-$ROOT/.task-inputs/lab-05.elf}"
EVIDENCE="${LAB05_EVIDENCE:-$ROOT/evidence/lab05-evidence.json}"

mkdir -p "$(dirname "$EVIDENCE")" "$ROOT/review"

python3 -I "$ROOT/tools/lab05_collect.py" \
  --elf "$ELF" \
  --out "$EVIDENCE"

python3 -I "$ROOT/tools/lab05_review.py" \
  --evidence "$EVIDENCE" \
  --out-json "$ROOT/review/lab05-review.json" \
  --out-md "$ROOT/review/lab05-review.md" \
  --report-md "$ROOT/REPORT.md"
