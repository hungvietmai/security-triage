#!/usr/bin/env bash
# Export the thesis draft to Word. Usage: bash docs/thesis/de-an/build/build.sh [PANDOC_EXE]
# Output: docs/thesis/de-an/out/de-an.docx (generated; not a source file).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DOC="$(dirname "$HERE")"
PANDOC="${1:-C:/Users/Admin/tools/pandoc-3.14/pandoc.exe}"
PY="$DOC/../../../backend/.venv/Scripts/python.exe"
mkdir -p "$DOC/out"
"$PY" -I -B "$HERE/make_reference.py" "$PANDOC" "$DOC/out/reference.docx"
"$PANDOC" \
  "$DOC/phan-dau.md" "$DOC/mo-dau.md" "$DOC/chuong-1.md" "$DOC/chuong-2.md" "$DOC/chuong-3.md" \
  "$DOC/ket-luan.md" "$DOC/tai-lieu-tham-khao.md" "$DOC/phu-luc.md" \
  --from markdown+pipe_tables+grid_tables-raw_tex \
  --lua-filter "$HERE/thesis.lua" \
  --reference-doc "$DOC/out/reference.docx" \
  --metadata lang=vi-VN \
  -o "$DOC/out/de-an.docx"
echo "wrote $DOC/out/de-an.docx"
