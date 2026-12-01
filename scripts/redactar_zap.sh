#!/usr/bin/env bash
# Redacta cookies de sesion y contrasenas en los reportes de ZAP ANTES de subirlos como
# artefacto (el repo es publico: cualquier cuenta de GitHub puede descargar artefactos).
# Uso: scripts/redactar_zap.sh <carpeta>   (GNU sed en CI y BSD sed en macOS)
set -euo pipefail
D="${1:-.}"
n=0
for f in "$D"/report_*.* "$D"/reportes/zap-*.*; do
  [ -f "$f" ] || continue
  sed -E -i.bak \
    -e 's/((Set-)?Cookie:[[:space:]]*[^=;[:space:]]+=)[^;"<&[:space:]]+/\1[REDACTADO]/g' \
    -e 's/(connect\.sid=)[^;"<&[:space:]]+/\1[REDACTADO]/g' \
    -e 's/((password|verify|ZAP_AUTH_PASS)=)[^&"<[:space:]]+/\1[REDACTADO]/g' \
    "$f"
  rm -f "$f.bak"; n=$((n + 1))
done
echo "Reportes redactados: $n"
