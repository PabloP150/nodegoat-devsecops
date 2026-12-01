# shellcheck shell=bash
# Respaldo de los FP de ZAP 40012/40014 (EXC-DAST-05/06): payloads reales en /memos quedan codificados
if [ -s "$J/c" ]; then
  curl -sS -o /dev/null -b "$J/c" -X POST "$B/memos" \
    --data-urlencode 'memo=<script>alert(31)</script> <img src=x onerror=alert(32)> [x](javascript:alert(33))'
  memos=$(curl -sS -b "$J/c" "$B/memos")
  esperar "XSS: el memo se guardo y se muestra codificado" "$(command grep -c '&lt;script&gt;alert(31)' <<< "$memos")" '^[1-9]'
  esperar "XSS: <script> en memo queda codificado" "$(command grep -c '<script>alert(31)' <<< "$memos")" '^0$'
  esperar "XSS: onerror en memo queda codificado" "$(command grep -c '<img src=x onerror' <<< "$memos")" '^0$'
  esperar "XSS: enlace javascript: en memo se elimina" "$(command grep -c 'javascript:alert(33)' <<< "$memos")" '^0$'
fi
