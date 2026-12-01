#!/usr/bin/env bash
# Pruebas de regresion DAST con curl (gate del job dast).
# Cada PR de remediacion agrega aqui la prueba que demuestra su correccion,
# para que la vulnerabilidad no vuelva (clase 6: "convertir el hallazgo en prueba").
# Uso: ZAP_AUTH_USER=... ZAP_AUTH_PASS=... scripts/regresiones_dast.sh http://localhost:4000
set -euo pipefail
B="${1:?uso: regresiones_dast.sh <url_base>}"
# Fail closed: sin credenciales de prueba las regresiones autenticadas no se podrian correr
: "${ZAP_AUTH_USER:?falta ZAP_AUTH_USER (scripts/crear_usuario_zap.sh)}" "${ZAP_AUTH_PASS:?falta ZAP_AUTH_PASS}"
J=$(mktemp -d); trap 'rm -rf "$J"' EXIT
fallas=0; total=0

# esperar <nombre> <valor_obtenido> <patron_esperado (regex extendida)>
esperar() {
  total=$((total + 1))
  if grep -qE "$3" <<< "$2"; then
    echo "PASA  $1  ($2)"
  else
    echo "::error::REGRESION $1: obtenido '$2', esperado /$3/"; fallas=1
  fi
}
estado() { curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "$@"; }

# --- Control de acceso: las paginas privadas exigen sesion (ASVS V8 / T-S01) ---
for ruta in /dashboard /profile /contributions /allocations/1 /memos /benefits /research; do
  esperar "anonimo $ruta redirige a /login" "$(estado "$B$ruta")" '^302 .*/login$'
done

# --- Autenticacion: credenciales invalidas no inician sesion ---
esperar "login con clave incorrecta no redirige" \
  "$(estado -X POST "$B/login" --data 'userName=admin&password=incorrecta&_csrf=')" '^200 '

# --- Sesion: el usuario de la corrida entra y obtiene sesion ---
esperar "login del usuario de prueba" \
  "$(estado -c "$J/c" -b "$J/c" -X POST "$B/login" --data-urlencode "userName=$ZAP_AUTH_USER" \
     --data-urlencode "password=$ZAP_AUTH_PASS" --data-urlencode '_csrf=')" '^302 .*/dashboard$'

# --- Regresiones agregadas por los PR de remediacion ---
# Cada PR agrega su archivo en scripts/regresiones.d/ (se cargan en orden; usan esperar/estado/$B/$J)
for extra in "$(dirname "$0")"/regresiones.d/*.sh; do
  [ -f "$extra" ] || continue
  echo "== $(basename "$extra")"
  # shellcheck source=/dev/null
  . "$extra"
done

echo "Regresiones: $total pruebas, $([ $fallas -eq 0 ] && echo 'todas pasan' || echo 'HAY FALLAS')"
exit $fallas
