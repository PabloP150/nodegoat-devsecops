#!/usr/bin/env bash
# Crea el usuario de prueba de ESTA corrida (signup) y verifica que inicia sesion.
# Las credenciales vienen de variables efimeras (ZAP_AUTH_USER / ZAP_AUTH_PASS),
# generadas y enmascaradas en el job dast; nunca hay credenciales en el repo.
# Falla cerrado: si el login no lleva a /dashboard con sesion valida, exit 1.
# Uso: ZAP_AUTH_USER=... ZAP_AUTH_PASS=... scripts/crear_usuario_zap.sh http://localhost:4000
set -euo pipefail
B="${1:?uso: crear_usuario_zap.sh <url_base>}"
: "${ZAP_AUTH_USER:?falta ZAP_AUTH_USER}" "${ZAP_AUTH_PASS:?falta ZAP_AUTH_PASS}"
J=$(mktemp -d); trap 'rm -rf "$J"' EXIT

codigo=$(curl -sS -o "$J/signup.html" -w '%{http_code}' -c "$J/c" -b "$J/c" -X POST "$B/signup" \
  --data-urlencode "userName=$ZAP_AUTH_USER" --data-urlencode "firstName=Zap" \
  --data-urlencode "lastName=Scanner" --data-urlencode "password=$ZAP_AUTH_PASS" \
  --data-urlencode "verify=$ZAP_AUTH_PASS" --data-urlencode "email=$ZAP_AUTH_USER@example.com" \
  --data-urlencode "_csrf=")
echo "signup -> HTTP $codigo"

rm -f "$J/c"
destino=$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' -c "$J/c" -b "$J/c" -X POST "$B/login" \
  --data-urlencode "userName=$ZAP_AUTH_USER" --data-urlencode "password=$ZAP_AUTH_PASS" --data-urlencode "_csrf=")
echo "login  -> $destino"
case "$destino" in
  "302 "*/dashboard) ;;
  *) echo "::error::El usuario de prueba no pudo iniciar sesion (esperado 302 -> /dashboard)"; exit 1 ;;
esac

# Sin tuberia: con pipefail, "curl | grep -q" falla al azar (grep cierra antes y curl recibe SIGPIPE)
cuerpo=$(curl -sS -b "$J/c" "$B/dashboard")
if ! grep -q 'href="/logout"' <<< "$cuerpo"; then
  echo "::error::Sesion invalida: /dashboard no muestra el indicador de sesion (href=\"/logout\")"; exit 1
fi
echo "OK: usuario de prueba creado y con sesion valida"
