# shellcheck shell=bash
# fix/control-acceso: control de acceso por funcion (/benefits solo admin, CWE-285) e IDOR en /allocations (CWE-639)
if [ -s "$J/c" ]; then
  esperar "usuario sin rol admin recibe 403 en /benefits" "$(estado -b "$J/c" "$B/benefits")" '^403 '
  esperar "usuario sin rol admin no puede modificar beneficios" \
    "$(estado -b "$J/c" -X POST "$B/benefits" --data 'userId=2&benefitStartDate=2020-01-01&_csrf=')" '^403 '
  ajenas=$(curl -sS -b "$J/c" "$B/allocations/1")
  esperar "IDOR: /allocations/1 no muestra las asignaciones del admin" "$(command grep -c 'Node Goat' <<< "$ajenas")" '^0$'
fi
# El administrador si accede a /benefits (control positivo: la correccion no rompe la funcion)
JA=$(mktemp -d)
curl -sS -o /dev/null -c "$JA/c" -b "$JA/c" -X POST "$B/login" --data 'userName=admin&password=Admin_123&_csrf='
esperar "admin accede a /benefits" "$(estado -b "$JA/c" "$B/benefits")" '^200 '
rm -rf "$JA"
