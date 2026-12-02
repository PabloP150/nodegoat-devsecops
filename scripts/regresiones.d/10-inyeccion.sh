# shellcheck shell=bash
# fix/inyeccion: SSJS con eval() en /contributions (CWE-95) y NoSQL $where en /allocations (CWE-943)
if [ -s "$J/c" ]; then
  cuerpo=$(curl -sS -b "$J/c" -X POST "$B/contributions" \
    --data-urlencode "preTax=res.end('INYECTADO')" --data-urlencode 'afterTax=1' --data-urlencode 'roth=1')
  esperar "SSJS en /contributions no se ejecuta" "$(printf '%s' "$cuerpo" | grep -c 'Invalid contribution percentages')" '^[1-9]'
  cuerpo=$(curl -sS -b "$J/c" "$B/allocations/1?threshold=1%27%3B%20return%201%20%3D%3D%20%271")
  esperar "NoSQL \$where en /allocations se rechaza" "$(printf '%s' "$cuerpo" | grep -c 'El umbral debe ser un entero')" '^[1-9]'
fi

# fix/inyeccion: ReDoS en la validacion de bankRouting (CWE-1333). Con la regex vulnerable esta peticion
# bloquea el event loop por mucho tiempo; corregida responde al instante (-m 5 = falla si tarda mas de 5 s)
if [ -s "$J/c" ]; then
  esperar "ReDoS: bankRouting malicioso responde en < 5 s" \
    "$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -b "$J/c" -X POST "$B/profile" \
       --data 'firstName=A&lastName=B&ssn=1&dob=2000-01-01&address=x&bankAcc=1&_csrf=' \
       --data-urlencode "bankRouting=$(printf '1%.0s' $(seq 1 30))!" || echo TIMEOUT)" '^200$'
fi
