# shellcheck shell=bash
# fix/web: open redirect en /learn (CWE-601), SSRF en /research (CWE-918) y XSS por autoescape (CWE-79)
if [ -s "$J/c" ]; then
  esperar "open redirect /learn?url= externo vuelve al dashboard" \
    "$(estado -b "$J/c" "$B/learn?url=https://evil.example/phish")" '^302 .*/dashboard$'
  esperar "/learn?recurso=ira usa la lista blanca" \
    "$(estado -b "$J/c" "$B/learn?recurso=ira")" '^302 https://www\.khanacademy\.org/'
  esperar "SSRF: simbolo invalido en /research se rechaza (sin peticion saliente)" \
    "$(estado -b "$J/c" "$B/research?symbol=..%2F..%2Fadmin&url=http://169.254.169.254/")" '^400 '
  curl -sS -o /dev/null -b "$J/c" -X POST "$B/profile" --data-urlencode 'firstName=Zap' \
    --data-urlencode 'lastName=<script>xss()</script>' --data-urlencode 'ssn=123456789' \
    --data-urlencode 'dob=2000-01-01' --data-urlencode 'address=Calle 1' --data-urlencode 'bankAcc=12345' \
    --data-urlencode 'bankRouting=0198212#' --data-urlencode '_csrf='
  perfil=$(curl -sS -b "$J/c" "$B/profile")
  # Fail closed: el payload DEBE haberse guardado y mostrarse codificado (si la validacion lo rechaza, falla)
  esperar "XSS: /profile muestra la entrada codificada" "$(command grep -c '&lt;script&gt;xss()&lt;/script&gt;' <<< "$perfil")" '^[1-9]'
  esperar "XSS: /profile no contiene el script sin codificar" "$(command grep -c '<script>xss()</script>' <<< "$perfil")" '^0$'
  # SSRF positiva: aunque se mande url= apuntando a la propia app, el servidor ya no la usa
  rs=$(curl -sS -m 15 -b "$J/c" "$B/research?symbol=AAPL&url=http://127.0.0.1:4000/login%3F" || echo CURL_FALLO)
  esperar "SSRF: /research ignora url= (no devuelve la pagina de login interna)" "$(command grep -c 'loginform' <<< "$rs")" '^0$'
fi
