# shellcheck shell=bash
# fix/cabeceras: cabeceras de seguridad (A02:2025) y cookie de sesion endurecida (T-SES-01)
cab=$(curl -sS -D - -o /dev/null "$B/login" | tr -d '\r')
esperar "CSP presente y sin unsafe-inline en scripts" "$(command grep -i '^content-security-policy:' <<< "$cab")" "script-src 'self'"
esperar "anti-clickjacking (frame-ancestors / X-Frame-Options)" "$(command grep -i '^x-frame-options:' <<< "$cab")" 'DENY'
esperar "X-Content-Type-Options nosniff" "$(command grep -i '^x-content-type-options:' <<< "$cab")" 'nosniff'
esperar "sin X-Powered-By" "$(command grep -ci '^x-powered-by:' <<< "$cab")" '^0$'
esperar "Permissions-Policy presente" "$(command grep -ci '^permissions-policy:' <<< "$cab")" '^1$'
esperar "cookie de sesion HttpOnly + SameSite y nombre generico" \
  "$(curl -sS -D - -o /dev/null -X POST "$B/login" --data 'userName=x&password=y&_csrf=' | tr -d '\r' | command grep -i '^set-cookie:')" \
  '^[Ss]et-[Cc]ookie: sessionId=.*HttpOnly.*SameSite=Lax'
