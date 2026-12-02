# ZAP full scan (activo) contra la instancia propia

**Fase 6:** "ZAP full scan local (o programado) contra la instancia del equipo".

| Dato | Valor |
|---|---|
| Fecha | 2026-12-01 23:40 (hora de Guatemala) |
| Objetivo | Instancia local propia: `infra/docker-compose.yml` con la imagen construida desde `e8ef277` (pipeline + 12 PRs integrados), en `127.0.0.1:4001` |
| Herramienta | `ghcr.io/zaproxy/zaproxy:2.17.1` (por digest), `zap-full-scan.py -m 5 -T 25 -I`, `--shm-size=2g` |
| Reglas | `.zap/rules.tsv` + `.zap/rules-full.tsv` (las activas 40012, 40014, 20019 y 90019 en FAIL), más `40026 IGNORE` |
| Reportes | `security/evidencia/despues/dast-full/zap-full.{json,xml,html}` (cookies redactadas) |
| Resultado | **130 reglas PASS**, 9 WARN, 2 IGNORE y 1 regla en FAIL (40012, falso positivo; ver abajo) |

**Por qué 40026 está en IGNORE:** la regla de DOM XSS lanza Firefox headless, que se cayó dos veces dentro del contenedor local (ZAP perdía la conexión con el navegador, exit 3). El riesgo queda cubierto por la CSP `script-src 'self'` (PR #10) y por las regresiones XSS de `scripts/regresiones.d/20-web.sh` y `50-xss-memos.sh`.

## Análisis de las alertas (verdadero o falso positivo)

| Regla | Riesgo (confianza) | Dónde | Veredicto | Causa / acción |
|---|---|---|---|---|
| 40012 XSS reflejado | High (Medium) | POST /memos `memo`, POST /profile `lastName` con el ataque `';alert(1);'` | **Falso positivo** | Es el mismo caso de EXC-DAST-05: el valor queda como texto codificado dentro de `<p>` y de `value=`, sin contexto JavaScript. Los payloads reales (`<script>`, `onerror`, `javascript:`) se codifican o se eliminan, según las regresiones. En el AF autenticado lo filtra el `alertFilter` |
| 6 Path Traversal | High (**Low**) | `threshold=4` en /allocations, `symbol=research` en /research | **Falso positivo** | Los "ataques" son valores válidos y no hay evidencia en la respuesta. `threshold` se valida como entero 0-99 (PR #5) y `symbol` con lista blanca, con base fija para la URL (PR #6) |
| 0 Directory Browsing | Medium (Medium) | /tutorial/, /tutorial/a1/ | **Falso positivo** | La evidencia "parent directory" es texto del tutorial A1 (`app/views/tutorial/a1.html:100`). La app no sirve listados de directorios (no usa `serve-index`) |
| 20012 Anti-CSRF Tokens Check | Medium (Medium) | Formularios POST (login, contributions, memos…) | **Verdadero** | Riesgo aceptado T-CSRF-01 / EXC-DAST-04 (issue #1). Lo mitiga en parte `SameSite=Lax` (PR #10) y es un caso prioritario del plan de pentest |
| 10003 Vulnerable JS Library | Medium | /vendor/bootstrap/bootstrap.js (3.4.1) | Verdadero, no alcanzable | EXC-DAST-03. jQuery ya está en 3.7.1 (PR #11) |
| 10055 CSP style-src unsafe-inline | Medium | Global | Verdadero, aceptado | EXC-DAST-02: atributos `style=` del tutorial. `script-src` es `'self'` |
| 10106 HTTP Only Site | Medium | Global | Verdadero, aceptado | Instancia local efímera sin TLS. En un despliegue real habría HTTPS más `COOKIE_SECURE=true` y HSTS (la regla 10035 ya está en FAIL para cuando haya TLS) |
| 10096, 90004, 90027 | Low/Info | — | Informativas | Timestamp, COEP y Cookie Slack: sin impacto |

**Conclusión:** el escaneo activo no encontró inyecciones reales. Las reglas 90019 (eval), 40014 (XSS persistente), 20019 (redirect externo) y las de SQL/NoSQL injection pasan. Todo lo que queda está triado: falsos positivos documentados o riesgos aceptados con vencimiento.
