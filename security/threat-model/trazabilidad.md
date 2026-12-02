# Matriz de trazabilidad: amenaza → mitigación → ASVS → control del pipeline → evidencia

Esta matriz responde la cuarta pregunta de Shostack: ¿lo hicimos bien? Cada amenaza de `amenazas.md` se traza hasta cuatro puntos:
- el requisito OWASP ASVS 5.0.0 que exige su mitigación;
- el control que la verifica: un job y una herramienta de `.github/workflows/devsecops.yml` con su regla concreta, o la revisión manual o el pentest cuando ninguna herramienta la ve;
- el PR que la corrige;
- el registro en el issue #1, si la amenaza tiene una excepción o un riesgo aceptado.

**Estado modelado.** Los controles y las evidencias son los del commit `e1f1449` de `ci/prueba-integracion` (PR #9, ensayo que integra #2 a #8 y #10 a #14) y de su corrida `46691199140` (artefactos `rep-*`). Al 1-dic-2026 los PR #2 a #14 siguen abiertos: el pipeline todavía no está en `main`, así que "gate vigente" significa vigente en la rama de integración y en cada PR que la incluya.

## Convenciones

**Tipo de control.** Es el que pide el enunciado: Secretos, SAST, SCA, IaC/contenedor, DAST o Manual. Se escribe como `job` / herramienta / regla. En cada control se indica si **bloquea** o **solo avisa**. Un control que solo avisa no cuenta como verificación por gate.

**Jobs del pipeline.** El detalle de cada gate está en `security/politica-de-bloqueo.md`.

| Job | Qué hace | ¿Es gate? |
|---|---|---|
| `secretos` | gitleaks | Sí |
| `sast` | `semgrep --test` de las reglas propias + Semgrep: 8 reglas propias + p/javascript, p/nodejs, p/expressjs y p/secrets | Sí |
| `sca` | Syft + Grype con VEX, `kev_gate.sh` y `licencias.sh` | Sí |
| `pruebas` | jshint | Sí |
| `build` | Imagen desde `infra/Dockerfile` + SBOM de la imagen | Sí |
| `iac` | hadolint, Checkov (con guardián), KICS, Trivy config, Trivy imagen, KEV de imágenes (app y Mongo), Grype imagen (segundo escáner) y `verificar_excepciones.sh` | Sí |
| `dast` | Regresiones curl, ZAP baseline con `.zap/rules.tsv`, ZAP AF autenticado (`.zap/plan.yaml`) y secretos fuera de los logs | Sí |
| `gate-final` | Exige que todos los jobs anteriores terminen en `success` | Sí |
| `publicacion` | Publica los reportes | No |
| `publicar-plataformas` | Runner self-hosted de la Mac: sube a Dependency-Track y DefectDojo. En `46691199140` falla: `scripts/publicar.sh` aún no está en `main` y faltan los secretos de DT y DD | No |

En total son 23 pasos que bloquean; todos pasan en `46691199140`.

**Regresiones DAST.** En `e1f1449` son 34, todas son gates y todas pasan en `46691199140`:
- `scripts/regresiones_dast.sh`: 9 de base, del PR #2.
- `scripts/regresiones.d/`: `10-inyeccion.sh` 3 (PR #5), `20-web.sh` 6 (PR #6), `30-cabeceras.sh` 6 (PR #10), `40-librerias.sh` 2 (PR #11), `50-xss-memos.sh` 4 (PR #12) y `60-control-acceso.sh` 4 (PR #13).

Sin credenciales de prueba fallan cerrado. `70-autenticacion.sh` está planificada para `fix/autenticacion`.

**ZAP AF autenticado.** Gate del job `dast` desde el PR #12: `.zap/plan.yaml` con `requestor` a `/dashboard` (un login fallido solo da warning; corrección pendiente: `failOnWarning: true` o test `stats.auth.success >= 1` con `onFail: error`, `../politica-de-bloqueo.md` §11.1), spider de 15 URL o más, reglas activas 90019, 40012, 40014 y 20019, y `exitStatus` Medium. `.zap/rules-full.tsv` documenta esas reglas para el full scan local. En `46691199140` solo hay alertas Low e Info, más dos falsos positivos marcados (EXC-DAST-05 y 06).

**ASVS.** Todos los IDs se verificaron contra el CSV oficial:
- Fuente: `OWASP/ASVS`, rama `master`, `5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv`.
- Contenido: 345 requisitos (70 de L1, 183 de L2 y 92 de L3).
- sha256 del archivo descargado: `98c8fe91…cf680`, el mismo que cita `requisitos-asvs.md`.

**Notación de la columna ASVS:**

| Nota | Ejemplo | Significado |
|---|---|---|
| Número R | `V6.3.1 (L1 · R01)` | Fila de la tabla principal de `security/diseño/requisitos-asvs.md` |
| `compl.` | | Requisito complementario de la sección 3 de ese documento |
| `solo aquí` | | ID verificado en el CSV que no figura en `requisitos-asvs.md`; se agrega por la amenaza |
| `adoptado` | | Requisito L3 que se toma por el impacto, aunque el nivel objetivo es L2 |

## 1. Matriz de trazabilidad

| Amenaza | Mitigación | Requisito ASVS 5.0 | Control del pipeline que lo verifica (tipo · job / herramienta / regla) | Evidencia |
|---|---|---|---|---|
| T-AUT-01 | Mensaje único, rate limit y bloqueo progresivo, contraseña de al menos 8 caracteres, sin cuentas semilla fuera del laboratorio | V6.3.1 (L1 · R01); V6.2.1 (L1 · R02); V16.3.1 (L2 · R30); V6.3.2 (L1 · compl.); V6.3.8 (L3 adoptado · compl.) | DAST · `dast` / `regresiones_dast.sh` / "login con clave incorrecta no redirige" (vigente; solo prueba que no entra). **Pendiente:** `regresiones.d/70-autenticacion.sh` (mensaje idéntico y HTTP 429). Manual · PT-03 (WSTG-ATHN-02, WSTG-IDNT-04, WSTG-ATHN-03, WSTG-ATHN-07). Semgrep y ZAP no lo detectan | Abierta; `fix/autenticacion` (sin PR; objetivo 2026-12-08) |
| T-AUT-02 | `isLoggedIn` en toda ruta privada (denegar por defecto) | V8.2.1 (L1 · R08); V8.3.1 (L1 · compl.) | DAST · `dast` / `regresiones_dast.sh` / bloque "Control de acceso": las 7 páginas GET privadas sin sesión (`/dashboard`, `/profile`, `/contributions`, `/allocations/1`, `/memos`, `/benefits`, `/research`) → `302 /login`. **No cubre** `/learn` ni los POST anónimos a `/profile`, `/contributions`, `/memos` y `/benefits` (agregarlos a `regresiones_dast.sh`). DAST · `dast` / ZAP AF / `requestor` a `/dashboard` y prueba `automation.spider.urls.added >= 15` (PR #12). Ninguno de los dos hace fallar el plan sin sesión: un login fallido solo da warning (corrección pendiente: `failOnWarning: true` o test `stats.auth.success >= 1` con `onFail: error`, `../politica-de-bloqueo.md` §11.1). Manual · PT-15 (retest) | Control de upstream ya en `main`; gate en el PR #2 (abierto) |
| T-AUT-03 | bcrypt (costo 12 o más) o argon2id al registrar y sembrar; migración en el login; no imprimir los usuarios sembrados | V11.4.2 (L2 · R03); V16.2.5 (L2 · R23) | Manual · checklist de PR sobre `user-dao.js` y `db-reset.js`; PT-07 (WSTG-CRYP-04, caja gris sobre `users.password`). **Pendiente:** regresión del prefijo del hash. Ninguna herramienta del pipeline lo detecta | Abierta; `fix/autenticacion` |
| T-SES-01 | Cookie `sessionId` con `HttpOnly`, `SameSite=Lax` y `maxAge` de 30 min; `Secure` con `COOKIE_SECURE=true` detrás de TLS | V3.3.2 (L2 · R06); V3.3.4 (L2 · R07); V7.3.1 (L2 · R05); V12.2.1 (L1 · R34, ver T-TLS-01); V3.3.1 (L1 · compl., ver T-TLS-01); V7.4.1 (L1 · compl.); V13.4.6 (L3 adoptado · compl.) | DAST · `dast` / ZAP baseline + `.zap/rules.tsv` / 10054 y 10010 (FAIL). DAST · `dast` / `30-cabeceras.sh` / cookie `sessionId` con `HttpOnly` y `SameSite=Lax`. SAST · `sast` / Semgrep / `express-cookie-session-no-secure`, `-no-expires`, `-no-domain`, `-no-path` (WARNING, informativo; **no bloquea**). Manual · PT-06 (WSTG-SESS-02, WSTG-SESS-07) | PR #10 (abierto). Semgrep 6 → 4 WARNING (`server.js:121`); ZAP 10054 sin alerta en `46691199140` |
| T-SEC-01 | Eliminar del árbol los literales, la llave y la `zapApiKey`; secretos por variable de entorno con fail closed; configuración registrada con `[REDACTADO]` | V13.3.1 (L2 · R22); V16.2.5 (L2 · R23); V13.3.2 (L2 · R24) | Secretos · `secretos` / gitleaks (gate sobre el rango del PR o el historial alcanzable, con `--redact`). SAST · `sast` / Semgrep / `ng-secreto-en-config` (propia, ERROR) + `detected-private-key` y `detected-bcrypt-hash` (p/secrets, ERROR). DAST · `dast` / "secretos fuera de los logs": el `SESSION_SECRET` de la corrida o un `cookieSecret` sin redactar en los logs de `web` y `seed` bloquean (CWE-532). IaC · `iac` / `verificar_excepciones.sh` (EXC-SEC-01 a 03). Local · pre-commit `gitleaks-docker` v8.30.1 (PR #14; no reemplaza al gate). Manual · PT-14 | PR #4 (abierto; `ng-secreto-en-config` 4→0, `detected-bcrypt-hash` 3→0, llave privada fuera del árbol); gitleaks 0 en `46691199140` (los 5 del historial con EXC-SEC-01 a 03, aprobación pendiente) |
| T-INY-01 | Sin `eval`: `/^\d{1,2}$/` + `parseInt`, con suma máxima de 30 | V1.3.2 (L1 · R12); V2.2.1 (L1 · R11) | SAST · `sast` / Semgrep / `ng-eval-entrada-usuario` (propia, ERROR) + `code-string-concat` (ERROR). DAST · `dast` / `regresiones.d/10-inyeccion.sh` / "SSJS en /contributions no se ejecuta". DAST · `dast` / ZAP AF / 90019 (activa, PR #12). Manual · PT-10 (retest) | PR #5 (abierto; Semgrep 6→0) |
| T-INY-02 | Consulta `{userId, stocks: {$gt: n}}` sin `$where`; umbral validado entre 0 y 99 | V1.2.4 (L1 · R13); V2.2.1 (L1 · R11) | SAST · `sast` / Semgrep / `ng-mongo-where` (propia, ERROR). DAST · `dast` / `regresiones.d/10-inyeccion.sh` / "NoSQL $where en /allocations se rechaza". Manual · PT-11 (WSTG-INPV-05, subguía NoSQL). ZAP no tiene una regla NoSQL que aplique | PR #5 (abierto; Semgrep 1→0) |
| T-XSS-01 | `autoescape: true`; filtro `safe` solo para `marked` 4.3.0 con `sanitize`; CSP `script-src 'self'` (PR #10). **Pendiente:** sanitizar la salida de marked con DOMPurify o sanitize-html antes de `\|safe`, porque `sanitize` está deprecado desde marked 0.7.0 | V1.2.1 (L1 · R14); V1.3.5 (L2 · R16); V3.4.3 (L2 · R19); V3.4.4 (L2 · R20); V1.2.2 (L1 · R15, pendiente) | SAST · `sast` / Semgrep / `ng-swig-autoescape-off` (propia, ERROR): solo detecta `autoescape: false` en la configuración; no ve un `\|safe` nuevo ni `{% autoescape false %}` en una vista (**pendiente:** regla propia). DAST · `dast` / `20-web.sh` / "XSS: /profile muestra la entrada codificada" y "no contiene el script sin codificar" (falla cerrado: el payload debe guardarse). DAST · `dast` / `50-xss-memos.sh` (`<script>`, `onerror` y `javascript:` en memos). DAST · ZAP baseline / 10038 (FAIL). DAST · ZAP AF / 40012 y 40014 (activas; EXC-DAST-05/06 para sus falsos positivos). SCA · `sca` / Grype (marked 0.3.5, CVE-2016-10531). Manual · PT-05 | PR #6 (abierto; `ng-swig-autoescape-off` 1→0); PR #7 (marked 4.3.0); PR #10 (CSP). Residual: `sanitize` de marked deprecado |
| T-RED-01 | Mapa fijo de clave a URL; cualquier otro valor va a `/dashboard` | V3.7.2 (L2 · R17) | SAST · `sast` / Semgrep / `ng-open-redirect` (propia, ERROR) + `express-open-redirect` (WARNING). DAST · `dast` / `regresiones.d/20-web.sh` / "open redirect /learn?url= externo vuelve al dashboard" y "/learn?recurso=ira usa la lista blanca". DAST · ZAP baseline / 10028 (FAIL desde el PR #10). DAST · ZAP AF / 20019 (activa). Manual · PT-13 | PR #6 (abierto); línea base: ZAP 10028 en High |
| T-SSRF-01 | URL base fija, símbolo con lista blanca y `encodeURIComponent`, 400 sin petición saliente; timeout de 5 s y respuesta `text/plain` | V1.3.6 (L2 · R18); V2.2.1 (L1 · R11); V13.2.4 (L2 · compl.); V15.3.2 (L2 · compl.) | SAST · `sast` / Semgrep / `ng-ssrf-url-usuario` (propia, ERROR; reconoce `encodeURIComponent` como sanitizador). DAST · `dast` / `regresiones.d/20-web.sh` / "SSRF: simbolo invalido en /research se rechaza" y "/research ignora url=". Manual · PT-12 (WSTG-INPV-19, contra un canario local). `/research` está excluido del AF (`.zap/plan.yaml:16`); el baseline sí lo recorre | PR #6 (abierto) |
| T-CSRF-01 | Aceptación temporal; `SameSite=Lax` (PR #10); token o validación de `Origin` después | V3.5.1 (L1 · R10); V3.3.2 (L2 · R06); V3.4.6 (L2 · R21) | **Ningún control automático verifica el CSRF.** ZAP 10202 no se dispara, porque reconoce el campo `_csrf` vacío como token (`login.html:117`, `signup.html:104`, `profile.html:73`, `contributions.html:91`); `30-cabeceras.sh` solo verifica la compensación (`SameSite=Lax`). Tampoco hay gate sobre el vencimiento: `verificar_excepciones.sh` solo revisa las filas IGNORE y los `alertFilter`, y 10202 está en WARN (`rules.tsv:13`). Solo quedan PT-04 (WSTG-SESS-05, PoC HTML local) y la revisión del registro de riesgos antes del vencimiento | Issue #1 (EXC-DAST-04, aprobación pendiente); `evidencia/antes/zap-baseline.json` sin alerta 10202 |
| T-IDOR-01 | `req.session.userId`; el parámetro del URL se ignora | V8.2.2 (L1 · R09); V8.3.1 (L1 · compl.); V15.3.1 (L1 · compl.) | **Ninguna herramienta genérica lo detecta**: ni SAST ni ZAP conocen la regla de propiedad. DAST · `dast` / `regresiones.d/60-control-acceso.sh` / "IDOR: /allocations/1 no muestra las asignaciones del admin" (el usuario de la corrida no ve "Node Goat"). Manual · PT-02 (WSTG-ATHZ-04, retest) | PR #13 (abierto); la regresión pasa en `46691199140` |
| T-ACL-01 | `isAdmin` en GET y POST `/benefits`: 403 para usuarios sin rol de admin, con denegación por defecto | V8.2.1 (L1 · R08); V8.3.1 (L1 · compl.) | DAST · `dast` / `regresiones.d/60-control-acceso.sh` / usuario normal → **403** en `GET` y `POST /benefits`; admin → 200 (control positivo). Manual · PT-01 (WSTG-ATHZ-02, WSTG-ATHZ-03, retest) | PR #13 (abierto); la regresión pasa en `46691199140` |
| T-PII-01 | Cifrado por campo AES-256-GCM con la llave en un secreto; minimización (evaluar no guardar el SSN completo); compensación por red `internal` | V14.2.4 (L2 · R33); V14.1.1 (L2 · R35); V11.3.2 (L1 · compl.); V11.1.1 (L2 · compl.) | Manual · revisión de `profile-dao.js`; PT-08 (WSTG-CRYP-04, caja gris sobre los documentos de `users`). IaC · `iac` / KICS / "Container Traffic Not Bound To Host Interface": verifica solo la publicación de puertos (compensación), no el cifrado. La red `internal: true` **no la verifica ninguna herramienta**: solo la revisión manual | EXC-PII-01 propuesta (falta en el issue #1); PR #8 (compensación; abierto) |
| T-LOG-01 | Logger JSON con quién, qué, cuándo, IP y resultado; neutralizar CR/LF | V16.3.1 (L2 · R30); V16.2.1 (L2 · R31); V16.4.1 (L2 · R32); V16.3.2 (L2 · solo aquí) | Manual · checklist de PR; PT-09 (WSTG-BUSL-07). **No hay gate automático. Pendiente:** regresión sobre `docker compose logs web` en `fix/auditoria` | Abierta; `fix/auditoria` |
| T-DOS-01 | Sin `$where`; `marked` 4.3.0; umbral validado; límites de contenedor | V15.2.2 (L2 · R28); V1.2.4 (L1 · R13); V2.2.1 (L1 · R11); V15.2.1 (L1 · R25) | SAST · `sast` / Semgrep / `ng-mongo-where` (ERROR). SCA · `sca` / Grype `--fail-on high --only-fixed` (marked CVE-2017-16114, CVE-2022-21680, CVE-2022-21681). DAST · `dast` / `regresiones.d/10-inyeccion.sh`. Manual · revisión de código (las RoE prohíben el DoS) | PR #5 y PR #7 (abiertos) |
| T-SCA-01 | Eliminar `forever` y las devDependencies sin uso; actualizar las directas; VEX de swig; jQuery 3.7.1 y Bootstrap 3.4.1 vendorizados (PR #11) | V15.2.1 (L1 · R25); V15.1.2 (L2 · R26); V15.1.1 (L1 · compl.) | SCA · `sca` / Syft (SBOM CycloneDX 1.6) + Grype `--vex security/vex/nodegoat-2026-001.openvex.json --fail-on high --only-fixed` + `kev_gate.sh` (CISA KEV con fix, cualquier severidad) + `licencias.sh` (AGPL, SSPL y BUSL). Contenedor · `iac` / Trivy imagen, Grype imagen y KEV de las imágenes de la app y de Mongo. **Punto ciego del SCA:** el JS vendorizado no está en el SBOM; lo cubren DAST · `40-librerias.sh` (versiones servidas) y ZAP AF / 10003 (el `alertFilter` solo baja `bootstrap.js`: otra librería vulnerable da Medium y bloquea). En el baseline 10003 sigue en WARN. `publicar-plataformas` / Dependency-Track (no es gate; sin levantar). Dependabot: `dependabot.yml` en el PR #14, **no activo** | PR #7 (abierto; Grype de la app: 106 → 0 en `46691199140`); PR #11 (abierto; corrige CVE-2020-11023, en KEV); issue #1 (EXC-VEX-01, EXC-DAST-03) |
| T-CI-01 | Eliminar los workflows de upstream; acciones por SHA, imágenes por digest, `contents: read`, sin `\|\| true` | V13.3.2 (L2 · R24); V15.1.2 (L2 · R26); V15.2.4 (L3 adoptado · solo aquí) | SAST · `sast` / Semgrep / `gha-accion-sin-sha` y `gha-gate-silenciado` (propias, ERROR; `semgrep --test` en el mismo job). IaC · `iac` / Checkov `--framework github_actions` / CKV2_GHA_1, con el guardián "Checkov evaluó algo". actionlint (local, `.github/actionlint.yaml`) | PR #3 (abierto; `gha-accion-sin-sha` 6→0, CKV2_GHA_1 2→0); Checkov `github_actions` 308 pasan y 0 fallan en `46691199140` |
| T-IAC-01 | `mem_limit`, `cpus`, `pids_limit`, `restart` y healthchecks | V15.2.2 (L2 · R28) | IaC · `iac` / KICS `--fail-on critical,high,medium` / "Memory Not Limited" (MEDIUM, **bloquea**) y "Cpus Not Limited" (LOW, solo avisa). **Brecha:** ningún gate verifica `cpus` ni `pids_limit`; Trivy config no analiza docker-compose (`trivy-config.sarif` sin resultados). Propuesta: una aserción en el job `iac`, por ejemplo `docker compose -f infra/docker-compose.yml config --format json \| jq -e '.services.web.pids_limit and .services.mongo.pids_limit'` (y lo mismo para `cpus`), o una consulta KICS propia | PR #8 (abierto; KICS 9 MEDIUM → 0; 1 INFO en `46691199140`) |
| T-IAC-02 | Imagen node 24 por digest, USER 1000, sin npm, código de solo lectura, HEALTHCHECK, `libssl3` 3.5.9-r2 y `zlib` 1.4-r0; compose con `read_only`, `cap_drop`, `no-new-privileges` y puerto en 127.0.0.1; Mongo 8.0.38 por digest | V15.2.3 (L2 · R27); V15.2.1 (L1 · R25); V13.4.2 (L2 · compl.) | Contenedor · `iac` / Trivy imagen (HIGH/CRITICAL con fix) y Grype imagen `--fail-on high --only-fixed` con VEX (segundo escáner: zlib CVE-2026-4738 es Critical en Grype y MEDIUM en Trivy, así que solo Grype lo bloquea); KEV de las imágenes de la app y de Mongo. IaC · `iac` / hadolint `--failure-threshold warning`; Checkov `--framework dockerfile` / CKV_DOCKER_2; Trivy config (Dockerfile); KICS / "Container Capabilities Unrestricted", "Security Opt Not Set", "Container Traffic Not Bound To Host Interface" y "Healthcheck Not Set". `build` / imagen desde `infra/Dockerfile` | PR #8 (abierto). En `46691199140`: Trivy imagen 0 HIGH/CRITICAL, Grype imagen 0 Critical/High con fix, Checkov dockerfile 48/0, hadolint 0, KICS 0 de Medium o más; Grype Mongo 3 High con fix (js-yaml 3.13.1), que solo vigila el gate KEV; issue #1 (EXC-IAC-01) |
| T-SES-02 | `req.session.regenerate()` al autenticar; `saveUninitialized: false` | V7.2.4 (L1 · R04) | **Pendiente:** DAST · `dast` / `regresiones.d/70-autenticacion.sh` (la cookie cambia al iniciar sesión). Manual · PT-06 (WSTG-SESS-03) | Abierta; `fix/autenticacion` |
| T-DOS-02 | `/^[0-9]{1,17}#$/`: anclada, acotada y sin cuantificadores anidados | V15.2.2 (L2 · R28); V2.2.1 (L1 · R11); V1.3.12 (L3 adoptado · compl.) | DAST · `dast` / `regresiones.d/10-inyeccion.sh` / "ReDoS: bankRouting malicioso responde en < 5 s" (`curl -m 5`). **Brecha:** ninguna regla SAST detecta cuantificadores anidados; se propone una regla Semgrep propia | PR #5 (abierto); la regresión pasa en `46691199140` |
| T-DOS-03 | `saveUninitialized: false` y `maxAge`; `express.static` antes de la sesión; store con TTL; rate limit | V15.2.2 (L2 · R28); V7.3.1 (L2 · R05); V2.4.1 (L2 · solo aquí) | SAST · `sast` / Semgrep / `express-cookie-session-no-expires` (WARNING, informativo). **Pendiente:** DAST · `dast` / regresión "`GET /login` sin cookie no devuelve `Set-Cookie`". No está en el PR #10, que mantiene `saveUninitialized: true`. Manual · revisión de `server.js` (las RoE prohíben el DoS) | Abierta; backlog después del PR #10; compensación por límites en el PR #8 |
| T-ERR-01 | Página de error genérica con ID de correlación; el stack solo va al log | V16.5.1 (L2 · R29) | **Hoy solo manual o pentest:** WSTG-ERRH-01 y WSTG-ERRH-02. ZAP 90022 no sirve como control: según `remediacion.md` pasó de WARN ×1 a PASS tras el PR #5, aunque `error.js` sigue mostrando `{{error}}` con status 500 (`/allocations/1?threshold=x` muestra "El umbral debe ser un entero…"). Subir 90022 a FAIL no probaría nada. **Pendiente:** DAST · `dast` / regresión `curl` con sesión a `/allocations/1?threshold=x` que exija una página genérica, sin el mensaje interno ni el stack. Se ajusta junto con `10-inyeccion.sh`, que hoy busca ese mensaje en la misma respuesta | Línea base: ZAP 90022 (`/allocations/4?threshold=ZAP` → 500); `fix/errores` |
| T-LOG-02 | Aceptar en el laboratorio; colector append-only si se despliega | V16.4.2 (L2 · solo aquí); V16.4.3 (L2 · compl.) | Manual · registro de riesgos, revisado antes del vencimiento | EXC-LOG-01 propuesta (falta en el issue #1) |
| T-TLS-01 | Aceptar en local y en el CI; en un despliegue real, TLS en el proxy, HSTS y cookie `Secure` | V12.2.1 (L1 · R34); V3.3.1 (L1 · compl.); V3.4.1 (L1 · solo aquí) | DAST · `dast` / ZAP baseline / 10035 (FAIL; se activa con HTTPS) y 10011 (IGNORE). IaC · `iac` / `verificar_excepciones.sh` (vigila la aprobación en el texto y el vencimiento de la línea IGNORE 10011); KICS / "Container Traffic Not Bound To Host Interface" (binding). Manual · WSTG-ATHN-01 y WSTG-CRYP-03 en un despliegue real | `.zap/rules.tsv:16` (10011; propuesta EXC-DAST-07; aprobación pendiente en el issue #1; vence 2027-03-31) |
| T-IAC-03 | Usuario de Mongo con `readWrite` solo sobre `nodegoat`, credenciales por secreto, `--auth`; TLS interno si se distribuye | V13.2.1 (L2 · compl.); V13.2.2 (L2 · solo aquí); V12.3.1 (L2 · solo aquí) | Manual · revisión de `infra/docker-compose.yml` (Mongo 8.0 sin `--auth`); PT-07 y PT-08 (caja gris). **Brecha:** ni Checkov ni KICS marcan la falta de `--auth` en este compose. IaC · `iac` / KICS / "Container Traffic Not Bound To Host Interface": solo la publicación de puertos (compensación). La red `internal: true` no la verifica ninguna herramienta: solo la revisión manual | Abierta; `fix/cifrado-pii` (objetivo 2027-01-31); compensación en el PR #8 (abierto) |
| T-CI-02 | `environment` con aprobación obligatoria para `publicar-plataformas`, o solo en `push` a `main`; llaves de DT/DD con el mínimo privilegio | V13.3.2 (L2 · R24); V13.2.3 (L2 · compl.) | Manual · revisión de `.github/workflows/` en el PR. Hoy `main` no tiene protección de rama y CODEOWNERS (`/.github/` → PabloP150 y Sirk02) solo existe en el PR #14 (abierto). Aun con ambos, la revisión **no compensa**: el `pull_request` (y `publicar-plataformas` en la Mac) corre al abrir o actualizar el PR, antes de revisar. Compensación vigente: la condición `if:` del job (no corre en PR de forks ni para `dependabot[bot]`) y `ref: main` para los scripts. **Brecha:** ni las reglas `gha-*` ni Checkov `github_actions` detectan un job self-hosted que corre en `pull_request`; se propone una regla Semgrep propia | Abierta; `fix/ci-runner` (objetivo 2027-03-01). En `46691199140` el job falló porque `scripts/publicar.sh` aún no está en `main`: `ref: main` no toma scripts del PR |
| T-INY-03 | Tipar `userName` y `password` como string (400 si no) o `express-mongo-sanitize`; mensaje único | V1.2.4 (L1 · R13); V2.2.1 (L1 · R11) | **Ningún control automático lo detecta hoy.** **Pendiente:** DAST · `dast` / `regresiones.d/70-autenticacion.sh` / `POST /login` con JSON `{"userName":{"$regex":"^a"},"password":"x"}` → 400 y mensaje único. SAST · regla Semgrep propia: `req.body.*` sin tipar que llega a `findOne`. Manual · PT-16 (WSTG-INPV-05, subguía 05.6; WSTG-IDNT-04) | Abierta; `fix/autenticacion` (objetivo 2026-12-08) |
| T-DOS-04 | Validar que `memo` sea string con longitud máxima (400 si no); no pasar a `marked()` valores que no sean string | V2.2.1 (L1 · R11); V16.5.3 (L2 · solo aquí) | Manual · revisión de código (`pentest-plan.md` sección 5.4; las RoE prohíben ejecutarlo en vivo). **Pendiente:** DAST · `dast` / regresión sobre la base efímera: `POST /memos` con `{"memo":{}}` y sin el campo → 400, y `GET /memos` → 200. Prueba unitaria de `addMemos` | Abierta; `fix/validacion-tipos` (objetivo 2026-12-31) |

## 2. Matriz inversa: control del pipeline → amenazas que verifica

Para la defensa: muestra qué gate se pone en rojo si una amenaza vuelve a aparecer.

| Job | Herramienta / regla | Tipo | Bloquea | Amenazas |
|---|---|---|---|---|
| `secretos` | gitleaks (`.gitleaksignore` con EXC-SEC-01 a 03) | Secretos | Sí | T-SEC-01 |
| `sast` | `semgrep --test` de las 8 reglas propias | Gobierno | Sí | Todas las que verifica una regla propia |
| `sast` | Semgrep `ng-eval-entrada-usuario` + `code-string-concat` | SAST | Sí (ERROR) | T-INY-01 |
| `sast` | Semgrep `ng-mongo-where` | SAST | Sí (ERROR) | T-INY-02, T-DOS-01 |
| `sast` | Semgrep `ng-swig-autoescape-off` | SAST | Sí (ERROR) | T-XSS-01 (solo `autoescape: false` en la configuración) |
| `sast` | Semgrep `ng-open-redirect` | SAST | Sí (ERROR) | T-RED-01 |
| `sast` | Semgrep `ng-ssrf-url-usuario` | SAST | Sí (ERROR) | T-SSRF-01 |
| `sast` | Semgrep `ng-secreto-en-config`, `detected-private-key`, `detected-bcrypt-hash` | SAST | Sí (ERROR) | T-SEC-01 |
| `sast` | Semgrep `gha-accion-sin-sha`, `gha-gate-silenciado` | SAST | Sí (ERROR) | T-CI-01 |
| `sast` | Semgrep `express-cookie-session-*` (4 WARNING en `46691199140`) y `express-open-redirect` | SAST | No (WARNING) | T-SES-01, T-DOS-03, T-RED-01 |
| `sca` | Syft + Grype `--fail-on high --only-fixed` con VEX | SCA | Sí | T-SCA-01 (dependencias npm), T-DOS-01, T-XSS-01 (marked) |
| `sca` | `kev_gate.sh` (CISA KEV con fix, cualquier severidad) y `licencias.sh` | SCA | Sí | T-SCA-01 (no ve el JS vendorizado) |
| `build` | `docker build -f infra/Dockerfile` + SBOM de la imagen | Contenedor | Sí | T-IAC-02 |
| `iac` | hadolint, Checkov dockerfile (CKV_DOCKER_2), Trivy config, Trivy imagen | IaC/contenedor | Sí | T-IAC-02, T-SCA-01 |
| `iac` | KEV de imágenes (app y Mongo) y Grype imagen (segundo escáner, con VEX) | Contenedor | Sí | T-IAC-02, T-SCA-01 (la imagen de Mongo solo pasa por KEV) |
| `iac` | Checkov `github_actions` (CKV2_GHA_1) | IaC | Sí | T-CI-01 |
| `iac` | KICS (Medium o más) | IaC | Sí | T-IAC-01 (solo `mem_limit`), T-IAC-02; compensación de T-TLS-01, T-PII-01 y T-IAC-03 (solo la publicación de puertos, no `internal: true`) |
| `iac` | Aserción de `cpus` y `pids_limit` sobre `docker compose config` (**propuesta**) | IaC | — | T-IAC-01 |
| `iac` | `verificar_excepciones.sh` (aprobación y vencimiento en el texto; 15 de tope 16; solo filas IGNORE de `rules.tsv` y `alertFilter` de `plan.yaml`) | Gobierno | Sí | T-SEC-01, T-TLS-01, T-SCA-01 (VEX, EXC-DAST-03), T-IAC-02 (EXC-IAC-01), T-XSS-01 (EXC-DAST-02, 05 y 06) |
| `dast` | `regresiones_dast.sh` (9 de base) | DAST | Sí | T-AUT-02 (7 páginas GET), T-AUT-01 (parcial) |
| `dast` | `regresiones.d/10-inyeccion.sh` (3) | DAST | Sí | T-INY-01, T-INY-02, T-DOS-01, T-DOS-02 |
| `dast` | `regresiones.d/20-web.sh` (6) | DAST | Sí | T-RED-01, T-SSRF-01, T-XSS-01 |
| `dast` | `regresiones.d/30-cabeceras.sh` (6) | DAST | Sí | T-SES-01, T-XSS-01 (CSP), T-CSRF-01 (solo la compensación `SameSite`) |
| `dast` | `regresiones.d/40-librerias.sh` (2) | DAST | Sí | T-SCA-01 (JS vendorizado) |
| `dast` | `regresiones.d/50-xss-memos.sh` (4) | DAST | Sí | T-XSS-01 |
| `dast` | `regresiones.d/60-control-acceso.sh` (4) | DAST | Sí | T-ACL-01, T-IDOR-01 |
| `dast` | ZAP baseline en FAIL: 10010, 10035, 10038, 10020, 10021, 10037, 10063, 10054, 10028 | DAST | Sí | T-SES-01, T-TLS-01, T-XSS-01, T-RED-01 |
| `dast` | ZAP baseline en WARN: 10003 (Bootstrap 3.4.1) y 10055 (EXC-DAST-02) | DAST | No (solo avisa) | T-SCA-01, T-XSS-01 |
| `dast` | ZAP baseline en WARN sin valor de control: 90022 (ya no se dispara, aunque T-ERR-01 sigue abierta) y 10202 (no se dispara por el `_csrf` vacío) | DAST | No | Ninguna |
| `dast` | ZAP AF `.zap/plan.yaml`: 90019, 40012, 40014 y 20019; `requestor` a `/dashboard` (un login fallido solo da warning, política §11.1); `exitStatus` Medium | DAST | Sí | T-INY-01, T-XSS-01, T-RED-01, T-AUT-02, T-SCA-01 (10003) |
| `dast` | Secretos fuera de los logs de `web` y `seed` | Secretos | Sí | T-SEC-01 |
| `publicar-plataformas` | Dependency-Track (política) y DefectDojo (Risk Acceptance) | Gestión | No | T-SCA-01; registro de las 4 aceptaciones (pendiente: DT y DD sin levantar) |
| `gate-final` | `jq -e` sobre `needs`: todo en `success` | Gobierno | Sí | Todas las que tienen gate |

**Demostraciones preparadas** (ramas locales, se suben cuando `main` esté en verde): `demo/gate-sca` (T-SCA-01: jQuery 3.4.1 pasa Grype porque CVE-2020-11023 es Medium, pero lo bloquea el gate KEV), `demo/gate-sast` (T-INY-02: `$where` con `req.query` → `ng-mongo-where`) y `demo/gate-secretos` (T-SEC-01: token falso de alta entropía → gitleaks; el commit usa `--no-verify` para saltar el pre-commit).

## 3. Cobertura y brechas

| Situación | Amenazas | Cantidad |
|---|---|---|
| Verificadas por un gate automático en la rama de integración (`e1f1449`); en `main` solo después de fusionar | T-AUT-02, T-SES-01, T-SEC-01, T-INY-01, T-INY-02, T-XSS-01, T-RED-01, T-SSRF-01, T-IDOR-01, T-ACL-01, T-DOS-01, T-DOS-02, T-CI-01, T-IAC-02 | 14 |
| Con gate parcial: una parte del control no bloquea | T-SCA-01 (la imagen de Mongo solo pasa por KEV; 10003 solo avisa en el baseline), T-IAC-01 (`cpus` y `pids_limit` sin gate) | 2 |
| Aceptadas, con el vencimiento vigilado por un gate | T-TLS-01 (10011 IGNORE) | 1 |
| Solo revisión manual o pentest; la regresión entra con el PR de corrección | T-AUT-01, T-AUT-03, T-LOG-01, T-SES-02, T-DOS-03, T-IAC-03, T-CI-02, T-ERR-01, T-INY-03, T-DOS-04 | 10 |
| Solo registro de riesgos o revisión manual (aceptación) | T-PII-01, T-LOG-02, T-CSRF-01 (EXC-DAST-04 sin gate sobre el vencimiento) | 3 |
| **Total** | | **30** |

**Brechas cerradas desde `a3afd8a`:**
- La regresión de XSS de `20-web.sh` ya prueba algo: guarda el perfil con `bankRouting=0198212#` y falla si el payload no aparece codificado.
- El AF autenticado ya es gate del job `dast` (PR #12), y ZAP 10028 está en FAIL (PR #10).
- T-IDOR-01 y T-ACL-01 tienen `60-control-acceso.sh`, y T-DOS-02 su prueba de tiempo en `10-inyeccion.sh`.
- jQuery 1.10.2 (KEV) está corregido (PR #11) y lo vigilan `40-librerias.sh` y el AF.

### Brechas abiertas

**1. Lógica de negocio que las herramientas no ven.**
- **Amenazas afectadas:** T-AUT-01, T-SES-02 y T-INY-03 (T-IDOR-01 y T-ACL-01 ya tienen su regresión escrita a mano).
- **Cómo se cubren:** con `70-autenticacion.sh`, que entra en el mismo PR que `fix/autenticacion`. Hasta entonces, PT-03, PT-06 y PT-16.

**2. Faltan reglas propias para seis patrones.**
- **Patrones:**
  - la regex con cuantificadores anidados (T-DOS-02; hoy solo la cubre la prueba de tiempo);
  - la contraseña sin hash (T-AUT-03);
  - el job self-hosted que corre en `pull_request` (T-CI-02);
  - un `|safe` sobre datos del usuario o `{% autoescape false %}` en una vista (T-XSS-01);
  - `req.body.*` sin tipar que llega a `findOne` (T-INY-03);
  - la aserción de `cpus` y `pids_limit` en el compose (T-IAC-01).
- **Propuesta:** escribir una regla Semgrep propia (o la aserción `jq` en `iac`) para cada uno, con su archivo de prueba, como las 8 actuales.

**3. Faltan filas y aprobaciones en el issue #1.**
- **Qué falta:**
  - EXC-PII-01 y EXC-LOG-01 están propuestas.
  - Las líneas IGNORE 10011, 10110 y 10109 de `.zap/rules.tsv` dicen "Aprobó: Sirk02, issue #1", pero no tienen fila con ID en el issue. Se proponen EXC-DAST-07, -08 y -09: EXC-DAST-05 y -06 ya son, en el issue, los falsos positivos de 40012 y 40014.
  - El issue tiene 0 comentarios: ninguna fila tiene todavía el "Aprobado" de Sirk02, cuya invitación de colaborador sigue pendiente.
- **Qué hacer:** antes de la entrega (2-dic-2026, 18:00), Sirk02 acepta la invitación, se agregan las filas y Sirk02 comenta "Aprobado".

**4. El vencimiento de EXC-DAST-04 no lo vigila ningún gate.**
- **Situación:** `verificar_excepciones.sh` solo revisa las filas IGNORE de `rules.tsv` (`[ "$accion" = "IGNORE" ]`) y los `alertFilter` de `plan.yaml`. 10202 está en WARN y sin `alertFilter`.
- **Qué hacer:** extender el script a las filas WARN que llevan un ID `EXC-`, o mover 10202 a un `alertFilter` comentado. El conteo es 15 de 16, así que cabe sin subir `MAXIMO`.

**5. ZAP 90022 ya no detecta T-ERR-01.**
- **Situación:** la regla pasó a PASS tras el PR #5, pero `error.js` sigue mostrando `{{error}}` con status 500.
- **Qué hacer:** verificar T-ERR-01 con la regresión `curl` descrita en la matriz, no con 90022.

**6. La imagen de Mongo solo pasa por el gate KEV.**
- **Situación:** Grype marca 3 High con fix en `mongo:8.0` (js-yaml 3.13.1 en `/opt/js-yaml`), pero `--fail-on high` solo se aplica a la imagen de la app. Quedan en `grype-mongo.json`, sin bloquear.
- **Qué hacer:** aplicar `--fail-on high --only-fixed` también a Mongo, o declarar en el VEX por qué no son alcanzables.

**7. Gobierno del repositorio sin activar.**
- **Situación al 1-dic-2026:**
  - `main` no tiene protección de rama ("Branch not protected").
  - CODEOWNERS y `dependabot.yml` solo están en el PR #14 (abierto).
  - Las alertas de Dependabot y las security updates están desactivadas.
  - Dependency-Track y DefectDojo no están levantados, y faltan sus secretos.
- **Efecto:** Dependabot y Dependency-Track no cuentan como control de T-SCA-01, ni CODEOWNERS como control de T-CI-02.

**8. La vista inversa de `requisitos-asvs.md` (sección 4) todavía no coincide del todo con esta matriz.**
- **Ya resuelto:** T-DOS-04 está en las dos vistas (en requisitos, con R11 y R28), y R21 cuelga de T-CSRF-01 en las dos (T-UI-01 es solo una propuesta de `../diseño/dfd.md` §8.3, fuera de las 30 amenazas).
- **Diferencias que quedan** (sin contar los IDs marcados "solo aquí"):
  - T-SES-01: R04 en requisitos y R34 aquí (aquí R04 va solo en T-SES-02, y requisitos pone R34 solo en T-TLS-01).
  - T-XSS-01: R07 solo en requisitos.
  - T-INY-03: R11 solo aquí; V6.3.8 solo en requisitos.
  - T-DOS-04: R28 solo en requisitos.
  - T-SEC-01: V11.1.1 solo en requisitos.
  - T-AUT-02: V8.3.1 solo aquí.
  - T-ACL-01: V15.3.1 solo en requisitos (aquí solo está en T-IDOR-01).
- **Acción:** alinear una de las dos vistas antes de la entrega.

## 4. Cadena completa de dos ejemplos (formato de la clase)

| Amenaza | Requisito | Tarea | Verificación | Estado |
|---|---|---|---|---|
| T-INY-01: SSJS con `eval()` en `/contributions` | ASVS V1.3.2 (L1, R12): evitar `eval()` y la ejecución dinámica de código | PR #5 `fix/inyeccion` | SAST `ng-eval-entrada-usuario` + `code-string-concat` (6 → 0, gate ERROR); DAST `10-inyeccion.sh` "SSJS en /contributions no se ejecuta" (gate); ZAP AF 90019 (gate desde el PR #12); retest PT-10 | Mitigada en `e1f1449` (PR #5 abierto; pendiente de merge) |
| T-ACL-01: `/benefits` sin `isAdmin` | ASVS V8.2.1 (L1, R08): acceso por función restringido a consumidores con permiso explícito | PR #13 `fix/control-acceso` | DAST `60-control-acceso.sh` (usuario normal → 403 en GET y POST; admin → 200), en el mismo PR; PT-01 (WSTG-ATHZ-02/03, retest) | Mitigada en `e1f1449`: la regresión pasa en `46691199140` (PR #13 abierto; pendiente de merge) |
