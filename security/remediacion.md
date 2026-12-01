# Remediación: PRs de corrección, evidencia y próximos pasos

| Campo | Valor |
|---|---|
| Requisito (Fase 7) | Corregir al menos 5 hallazgos con PR que muestren el antes y el después |
| Entregado | **9 PR de remediación** (#3 a #8, #10, #11 y #13), más el #12 (DAST autenticado, punto extra) y el #14 (guardrails). Corrigen **15 amenazas** del modelo: T-CI-01, T-SEC-01, T-INY-01, T-INY-02, T-DOS-01, T-DOS-02, T-XSS-01, T-RED-01, T-SSRF-01, T-SCA-01 (incluido el KEV de jQuery), T-IAC-01, T-IAC-02 (la imagen de Mongo queda sin gate CVSS: 3 High en js-yaml), T-SES-01 (`Secure` configurable con `COOKIE_SECURE`, se activa con TLS), T-IDOR-01 y T-ACL-01. |
| Formato de cada PR | Cada PR trae una tabla de evidencia antes → después por detector. #4, #5, #6, #10 y #13 incluyen además el código ✗/✓; #3, #7, #8, #11 y #12 no lo tienen, y la sección 3 resume ese código. Varios títulos y cuerpos tienen IDs o categorías que no coinciden con la sección 2; se corrigen con `gh pr edit` (sección 2). |
| Línea base ("antes") | **En CI**, corrida [`46676164505`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676164505) del PR #2 (`f955a5a`) sobre el código de upstream: Semgrep 23 ERROR / 7 WARNING (job `sast`) y Grype 14C/58H/23M/10L, más 1 por VEX (job `sca`). **En local sobre upstream** (`c5cb68a`), en `security/evidencia/antes/` (sección 7): gitleaks 5 · Grype sin VEX 14C/59H/23M/10L · Trivy imagen 14C/76H · Checkov 3.4.14: CKV_DOCKER_2 y CKV2_GHA_1 ×2 · ZAP baseline: 1 High (10028) y 5 Medium. KICS 9 MEDIUM / 5 LOW: medido el 1-dic con KICS v2.2.1 sobre `c5cb68a` (`kics-antes.json`, hoy en el área de trabajo); falta versionarlo en `security/evidencia/antes/`. |
| "Después" integrado | PR #9 (ensayo, no se fusiona). Su cabeza `e1f1449` reúne #2, #3 a #8 y #10 a #14. Corrida [`46691199140`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140): los 23 gates en verde, 34/34 regresiones, ZAP baseline con `FAIL-NEW: 0`, AF sin alertas Medium o más y 15 excepciones (tope 16). |
| Estado al 1-dic-2026 | Los PR #2 a #8 y #10 a #14 están abiertos y `main` sigue en `c5cb68a` (upstream). El orden de merge es: #2 → #3 → … → #8 → #14 → protección de `main` → #10 → #11 → #12 → #13 (`politica-de-bloqueo.md`, sección 5). |

> **Cómo leer la evidencia.** Mientras los PR no se fusionen, cada uno sigue con otras etapas en rojo por los hallazgos que corrigen los demás. Por ejemplo, el #7 tiene `sca` en verde y `sast` en rojo, y en el #8 `iac` queda saltado porque fallan `sast` y `sca`. Por eso la evidencia de cada PR se mide **por regla o detector**, no por check, y el verde completo se ve en el #9. Todos los "después" de este documento salen de los artefactos `rep-*` de `46691199140`.

## 1. PRs de remediación

| PR | Amenaza | Hallazgo | Detector | Corrección | Antes → después (medido en `46691199140`) |
|---|---|---|---|---|---|
| [#3](https://github.com/PabloP150/nodegoat-devsecops/pull/3) `fix/ci` | T-CI-01 | `lint.yml` y `e2e-test.yml` de upstream usaban acciones por tag (`@v1`/`@v2`) y no declaraban `permissions`. Sin ese bloque, el token depende del ajuste del repo: escritura por defecto en repos u organizaciones antiguas, como upstream. CKV2_GHA_1 lo marca. Además, corrían Cypress 3 sobre Node 10, 12 y 14, que son EOL. | Semgrep `gha-accion-sin-sha` (regla propia, ERROR) · Checkov CKV2_GHA_1 | Se eliminan los dos workflows y `.travis.yml`. El lint pasa al job `pruebas`, y el E2E a las regresiones con curl y a ZAP en el job `dast`. Todo queda en `devsecops.yml`, con SHA y `contents: read`. | `gha-accion-sin-sha`: **6 → 0** · CKV2_GHA_1: **2 → 0** (Checkov GHA: 0 fallas y 308 checks que pasan) |
| [#4](https://github.com/PabloP150/nodegoat-devsecops/pull/4) `fix/secretos` | T-SEC-01 | `cookieSecret` estaba como literal en `config/env/all.js`, y como el repo es público cualquiera podía firmar cookies de sesión. `config.js` imprimía toda la configuración con `util.inspect`, secretos incluidos (CWE-532). En el árbol había una llave TLS de demo y una `zapApiKey`. | Semgrep `ng-secreto-en-config` (regla propia) y `detected-bcrypt-hash` · gitleaks | `cookieSecret: process.env.SESSION_SECRET`, y en producción la app no arranca sin él (falla cerrada). La configuración se registra con `[REDACTADO]`. Se borran `artifacts/cert/`, la `zapApiKey` y 3 hashes bcrypt comentados. Lo que sigue en el historial queda como EXC-SEC-01..03. | `ng-secreto-en-config`: **4 → 0** · `detected-bcrypt-hash`: **3 → 0**. Son **falsos positivos** (criterio de `resultados/sast-top5.md`, H5): hashes bcrypt reales de las claves de demo `Admin_123`, `User1_123` y `User2_123` (`artifacts/db-reset.js:19`, `28` y `36` de upstream), pero en comentarios, y un hash bcrypt no sirve para autenticarse; la clave en claro es pública y está en la línea de al lado, así que no existe la credencial utilizable que reporta CWE-798. Se borran como código muerto en vez de suprimirlos. · gitleaks sobre el árbol: llave privada → **0** · historial: 5 → 5 excepcionados (vencen el 2027-03-31) · gate 22: `OK: sin secretos en los logs` |
| [#5](https://github.com/PabloP150/nodegoat-devsecops/pull/5) `fix/inyeccion` | T-INY-01, T-INY-02, T-DOS-01, T-DOS-02 | `/contributions` hacía `eval(req.body.preTax)`: `process.exit()` tumbaba el servidor y `require('fs')` leía archivos. `/allocations` armaba un `$where` concatenando `threshold`: `1'; return 1 == '1` devolvía las asignaciones de todos y `while(true)` colgaba Mongo. `/profile` validaba `bankRouting` con `/([0-9]+)+\#/`, que tiene cuantificadores anidados y produce un ReDoS. | Semgrep `ng-eval-entrada-usuario` (propia) y `code-string-concat` · `ng-mongo-where` (propia) · ZAP 90019 (full scan y AF) | `aEntero()` valida con `/^\d{1,2}$/` y `parseInt(v, 10)`, sin `eval`. La consulta pasa a `{ userId, stocks: { $gt: parseInt(threshold, 10) } }`, con el umbral validado entre 0 y 99 (si no, error). El campo queda como `type=number min=0 max=99`. `bankRouting` se valida con `/^[0-9]{1,17}#$/`. | eval: **6 → 0** · `ng-mongo-where`: **1 → 0** · regresiones: **+3** (`regresiones.d/10-inyeccion.sh`: SSJS, NoSQL y ReDoS en menos de 5 s) · ZAP 90022: `PASS`, pero solo porque el campo ahora es `type=number` y el spider ya no envía `threshold=ZAP`. El 500 con el error en la plantilla sigue para un umbral no numérico (`allocations-dao.js:65` → `error.js`): ver T-ERR-01 (sección 6). |
| [#6](https://github.com/PabloP150/nodegoat-devsecops/pull/6) `fix/web` | T-RED-01, T-SSRF-01, T-XSS-01 | `/learn` hacía `res.redirect(req.query.url)`, lo que permitía phishing con el dominio de la app. `/research` armaba la URL con `req.query.url + req.query.symbol`, así que el usuario elegía el host (por ejemplo, 169.254.169.254). swig tenía `autoescape: false` en todas las vistas. | Semgrep `ng-open-redirect`, `express-open-redirect`, `ng-ssrf-url-usuario` y `ng-swig-autoescape-off` · ZAP 10028 | `/learn` usa una lista blanca: `RECURSOS_PERMITIDOS[req.query.recurso]` y, si la clave no existe, `/dashboard`. `/research` usa un host fijo (`BASE_COTIZACIONES`) más un símbolo validado con `/^[A-Za-z0-9.^-]{1,10}$/` y `encodeURIComponent`. swig pasa a `autoescape: true`. `\|safe` queda en dos lugares: `memos.html:31` (marked con `sanitize: true`) y `{{ script\|safe }}` (`environmentalScripts`) en `layout.html:126`, `login.html:146` y `signup.html:126`. Ese último es una constante del servidor, vacía con `NODE_ENV=production`. | Semgrep: **4 (3 ERROR + 1 WARNING) → 0** · ZAP 10028 *Off-site Redirect*: **High → `PASS`** (en FAIL desde #10) · regresiones: **+6** (`regresiones.d/20-web.sh`) |
| [#7](https://github.com/PabloP150/nodegoat-devsecops/pull/7) `fix/sca` | T-SCA-01, T-DOS-01 | 106 vulnerabilidades en dependencias: `forever` 2.0.0 (cadena tar/minimist/set-value), `mongodb` 2.2.36 (bson CRITICAL), `express` 4.16.4, `marked` 0.3.5 (3 HIGH de ReDoS, alcanzable desde `/memos`) y devDependencies EOL (cypress 3, grunt, mocha y selenium). | Grype sobre el SBOM CycloneDX de Syft · gate KEV · Trivy · Dependency-Track | Se elimina `forever`, que no era alcanzable (solo lo usaba el Procfile de Heroku), y todas las devDependencies salvo `jshint`. Se actualizan `mongodb` a ^3.7.4 (adaptando `connect`), `express` a ^4.22.3, `marked` a ^4.3.0, `underscore` a ^1.13.8, `body-parser` a ^1.20.9, `express-session` a ^1.19.0 y `helmet` a ^8.3.0. Se agregan `overrides` para minimist y uglify-js. swig 1.4.2 no tiene corrección: VEX `not_affected` (EXC-VEX-01, de efecto documental). | Grype: **14C/59H/23M/10L → 0** (1 en `ignoredMatches` por el VEX) · KEV: 0 → 0 · licencias prohibidas: 0 → 0 · SBOM: 422 → 124 componentes · prueba de humo de 7 rutas en Node 24: ok |
| [#8](https://github.com/PabloP150/nodegoat-devsecops/pull/8) `fix/iac` | T-IAC-01, T-IAC-02 | El Dockerfile de upstream usaba `node:12-alpine` (Alpine 3.15.4, EOSL), no tenía HEALTHCHECK ni CMD, e instalaba con `npm install --production`, que no respeta el lockfile como `npm ci` (copiaba `package*.json`, lockfile incluido). El compose usaba `mongo:4.4` sin fijar (4.4.29, EOL), publicaba el 4000 en todas las interfaces y no tenía límites de memoria, CPU ni pids, ni `cap_drop` ni `no-new-privileges`. | Checkov · KICS · hadolint · Trivy config e imagen · Grype (KEV de imágenes y, desde este PR, gate 17) | **`infra/Dockerfile`:** multi-stage sobre `node:24.23.0-alpine3.24@sha256:da569d43…`, `npm ci --omit=dev --ignore-scripts`, sin npm, npx ni yarn en el runtime, código de root, `USER 1000:1000`, HEALTHCHECK, `libssl3`/`libcrypto3=3.5.9-r2` (CVE-2026-124709 HIGH, que detectó Trivy) y `zlib=1.4-r0` (CVE-2026-4738: Critical en Grype; Trivy lo clasifica MEDIUM y no lo bloquea, solo Grype lo bloquea). **`devsecops.yml`:** Grype como segundo escáner bloqueante de la imagen (`--fail-on high --only-fixed` con VEX). **`infra/docker-compose.yml`:** `mongo:8.0@sha256:479e85ce…` (8.0.38), `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `mem_limit`/`cpus`/`pids_limit`, red `datos` con `internal: true`, puerto solo en 127.0.0.1 y `SESSION_SECRET` desde fuera del repo. Se borran el Dockerfile y el compose de la raíz. | Checkov dockerfile: 57 pasan / **1 falla (CKV_DOCKER_2) → 48 / 0** · KICS: **9 MEDIUM + 5 LOW → 0 MEDIUM + 0 LOW** (1 INFO; EXC-IAC-01) · hadolint: DL3066 → **0** · Trivy imagen: **14C/76H** (SO 1C/8H en Alpine EOSL) **→ 0** sobre Alpine 3.24.4 (junto con el #7) · Grype imagen: **zlib 1 Critical → 0 High/Critical con corrección** · ZAP 10017 (livereload): WARN ×5 → `PASS` · **Mongo:** 4.4.29 (104C/399H con corrección, según el cuerpo del #8) → 8.0.38 con **3 High** (js-yaml 3.13.1), sin gate CVSS: brecha o EXC-IAC-02 (`politica-de-bloqueo.md` §11.2) |
| [#10](https://github.com/PabloP150/nodegoat-devsecops/pull/10) `fix/cabeceras` | T-SES-01; defensa en profundidad para T-XSS-01 y T-CSRF-01 | Sin CSP, anti-clickjacking, `nosniff` ni Permissions-Policy, y con `X-Powered-By: Express`. La cookie `connect.sid` no tenía `SameSite` ni expiración, y delataba Express. | ZAP 10038, 10020, 10021, 10037, 10063 y 10054 · Semgrep `express-cookie-session-*` | `app.disable("x-powered-by")`. `helmet` 8 con CSP (`script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `frame-ancestors 'none'`, `form-action 'self'`, `object-src 'none'` y `base-uri 'self'`), `frameguard: deny` y `referrerPolicy: no-referrer`. Permissions-Policy. Cookie `sessionId` con `httpOnly`, `sameSite: "lax"`, `secure` si `COOKIE_SECURE=true` y `maxAge` de 30 min. | ZAP: las 6 reglas pasan de WARN a **`PASS`**, y junto con 10028 quedan en **FAIL** (`rules.tsv`: de 2 a 9 FAIL) · Semgrep `express-cookie-session-*`: **6 → 4** (quedan `-no-domain`, `-no-expires`, `-no-path` y `-no-secure`) · regresiones: **+6** (`30-cabeceras.sh`) · **Residual:** `saveUninitialized: true` sigue (T-DOS-03, T-SES-02); el `<script>` inline de `login.html:148` queda bloqueado por la CSP; 10055 ×7 queda como EXC-DAST-02. |
| [#11](https://github.com/PabloP150/nodegoat-devsecops/pull/11) `fix/librerias-js` | T-SCA-01 (librerías vendorizadas) | jQuery 1.10.2 (CVE-2020-11023, que está en CISA KEV, además de CVE-2019-11358 y CVE-2015-9251) y Bootstrap 3.0.0 estaban en `app/assets/vendor/`. Syft, Grype y el gate KEV no los ven, porque no se instalan con npm: es un punto ciego del SCA que solo vio el DAST. | Solo ZAP 10003 (retire.js) | jQuery 3.7.1 y Bootstrap 3.4.1, bajados de los CDN oficiales, con el hash SRI verificado y registrado en `app/assets/vendor/VERSIONES.md`. | ZAP 10003: **2 librerías → 1** (Bootstrap 3.4.1, EOL y no alcanzable: EXC-DAST-03; WARN ×1 en el baseline y Low en el AF) · KEV de jQuery: **corregido** · regresiones: **+2** (`40-librerias.sh`). El SCA sigue sin ver `app/assets/vendor/`: lo cubren ZAP 10003 y esa regresión. |
| [#12](https://github.com/PabloP150/nodegoat-devsecops/pull/12) `feat/dast-autenticado` | Cobertura con sesión para T-AUT-02, T-XSS-01, T-INY-01 y T-RED-01 | El baseline no tiene sesión: no ve `/memos`, `/profile`, `/contributions` ni `/allocations` | ZAP AF (`.zap/plan.yaml`) | Gate 21: login por formulario con el usuario efímero de la corrida, spider autenticado (15 URL o más), activo acotado a 90019, 40012, 40014 y 20019, y `exitStatus` Medium. Triage: 40012/40014 con `;alert(1);` son falsos positivos (EXC-DAST-05/06), respaldados por `50-xss-memos.sh`. | AF fuera del pipeline → **gate 21 en verde**: 42 URL y máximo Low después de los 5 `alertFilter` · regresiones: **+4** (`50-xss-memos.sh`) · Limitación: un login fallido no hace fallar el plan (`politica-de-bloqueo.md` §11.1) |
| [#13](https://github.com/PabloP150/nodegoat-devsecops/pull/13) `fix/control-acceso` | T-IDOR-01, T-ACL-01 | `/allocations/:userId` tomaba el `userId` del URL y no de la sesión. `/benefits` (GET y POST) solo exigía `isLoggedIn`, porque `isAdmin` estaba comentado. | Modelo de amenazas y revisión manual. SAST y DAST no detectan fallas de autorización de negocio. | `const { userId } = req.session` en `allocations.js`. `isAdmin` en `GET` y `POST /benefits` (`index.js:56-57`), que devuelve 403 si el usuario no es admin. | `60-control-acceso.sh` (**+4**): usuario normal en `GET /benefits` 200 → **403** · en `POST /benefits` 200 → **403** · `/allocations/1` con los datos de "Node Goat Admin" → solo los suyos · admin en `/benefits` 200 → 200 (control positivo) |

Notas sobre las mediciones:
- Los "antes" de Checkov son de Checkov 3.4.14 en local; los "después", de 3.4.12 en CI.
- Los de KICS salen de `kics-antes.json` (KICS v2.2.1 sobre el compose y el Dockerfile de upstream, medido el 1-dic: 9 MEDIUM + 5 LOW). Falta versionarlo en `security/evidencia/antes/`.
- Grype "antes": 14C/59H sin VEX (local) o 14C/58H más 1 por VEX (`46676164505`).
- El zlib Critical se midió en `grype-imagen.json` de `46676793270` (cabeza `dc1eff9`, antes del pin).

## 2. Trazabilidad de cada corrección

Los IDs de ASVS 5.0.0 se verificaron contra el JSON oficial (`OWASP/ASVS`, rama master, `5.0/docs_en/…_5.0.0_en.flat.json`). Los de WSTG v4.2, contra el tag `v4.2` de `OWASP/wstg`. Las categorías Top 10:2025 salen de las listas de CWE de `OWASP/Top10` (`2025/docs/en`). CWE-250, CWE-943, CWE-1333 y CWE-400 no están en esas listas.

| PR | Amenaza (STRIDE) | ASVS 5.0 (nivel) | OWASP Top 10:2025 (CWE) | Qué impide la regresión | Re-prueba en el pentest (WSTG v4.2) |
|---|---|---|---|---|---|
| #3 | T-CI-01 (T/E) | V15.2.4 (L3) y V13.3.2 (L2), por analogía: ASVS no tiene un capítulo de CI | A08:2025 (CWE-829) | `gha-accion-sin-sha` (gate 3) y Checkov workflows (gate 11) | Revisión de la configuración del pipeline (fuera de WSTG) |
| #4 | T-SEC-01 (S/I) | V13.3.1 (L2), V16.2.5 (L2) | A07:2025 (CWE-798) · A04:2025 (CWE-321: `cookieSecret` es la llave HMAC de la cookie) · A09:2025 (CWE-532) | gitleaks (gate 1), `ng-secreto-en-config` (gate 3), secretos fuera de los logs (gate 22) y push protection, ya activa en el repo | — |
| #5 | T-INY-01 (T/E), T-INY-02 (T/I/D), T-DOS-01 (D), T-DOS-02 (D) | V1.3.2 (L1), V1.2.4 (L1), V2.2.1 (L1), V15.2.2 (L2) | A05:2025 (CWE-95; CWE-943 no está en la lista y entra por su padre, CWE-74). CWE-1333 (ReDoS) no está en la lista 2025. | `ng-eval-entrada-usuario` y `ng-mongo-where` (gate 3) · `10-inyeccion.sh` (gate 19) | WSTG-INPV-11 · WSTG-INPV-05 (subsección 05.6, NoSQL) |
| #6 | T-RED-01 (S/T), T-SSRF-01 (I/E), T-XSS-01 (T/I) | V3.7.2 (L2), V1.3.6 (L2), V1.2.1 (L1) | A01:2025 (CWE-601, CWE-918) · A05:2025 (CWE-79) | 4 reglas de Semgrep (gate 3) · `20-web.sh` (gate 19) · ZAP 10028 en FAIL (gate 20) · 40012/40014/20019 en el AF (gate 21) | WSTG-CLNT-04 (por analogía, porque el redirect es del servidor) · WSTG-INPV-19 · WSTG-INPV-01/02 |
| #7 | T-SCA-01 (T/E), T-DOS-01 (D: ReDoS de marked) | V15.2.1 (L1), V15.1.1 (L1), V15.1.2 (L2), V1.3.12 (L3) | A03:2025 (CWE-1395, CWE-1104) | KEV, Grype y licencias (gates 4 a 6) · Trivy y Grype de imagen (gates 15 y 17) · Dependency-Track · Dependabot (`dependabot.yml` en #14; alertas por activar) | — |
| #8 | T-IAC-01 (D), T-IAC-02 (E) | V15.2.2 (L2), V15.2.3 (L2), V13.4.2 (L2), V15.2.1 (L1) | A02:2025 (CWE-16) · A03:2025 (CWE-1104: base EOSL) | hadolint, Checkov, KICS, Trivy config e imagen (gates 9 a 15) · KEV de imágenes (gate 16) · Grype de imagen (gate 17) | — |
| #10 | T-SES-01 (S); T-XSS-01 y T-CSRF-01 (defensa en profundidad) | V3.4.3 (L2), V3.4.4 (L2), V3.4.6 (L2), V3.3.2 (L2), V3.3.4 (L2). | A02:2025 (CWE-16, CWE-1004, CWE-614) · A06:2025 (CWE-693, CWE-1021) · A01:2025 (CWE-1275) | 7 reglas de ZAP en FAIL (gate 20) · `30-cabeceras.sh` (gate 19) | WSTG-SESS-02 · WSTG-CLNT-09 |
| #11 | T-SCA-01 (T/E) | V15.2.1 (L1), V15.1.2 (L2) (inventario manual en `VERSIONES.md`) | A03:2025 (CWE-1104, CWE-1395) | `40-librerias.sh` (gate 19) · ZAP 10003 en WARN y EXC-DAST-03 en el AF | WSTG-INFO-08 |
| #12 | Cobertura de T-AUT-02, T-XSS-01, T-INY-01 y T-RED-01 | — (verifica requisitos que ya existen) | — | Gate 21 | — |
| #13 | T-IDOR-01 (I), T-ACL-01 (E) | V8.2.1 (L1), V8.2.2 (L1), V8.3.1 (L1) | A01:2025 (CWE-285, CWE-639, CWE-862) | `60-control-acceso.sh` (gate 19), con control positivo para el admin | WSTG-ATHZ-02 · WSTG-ATHZ-04 |

**Correcciones pendientes en los PR (`gh pr edit`), para que coincidan con esta tabla** (verificadas en los títulos y cuerpos actuales):

| PR | Qué dice hoy | Qué debe decir |
|---|---|---|
| #3 | No cita T-CI-01; agrega CWE-250 | T-CI-01; A08:2025 (CWE-829), sin CWE-250; ASVS V15.2.4 y V13.3.2 |
| #4 | Título y cuerpo: "A04:2025" para CWE-798 | A07:2025 (CWE-798) · A04:2025 (CWE-321) · A09:2025 (CWE-532). Los 3 `detected-bcrypt-hash` siguen como falsos positivos, igual que en `resultados/sast-top5.md` (H5) |
| #5 | "T-T01 (Tampering/RCE), T-D01 (DoS) · ASVS V1.2, V1.5"; ReDoS de `/profile` como T-DOS-01. V1.5 es deserialización. | T-INY-01, T-INY-02, T-DOS-01 y T-DOS-02 (el ReDoS de `/profile` es T-DOS-02); ASVS V1.3.2, V1.2.4, V2.2.1 y V15.2.2 |
| #8 | Título "[A02:2025, CWE-250]"; "T-E01, T-D02" | A02:2025 (CWE-16) · A03:2025 (CWE-1104), sin CWE-250; T-IAC-01 y T-IAC-02 |
| #10 | Título "[A02:2025, CWE-693/1021/1004]"; "ASVS V7.2 (cookies)" | CWE-693 y CWE-1021 son A06:2025; en ASVS 5.0, los atributos de cookie son V3.3.2 y V3.3.4 (V7.2 es gestión de sesión) |

## 3. Código antes ✗ / después ✓

Este resumen es para la sección 7 del PDF. El detalle está en cada PR.

**#5 · SSJS en `/contributions` (`app/routes/contributions.js`)**
```js
// ✗ antes
const preTax = eval(req.body.preTax);
// ✓ después
const aEntero = (valor) => /^\d{1,2}$/.test(String(valor)) ? parseInt(valor, 10) : NaN;
const preTax = aEntero(req.body.preTax);
```

**#5 · NoSQL `$where` en `/allocations` (`app/data/allocations-dao.js`) y ReDoS en `/profile` (`app/routes/profile.js`)**
```js
// ✗ antes
return { $where: `this.userId == ${parsedUserId} && this.stocks > '${threshold}'` };
const regexPattern = /([0-9]+)+\#/;                          // cuantificadores anidados
// ✓ después (umbral validado con /^\d{1,2}$/)
criterio = { userId: parsedUserId, stocks: { $gt: parseInt(threshold, 10) } };
const regexPattern = /^[0-9]{1,17}#$/;                        // lineal y anclada
```

**#6 · Open redirect, SSRF y XSS**
```js
// ✗ antes
return res.redirect(req.query.url);                         // /learn
const url = req.query.url + req.query.symbol;               // /research
swig.setDefaults({ autoescape: false });                    // server.js
// ✓ después
const destino = RECURSOS_PERMITIDOS[req.query.recurso] || "/dashboard";
const url = BASE_COTIZACIONES + encodeURIComponent(simbolo); // simbolo: /^[A-Za-z0-9.^-]{1,10}$/
autoescape: true
```

**#4 · Secreto de sesión (`config/env/all.js` y `server.js`)**
```js
// ✗ antes
cookieSecret: "<literal versionado en el repo público>",
console.log(util.inspect(config, false, null));            // imprimia los secretos
// ✓ después
cookieSecret: process.env.SESSION_SECRET,                  // en produccion, sin el secreto la app no arranca
console.log(util.inspect(visible, false, null));           // cookieSecret y cryptoKey -> "[REDACTADO]"
```

**#13 · Control de acceso (`app/routes/index.js` y `app/routes/allocations.js`)**
```js
// ✗ antes
app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);           // cualquier usuario
const { userId } = req.params;                                                // /allocations/1 -> datos del admin
// ✓ después
app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);  // 403 si no es admin
const { userId } = req.session;                                               // el usuario sale de la sesión
```

**#3, #7, #8 y #11 (sin bloque de código en el PR)**
```yaml
# #3 ✗ antes (.github/workflows/lint.yml de upstream): tag movible y sin permissions
- uses: actions/checkout@v2
# #3 ✓ después (devsecops.yml): SHA de 40 caracteres y permisos mínimos
permissions: { contents: read }
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```
```dockerfile
# #8 ✗ antes (Dockerfile de upstream)
FROM node:12-alpine
RUN npm install --production --no-cache
# #8 ✓ después (infra/Dockerfile)
FROM node:24.23.0-alpine3.24@sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c
RUN npm ci --omit=dev --ignore-scripts
RUN apk add --no-cache libssl3=3.5.9-r2 libcrypto3=3.5.9-r2 zlib=1.4-r0
USER 1000:1000
```
#7 · `package.json` (`dependencies`; el lockfile de upstream resolvía `mongodb` a 2.2.36):
```diff
-    "forever": "^2.0.0",
-    "marked": "0.3.5",
-    "mongodb": "^2.1.18",
+    "marked": "^4.3.0",
+    "mongodb": "^3.7.4",
```

## 4. PRs de demostración de gates (no se fusionan)

**Para qué sirven:** mostrar en la defensa un bloqueo real, con el check en rojo y "Merging is blocked". **Estado:** las tres ramas están preparadas en local (`demo/gate-sca` `7a57ca2`, `demo/gate-sast` `f929746` y `demo/gate-secretos` `75350a8`, las tres sobre `dc1eff9`) y no se han subido. Se rebasan sobre `main` y se abren cuando `main` tenga el pipeline en verde y la protección activa (`politica-de-bloqueo.md`, sección 5). Se cierran sin merge después de la defensa y su rama se borra.

| Rama | Cambio | Gate que debe fallar | Gate que debe pasar (y qué demuestra) | Resultado esperado |
|---|---|---|---|---|
| `demo/gate-sca` | Agrega `"jquery": "3.4.1"` a `dependencies` y al `package-lock.json` (sin lockfile, `npm ci` fallaría por otra razón) | `sca` → paso **GATE KEV**: `kev_gate.sh` sale con 1 por CVE-2020-11023 (en KEV desde el 2025-01-23, corregido en 3.5.0) | **GATE Grype pasa**: Grype califica GHSA-jpcq-cgw6-v4j6 como Medium y `--fail-on high --only-fixed` sale con 0. Eso muestra por qué el KEV va en un paso propio. | `sca` en rojo · `build`, `iac` y `dast` saltados · `gate-final` en rojo · merge bloqueado. Es la misma familia de jQuery que NodeGoat vendorizaba (1.10.2), que el SCA no veía y que el #11 subió a 3.7.1. |
| `demo/gate-sast` | Agrega a `app/data/allocations-dao.js` un método que arma `{ $where: \`this.note == '${req.query.nota}'\` }` con entrada del usuario | `sast` → **GATE Semgrep** por `ng-mongo-where` (ERROR). Verificado en local con la regla: 1 hallazgo bloqueante, exit 1. | `semgrep --test` sigue en verde: la regla no cambió, cambió el código | `sast` en rojo, alerta en la pestaña Security (categoría `sast-semgrep`) y `gate-final` en rojo |
| `demo/gate-secretos` | Archivo nuevo `scripts/demo-despliegue.conf` con `DEPLOY_API_TOKEN="<valor aleatorio de alta entropía>"`. Es un valor genérico, no un token de un proveedor real (el enunciado lo prohíbe). El hook `gitleaks-docker` del #14 frenaría el commit en local, así que se commiteó con `git commit --no-verify`, y así queda documentado. | `secretos` → **GATE gitleaks**. Verificado en local con gitleaks v8.30.1 sobre `dc1eff9..demo/gate-secretos`: regla `generic-api-key`, exit 1. | Push protection está activa, pero solo para patrones de proveedores (`secret_scanning_non_provider_patterns: disabled`), así que el valor llega al PR. Como en un PR se escanea solo `BASE..HEAD`, **solo este PR** queda en rojo, y `main` y los demás PR siguen en verde. | `secretos` en rojo y `gate-final` en rojo. La demo se evalúa sobre gitleaks: si `p/secrets` de Semgrep también lo marca, `sast` queda en rojo como defensa en profundidad, pero el resultado esperado no depende de eso. El commit no es alcanzable desde `main`, así que el escaneo nocturno no lo ve. |

Evidencia que hay que guardar de cada demo:
- la captura del PR con "Merging is blocked";
- el log del paso que falla;
- en `demo/gate-sca`, la captura de los dos pasos de `sca`: KEV en rojo y Grype en verde.

## 5. PR abierto que no es de remediación

| PR | Rama | Qué agrega | Cuándo se fusiona |
|---|---|---|---|
| [#14](https://github.com/PabloP150/nodegoat-devsecops/pull/14) | `chore/guardrails` | `.github/CODEOWNERS` (PabloP150 y Sirk02); `.github/dependabot.yml` (npm `/`, github-actions `/` y docker `/infra`, semanal); `.pre-commit-config.yaml` (`gitleaks-docker` v8.30.1 y Semgrep v1.187.0 con las reglas propias); plantilla de PR (formato de la clase 2) y plantilla de aceptación de riesgo | Después de #8 y antes de activar la protección, porque `require_code_owner_reviews` necesita el archivo en `main`. Su corrida `46678545468` está en rojo por `sast` y `sca`, igual que los demás PR sobre #2; integrado en #9 (`e1f1449`), queda en verde. |

Las siguientes ramas de corrección salen del backlog de la sección 6.

## 6. Pendientes sin PR (backlog con plazo)

Los plazos siguen la sección 4 de `politica-de-bloqueo.md`, y las ramas y fechas, la sección 7 de `threat-model/amenazas.md`. El modelo tiene 30 amenazas: 15 las corrigen los PR de la sección 1 y T-AUT-02 está mitigada desde upstream (`isLoggedIn`, verificada por el gate 19). Este backlog cubre las 14 restantes.

| Amenaza | Hallazgo | Plan (rama) | ASVS 5.0 (nivel) | Top 10:2025 | Situación |
|---|---|---|---|---|---|
| T-AUT-01 | Login con mensajes distintos ("Invalid username" / "Invalid password"), sin rate limit ni bloqueo | `fix/autenticacion`: un mensaje genérico y `express-rate-limit` en `POST /login` y `/signup`, con margen para el usuario de ZAP | V6.3.1 (L1, R01), V6.2.1 (L1, R02), V16.3.1 (L2, R30), V6.3.2 (L1, compl.), V6.3.8 (L3, compl.) | A07:2025 (CWE-307) | Pendiente, 2026-12-08 · WSTG-ATHN-03, WSTG-IDNT-04 |
| T-INY-03 | `/login` y `/signup` aceptan JSON (`bodyParser.json()`) y `findOne({ userName })` no tipa la entrada: `{"$regex":"^a"}` enumera usuarios | `fix/autenticacion`: `userName` y `password` solo como string (400 si no) y mensaje único | V1.2.4 (L1), V2.2.1 (L1) | A05:2025 (CWE-943, por su padre CWE-74) | Pendiente, 2026-12-08 · PT-16 (WSTG-INPV-05) |
| T-AUT-03 | Contraseñas en texto plano en `users.password` | `fix/autenticacion`: bcrypt o argon2 en `user-dao.js` y en las semillas de `db-reset.js` | V11.4.2 (L2) | A04:2025 (CWE-916) · A06:2025 (CWE-256) | Pendiente, 2026-12-31 |
| T-SES-02 | Fijación de sesión: el login no llama a `req.session.regenerate()`, y `saveUninitialized: true` (que sigue después del #10) emite la sesión antes de autenticar | `fix/autenticacion`: `regenerate()` al autenticar y `saveUninitialized: false` | V7.2.4 (L1) | A07:2025 (CWE-384) | Pendiente, 2027-03-01 · WSTG-SESS-03 |
| T-DOS-03 | Agotamiento de memoria: cada petición sin cookie crea una sesión en MemoryStore. El #10 agregó `maxAge`, pero no cambió `saveUninitialized: true` ni el `store`. | `saveUninitialized: false` y un store con TTL. El modelo lo asignaba a `fix/cabeceras` y no entró en el #10. | V15.2.2 (L2) | — (CWE-400 no está en la lista 2025) | Pendiente, 2026-12-31 |
| T-DOS-04 | Un memo que no es string (`{"memo":{}}` o sin el campo) deja `/memos` en 500 para todos: marked 4.3.0 lanza "string expected" | `fix/validacion-tipos`: aceptar solo string con longitud máxima (400 si no) | V2.2.1 (L1), V16.5.3 (L2) | — | Pendiente, 2026-12-31 (las RoE del pentest prohíben ejecutarlo en vivo) |
| T-ERR-01 | `error.js` responde 500 y muestra el objeto de error en `error-template.html` (`{{error}}`). Por ejemplo, con un umbral no numérico en `/allocations` (`allocations-dao.js:65`). ZAP 90022 da `PASS` solo porque el campo ahora es `type=number`. | `fix/errores`: responder 400 con un mensaje genérico y un ID de correlación, y dejar el detalle solo en el log. Después, pasar 90022 a FAIL. | V16.5.1 (L2) | A10:2025 (CWE-209) | Pendiente, 2027-03-01 · WSTG-ERRH-01, WSTG-ERRH-02 |
| T-PII-01 | SSN, fecha de nacimiento y cuenta bancaria sin cifrar | `fix/cifrado-pii`: AES-256-GCM con la clave fuera del repo (el arreglo de upstream está roto) | V14.2.4 (L2), V11.3.2 (L1) | A06:2025 (CWE-311, CWE-312) | Riesgo aceptado con plan (EXC-PII-01 propuesto), 2027-01-31 |
| T-IAC-03 | MongoDB sin autenticación ni TLS: la app se conecta a `mongodb://mongo:27017/nodegoat` sin credenciales | `fix/cifrado-pii`: usuario de Mongo propio con `MONGO_INITDB_ROOT_*` y un secreto fuera del repo; TLS si se despliega | V13.2.1 (L2), V12.3.1 (L2) | A07:2025 (CWE-306) · A04:2025 (CWE-319) | Pendiente, 2027-01-31 · WSTG-CONF-01 |
| T-LOG-01 | No hay auditoría de cambios de perfil, contribuciones ni beneficios | `fix/auditoria`: logger estructurado (quién, qué, cuándo y desde dónde), sin PII | V16.2.1 (L2), V16.3.1 (L2) | A09:2025 (CWE-778) | Pendiente, 2026-12-31 |
| T-LOG-02 | Logs volátiles en el stdout de los contenedores | Si se despliega: un colector append-only fuera del host | V16.4.3 (L2) | A09:2025 (CWE-778) | Riesgo aceptado (EXC-LOG-01 propuesto), 2027-03-31 |
| T-TLS-01 | Credenciales, cookie y PII por HTTP sin TLS | En un despliegue real: TLS en el proxy, `COOKIE_SECURE=true` (ya soportado por #10) y HSTS (10035 ya está en FAIL) | V12.2.1 (L1) | A04:2025 (CWE-319) | Riesgo aceptado en local y en el CI efímero (EXC-DAST-07, 10011), 2027-03-31 · WSTG-CRYP-03, WSTG-CONF-07 |
| T-CSRF-01 | No hay token anti-CSRF | `SameSite=Lax` ya está en el #10. El token real (6 formularios POST y el login de ZAP) queda para después de la entrega. | V3.5.1 (L1), V3.3.2 (L2) | A01:2025 (CWE-352) | Riesgo aceptado EXC-DAST-04 (vence el 2027-03-31) · WSTG-SESS-05 |
| T-CI-02 | Un PR del mismo repo ejecuta su propio `devsecops.yml` en el runner de la Mac, con los secretos de DT y DefectDojo | `fix/ci-runner`: `environment` con revisor obligatorio para `publicar-plataformas`, o que solo corra en push a `main`; runner con un usuario de macOS dedicado | V13.3.2 (L2, R24), V13.2.3 (L2, compl.) | A08:2025 (CWE-829) | Abierta, 2027-03-01 (`politica-de-bloqueo.md`, sección 6) |

T-DOS-02 (ReDoS en `/profile`) aparece en el plan del modelo como `fix/redos`, pero ya lo corrige el #5 (sección 1) y lo verifica `10-inyeccion.sh`.

## 7. Evidencia por PR para el documento técnico

| Evidencia | Dónde se obtiene |
|---|---|
| Enlace al PR y su diff | `https://github.com/PabloP150/nodegoat-devsecops/pull/<n>` |
| Antes, en CI | Corrida `46676164505` del PR #2: job `sast` (Semgrep 23 ERROR / 7 WARNING, la fuente de esas cifras) y job `sca` (Grype). `gh run view 46676164505 -R PabloP150/nodegoat-devsecops --log` |
| Antes y después, en archivos | `security/evidencia/antes/` (escaneos locales de upstream `c5cb68a`), `security/evidencia/despues/` (artefactos de `46691199140`) y `security/sbom/`. Están en el commit local `3789148` de la rama `docs/seguridad`, **todavía sin subir ni PR**. Su `README.md` dice el origen, la fecha y el commit escaneado; falta la versión y el comando de cada herramienta. `despues/` va por subcarpeta (`secretos/`, `sast/`, `sca/`, `iac/` y `dast/`; el SBOM de la imagen, en `security/sbom/`) y le faltan los `zap-af-autenticado.*` redactados en `dast/`. El SBOM de la línea base es `security/evidencia/antes/sbom-antes.cdx.json` (`security/sbom/sbom-app-antes.cdx.json` es una copia idéntica que sobra). Falta también versionar en `antes/` el reporte de KICS sobre upstream (`kics-antes.json`, ya medido el 1-dic: 9 MEDIUM / 5 LOW). Aclaración: el `semgrep.json` de `antes/` (Semgrep 1.186.0, sin `.semgrep/reglas`) da 7 ERROR / 7 WARNING, no los 23/7 de CI. |
| Después: regla en 0 | La tabla "Evidencia" de cada PR y los artefactos `rep-sast`, `rep-sca`, `rep-iac` y `rep-dast` de `46691199140` |
| Después integrado: todo en verde | Corrida `46691199140` (PR #9, cabeza `e1f1449`): `gh pr checks 9 -R PabloP150/nodegoat-devsecops` |
| Regresión que impide que vuelva | Log del job `dast` de `46691199140`: `Regresiones: 34 pruebas, todas pasan` |
| Centralización (DefectDojo y Dependency-Track) | `publicar-plataformas` falló con exit 127 en todas las corridas (`politica-de-bloqueo.md`, sección 6). Plan de respaldo, para correr ya contra las instancias locales: `gh run download 46691199140 -R PabloP150/nodegoat-devsecops -n devsecops-reportes-acf1b99f27d70d3fcc77a4e260c633e2575576a9 -D <dir>` (el nombre lleva el SHA del merge de prueba del PR, no el de `e1f1449`) y luego `DT_URL=… DT_API_KEY=… DD_URL=… DD_API_KEY=… bash scripts/publicar.sh --dir <dir> --sufijo ' local'`. Hay que guardar capturas del engagement, de los findings, de las *Risk Acceptance* de las excepciones, del análisis `not_affected` de swig en DT y de la política de DT (`politica-de-bloqueo.md`, sección 2), y citarlas en el documento. Después de fusionar #2 y crear los secretos, el engagement `CI main` usa `close_old_findings=true` y pasa lo corregido a *Mitigated*. |
