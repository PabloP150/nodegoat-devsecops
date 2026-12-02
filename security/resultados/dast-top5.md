# Fase 6 – DAST: análisis de los 5 hallazgos más relevantes

**Alcance:** NodeGoat en un ambiente efímero (app + Mongo 8.0, `infra/docker-compose.yml`) con usuario y datos de prueba por corrida. ZAP 2.17.1 fijado por digest (`IMG_ZAP`). Las líneas de código son de `e1f1449`, salvo las marcadas como upstream (`c5cb68a`).

| Clave | Evidencia (ruta en el repositorio) | Qué es |
|---|---|---|
| **[A]** | `security/evidencia/antes/zap-baseline.json` y `zap.yaml` | Baseline local sobre upstream (2026-12-01 13:20 UTC), sin reglas, spider `maxDuration: 3` |
| **[B]** | `security/evidencia/despues/dast/report_json.json` (SHA-1 `f2f18d22…`, idéntico al artefacto) | Baseline del job `dast`, con `.zap/rules.tsv` |
| **[C]** | `security/evidencia/despues/dast/reportes/zap-af-autenticado.{json,html}` (SHA-1 del JSON `30a9c089…`, idéntico) | AF autenticado; el HTML conserva los FP |
| **[L]** | Log del job `dast` (id 142801134718); extracto en `security/evidencia/despues/dast/` | Gate del baseline, plan AF y regresiones |
| **[S]** | Semgrep del PR #2 (run 46676164505; [B] de `sast-top5.md`) | 23 ERROR / 7 WARNING; base de la correlación SAST + DAST |
| **[E]** | EPSS de FIRST (2026-12-01), CISA KEV `2026.11.30` y NVD | CVE de la regla 10003 |

**Origen.** [B], [C] y [L] salen de la corrida [46691199140](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140). El run es del PR #9 (`pull_request`) y escanea el merge ref `acf1b99`, que tiene el mismo árbol que `e1f1449` porque `c5cb68a` es su ancestro (de ahí la imagen `nodegoat:acf1b99…`). Sus artefactos (`retention-days: 7`) se borran el 2026-12-08 y el log también caduca, así que el link queda solo como origen. [A] y [B] están en la rama `docs/seguridad` (`3789148`), que aún no está en el remoto; [C] y el extracto de [L] faltan en ese commit (brecha 2).

## 1. Configuración del DAST

| Escaneo | Cuándo | Configuración y bloqueo | Resultado en `e1f1449` |
|---|---|---|---|
| Regresiones con curl | Cada corrida, antes de ZAP | `regresiones_dast.sh` + `regresiones.d/*.sh` (Anexo B); bloquea cualquier fallo | **34/34 pasan** [L] |
| Baseline (pasivo) | PR, push a `main` y cron nocturno | `action-baseline` v0.15.0 (por SHA), `.zap/rules.tsv`, `-I`; bloquean las reglas `FAIL` | 71 URL · `FAIL-NEW: 0 · WARN-NEW: 8 · IGNORE: 3 · PASS: 57` [L] |
| AF autenticado (punto extra) | Igual que el baseline | `.zap/plan.yaml` (Anexo A); bloquea desde Medium y ante errores del plan | Spider 42 URL; activo low de 4 reglas en 00:00:02; máximo Low; `exit 0` [L] |
| Full scan | — | `.zap/rules-full.tsv` (40012, 40014, 20019, 90019 en `FAIL`) | **No entregado.** Ningún workflow ni script de `e1f1449` lo usa; el cron corre el mismo baseline + AF, que no lo reemplaza (brecha 1). |
| API scan | — | **No aplica:** no hay OpenAPI, SOAP ni GraphQL; las 18 rutas de `app/routes/index.js` responden HTML, redirect o estáticos, sin `res.json(...)` | — |

**`.zap/rules.tsv`:** `FAIL` pasa de 2 a **9**. 10010 y 10035 ya estaban en FAIL en #2. Las otras 7 (10038, 10020, 10021, 10037, 10063, 10054 y 10028) pasaron de WARN a FAIL en `67ebcb9` (#10); la corrección de 10028 está en #6. Quedan 6 en `WARN` (90022, 10017, 10003, 10055, 10202, 90004) y 4 en `IGNORE` (10011, 10099, 10110, 10109).

> **Limitación: el AF no prueba que la sesión sea válida.** (1) El `requestor` no falla cerrado: en `RequestorJob.java`, un código distinto de 200 solo genera `progress.warn(...)`. (2) El test del spider (`urls.added >= 15`) tampoco: el baseline **sin sesión** de la misma corrida llegó a 71 URL [L], porque `/tutorial` es público (`politica-de-bloqueo.md` §11.1). (3) *Insights* de [C] reporta "ZAP errors logged: 1" y "ZAP warnings logged: 1", pero `zap.log` no se guardó, así que no se puede descartar que sean de autenticación. **Prueba de sesión:** [C] tiene alertas en `/dashboard`, `/memos`, `/profile` y `/allocations/4`, que sin sesión redirigen a `/login` [L]. **Corrección (§11.1):** test `stats` con `statistic: stats.auth.success`, `site: http://web:4000`, `operator: ">="`, `value: 1`, `onFail: error`, y `zap.log` como artefacto (montar `/root/.ZAP` o copiarlo al terminar).

## 2. Antes → después: baseline

| Regla | Alerta | ANTES [A] riesgo (confianza) × inst. | DESPUÉS [B] + gate [L] | Modo | Acción |
|---|---|---|---|---|---|
| **10028** | Off-site Redirect | **High** (Medium) ×1 | `PASS` | FAIL | #6 `fix/web` |
| **10038** · **10020** | CSP · Anti-clickjacking | Medium (High) ×5 · Medium (Medium) ×5 | `PASS` | FAIL | #10 `fix/cabeceras` |
| **10003** | Vulnerable JS Library | Medium (Medium) ×2 (jQuery 1.10.2, Bootstrap 3.0.0) | `WARN-NEW` ×1 (Bootstrap 3.4.1) | WARN | #11 + EXC-DAST-03 |
| 10055 | CSP: directivas | Medium (High) ×5 (10055-13) | `WARN-NEW` ×7: 10055-13 ×2 (404), 10055-6 ×5 | WARN | #10 + EXC-DAST-02 |
| **90022** | Application Error Disclosure | Low (Medium) ×1 | `PASS` **por cobertura** (H4) | WARN | #5 (parcial) |
| 10021 · 10037 · 10063 · 10054 | nosniff · X-Powered-By · Permissions-Policy · SameSite | Low ×5 · ×5 · ×5 · ×4 | `PASS` | FAIL | #10 |
| 90004 | CORP · COOP · COEP | Low ×5 · ×4 · ×4 | Solo COEP: `WARN-NEW` ×5 | WARN | #10; COEP desactivada por los iframes de YouTube (`server.js:101`) |
| 10017 | Cross-Domain JS (livereload) | Low ×5 | `PASS` | WARN | Entorno del pipeline (#2, `infra/docker-compose.yml` con `NODE_ENV=production`); `config/env/all.js` deja `environmentalScripts: []`. Debe pasar de WARN a FAIL (`politica-de-bloqueo.md` §11.3). |
| 10099 · 10110 | SQL en código · Dangerous JS | Medium ×2 · Low ×2 | `IGNORE` | IGNORE | FP de `/tutorial` (EXC-DAST-01 y -08) |
| 10096 | Timestamp Disclosure | — | Low (Low) ×1, `WARN-NEW` | sin regla | Sin acción: marca de tiempo en `/research` |
| **Total** | | **25 tipos:** 1 High / 5 Medium / 10 Low / 9 Info (91 inst.) | **14 tipos:** 0 High / 4 Medium / 3 Low / 7 Info (50 inst.); los 4 Medium en WARN o IGNORE | 2 → 9 FAIL | |

> **Comparabilidad.** [A] corrió en `development`: el compose de upstream deja `NODE_ENV` vacío, y `config/env/development.js` inyecta livereload, que es lo que ve 10017. [B] corrió en `production`, que `infra/docker-compose.yml` fija desde `d6d1cb2` (#2) sin cambios hasta `e1f1449`. El spider también difiere: [A] `maxDuration: 3`; [B] el valor por defecto de `zap-baseline.py`, porque `cmd_options` no fija `-m`. Por eso 91 → 50 no mide solo las correcciones; la comparación válida es regla por regla, con su causa.

## 3. Escaneo autenticado (AF)

Antes del #12 no había escaneo con sesión; según el cuerpo del #12, el AF bloqueaba por 10038, 10020 y 10003 (jQuery) hasta fusionar #10 y #11.

| Regla | Riesgo tras `alertFilter` [C] | Inst. | URL | Veredicto |
|---|---|---|---|---|
| 10055-13 No Fallback | Low (High) | 2 | `/robots.txt`, `/sitemap.xml` (404) | VP bajo: CSP del 404 de Express; el filtro de EXC-DAST-02 no tiene `url` y también la baja (§11.4) |
| 10055-6 style-src unsafe-inline | Low (High) | 2 | `/`, `/dashboard` | VP aceptado: EXC-DAST-02 |
| 10003 Vulnerable JS Library | Low (Medium) | 1 | `/vendor/bootstrap/bootstrap.js` | VP no alcanzable: EXC-DAST-03 |
| 10111 · 10027 · 10109 · 10112 | Info | 1 · 2 · 5 · 3 | Varias (ver [C]); 10109 en `/`, `/allocations/4`, `/dashboard`, `/memos` | Sin acción |
| **40014** XSS Persistent | **High → FP** | 1 | `GET /memos` (`memo`) | **FP verificado** (H5) |
| **40012** XSS Reflected | **High → FP** | 3 | `POST /memos` (`memo`), `POST /profile` (`firstName`, `lastName`) | **FP verificado** (H5) |

**Resumen del HTML:** High 0 · Medium 0 · Low 3 · Info 4 · FP 2; 28 endpoints (2xx 80 %, 3xx 4 %, 4xx 14 %).

## 4. Los 5 hallazgos

Árbol de la clase adaptado: un CVE en **KEV** se corrige de inmediato; un hallazgo **en SAST y DAST** con la misma ruta y el mismo CWE tiene **prioridad máxima** (clase 6); el resto, por riesgo × confianza y exposición. H3 y H5 cuentan como uno cada uno: H3 junta dos reglas con la misma causa (helmet ausente), y H5, dos reglas con el mismo payload y la misma causa del FP.

| # | Regla ZAP | Riesgo (conf.) | Top 10:2025 / CWE | ASVS 5.0 | Veredicto | Prioridad |
|---|---|---|---|---|---|---|
| H1 | 10028 Off-site Redirect | High (Medium) | A01 / CWE-601 | V3.7.2 | **VP** | **Máxima**: SAST + DAST, mismo CWE-601 y misma ruta `/learn` |
| H2 | 10003 Vulnerable JS Library | Medium (Medium) | A03 / CWE-1395 | V15.2.1 | **VP** | **Inmediata**: CVE-2020-11023 en KEV |
| H3 | 10038 CSP + 10020 Anti-clickjacking | Medium (High/Medium) | A02:2025 (por la descripción: cabeceras ausentes) · CWE-693/1021, que el mapeo oficial ubica en A06:2025 | V3.4.3, V3.4.6 | **VP** | Media: defensa en profundidad |
| H4 | 90022 Application Error Disclosure | Low (Medium) | A10 / CWE-550 (209) | V16.5.1 | **VP** | Media: divulgación y manejo de errores |
| H5 | 40012 / 40014 XSS (AF) | High (Medium) | A05 / CWE-79 | V1.2.1 | **FP** | Triage: bloqueaba el gate |

| # | Correlación SAST [S] | Reproducido | PR | Estado DESPUÉS |
|---|---|---|---|---|
| H1 | **Sí:** `ng-open-redirect` (ERROR) y `express-open-redirect` (WARNING), upstream `app/routes/index.js:72` | `20-web.sh` [L] | #6 | **Corregido**; regla en FAIL |
| H2 | No (librería vendorizada: solo DAST) | `40-librerias.sh` [L] | #11 | jQuery **corregido**; Bootstrap 3.4.1 aceptado (EXC-DAST-03) |
| H3 | No (configuración del servidor) | `30-cabeceras.sh` [L] | #10 | **Corregido**; residual 10055 |
| H4 | Parcial: `ng-mongo-where` (ERROR), upstream `allocations-dao.js:78`; misma ruta, otro CWE (943) | Pendiente (brecha 3) | #5 | **Parcial**: el 500 sigue |
| H5 | Regla ya corregida en #6: `ng-swig-autoescape-off` (ERROR, CWE-79), upstream `server.js:135` | Payloads reales [L]; `;alert(1);` pendiente (brecha 3) | #12 | FP: EXC-DAST-05/06 |

### H1 · 10028 Off-site Redirect: verdadero positivo

| Campo | Detalle |
|---|---|
| Evidencia [A] | `GET /learn?url=https://www.khanacademy.org/…`: "appeared to contain user input in the location header" |
| Causa | Upstream `index.js:72`: `res.redirect(req.query.url)` acepta cualquier dominio (phishing con el dominio de la app, T-RED-01). El SAST marca la misma línea [S]. |
| Remediación (#6) | Mapa fijo `RECURSOS_PERMITIDOS` (`index.js:68-75`); cualquier otro valor va a `/dashboard` |
| Después | Baseline `PASS`; 20019 en el AF sin alertas [C]; `?url=https://evil.example/phish` → `302 …/dashboard` [L] |

### H2 · 10003 Vulnerable JS Library: verdadero positivo

| Campo | Detalle |
|---|---|
| Evidencia [A] | `/vendor/jquery.min.js` (`jQuery v1.10.2`) y `/vendor/bootstrap/bootstrap.js` (`Bootstrap v3.0.0`, 7 CVE; EPSS máximo 0.164) |
| CVE de jQuery [E] | **CVE-2020-11023: en KEV (2025-01-23)**, EPSS 0.849, CVSS 6.1 · CVE-2019-11358: EPSS 0.868, CVSS 6.1 · CVE-2015-9251: EPSS 0.297, CVSS 6.1 · **CVE-2020-11022: EPSS 0.992 (percentil 99.9), CVSS 6.1, no está en KEV. Afecta a 1.10.2, pero ZAP 10003 (retire.js) no lo lista.** Refuerza que lo correcto era actualizar y muestra un límite del detector. |
| Causa | Vendorizadas en `app/assets/vendor/`, fuera de `package.json`: Syft, Grype y el gate KEV no las ven. **Solo las detecta ZAP 10003.** |
| Remediación (#11) | jQuery 3.7.1 y Bootstrap 3.4.1, con hash SRI en `VERSIONES.md` |
| Después | Queda Bootstrap 3.4.1: CVE-2024-6485 (EPSS 0.0049, CVSS 6.4) y CVE-2025-1647 (EPSS 0.0044, CVSS 5.6), ninguno en KEV [B, C, E]. No alcanzable (sin plugin *button*; popovers con texto fijo): EXC-DAST-03. |

### H3 · 10038 CSP y 10020 Anti-clickjacking: verdaderos positivos

| Campo | Detalle |
|---|---|
| Evidencia [A] | 5 instancias de cada una (`/`, `/login`, `/signup`, `/tutorial`, `/tutorial/a1`) |
| Causa | Upstream `server.js:10`: `// const helmet = require("helmet")`. Sin CSP, un XSS no tiene segunda barrera; la app se puede incrustar en un iframe ajeno. |
| Remediación (#10) | `helmet` 8 con CSP, `frameguard: deny`, `Referrer-Policy: no-referrer` (`server.js:103`), Permissions-Policy y `nosniff` |
| Cabecera real [L] | `default-src 'self';base-uri 'self';font-src 'self';form-action 'self';frame-ancestors 'none';img-src 'self' data:;object-src 'none';script-src 'self';script-src-attr 'none';style-src 'self' 'unsafe-inline';frame-src https://www.youtube.com` y `X-Frame-Options: DENY` |
| Después | `PASS` y FAIL [L]. Residual: 10055-6 (`style-src 'unsafe-inline'` por los `style=`, EXC-DAST-02) y 10055-13 en los 404. |
| Mapeo | A02:2025 por la descripción ("does not send security headers"); CWE-693 y CWE-1021 están en la lista oficial de A06:2025. Se elige A02 porque la causa es configuración ausente, no diseño. |

### H4 · 90022 Application Error Disclosure: verdadero positivo, corregido en parte

| Campo | Detalle |
|---|---|
| Evidencia [A] | `GET /allocations/4?threshold=ZAP` → `HTTP/1.1 500`; el reporte no guarda el cuerpo |
| Causa | Manejador global de errores (A10, CWE-550/209): `error.js` responde 500 y pinta `{{error}}` (`error-template.html:11`) ante **cualquier** error, incluido un resultado vacío. En upstream, `threshold=ZAP` arma un `$where` válido (`allocations-dao.js:78`: `this.stocks > 'ZAP'` da false); sin resultados, el DAO devuelve "No allocations found" y `error.js` responde 500. **No es evidencia de la NoSQLi**, que prueban el SAST (`ng-mongo-where` [S]) y `10-inyeccion.sh` [L], y que el #5 corrigió (sin `$where`, umbral `/^\d{1,2}$/`, `{ stocks: { $gt: n } }`). |
| Después | `PASS` **por cobertura**: con `type=number` (`allocations.html:21`), el spider ya no envía `threshold=ZAP`. Por código, el 500 sigue con un umbral inválido (`allocations-dao.js:64-65`) y con uno válido sin resultados, como `threshold=99` (`:72`; `db-reset.js:111` genera `stocks` de 1 a 40), vía `next(err)` (`allocations.js:22`). 90022 sigue en WARN (T-ERR-01). |
| Pendiente (`fix/errores`) | 400 genérico ante un umbral inválido; 200 con la lista vacía si no hay asignaciones; regresión de ambos códigos; luego 90022 a FAIL |

### H5 · 40012 / 40014 XSS con `;alert(1);`: falso positivo verificado

| Campo | Detalle |
|---|---|
| Instancias [C] | 40014 en `GET /memos`; 40012 en `POST /memos` (`memo`) y `POST /profile` (`firstName`, `lastName`). Attack y Evidence `;alert(1);` (`performScriptAttack`, `CrossSiteScriptingScanRule.java`; rama `"script"` de `PersistentXssScanRule.java`). |
| Dónde se refleja (código) | `/memos`: `marked` con `sanitize: true` (`memos.html:31`) → `<p>;alert(1);</p>`. `/profile`, ruta de error (`profile.js:60-71`): `firstNameSafeString` en `value=` (`profile.html:41`) y `href=` (`:78`), y `lastName` en `:45`; la barra (`layout.html:75`) solo muestra `lastName`, porque esa ruta no pasa `firstName`. En la ruta de éxito no existe `firstNameSafeString`, así que el reflejo queda en la barra y en `lastName`. Ninguno está en contexto JavaScript, y el payload no tiene `< > " '`, así que el autoescape (`server.js:171-173`) lo deja igual. *Sale del código y de un render local de las plantillas, no de una respuesta capturada (brecha 3).* |
| **Causa del FP** | ZAP envía `;alert(1);` sin comillas solo si su parser ubica el reflejo **dentro de `<script>`**. ZAP registra `MicrosoftConditionalCommentTagTypes` (`PassiveScanTaskHelper.java:70`), y las dos plantillas base tienen el shim de IE8 **sin `</script>`**: `app/views/layout.html:19` y `app/views/tutorial/layout.html:18` (visible en la evidencia de 10109 en `/tutorial`, `/tutorial/a2` y `/tutorial/a4` [B]). En el render de `/memos`, Jericho 3.4 (el de ZAP 2.17.1) con ese registro ubica el payload en un `<script>` que va del shim al `</script>` de jQuery; sin el registro, o con el shim cerrado, es `<p>`. Un navegador HTML5 lo trata como comentario. |
| Payloads reales | `50-xss-memos.sh` 4/4 (`<script>`, `onerror` y `javascript:` neutralizados) y `20-web.sh` 2/2 (`<script>xss()</script>` → `&lt;script&gt;…`) [L] |
| Acción | EXC-DAST-05/06 (vencen el 2027-03-31; **falta la aprobación**, brecha 6). El filtro exige `url` **y** `attack: ;alert(1);`. **Mejor corrección:** cerrar o eliminar el shim en las dos plantillas y retirar EXC-DAST-05/06. |
| **Falso negativo** | Como ZAP ve `<script>`, no prueba `javascript:` en `href`. Por código, `firstName=javascript:alert(1)` en la ruta de error llega intacto a `href` (`profile.html:78`, `@FIXME` de upstream). La CSP `script-src 'self'` bloquea la ejecución y requiere clic, pero incumple V1.2.2. Pendiente: solo `http(s)` o `encodeForURL`, con regresión. |

## Brechas abiertas de esta fase

1. **Full scan (entregable de la Fase 6), pendiente.** `cat .zap/rules.tsv .zap/rules-full.tsv > reportes/rules-full.tsv` y `zap-full-scan.py -t http://web:4000 -c rules-full.tsv -I -x report_full.xml -r report_full.html -J report_full.json` contra el compose de `infra/` (`README.md`). Redactar con `scripts/redactar_zap.sh`, guardar en `security/evidencia/despues/dast/` y poner en §1 la URL, las alertas por riesgo y el FAIL de las 4 activas. Lo nuevo Medium o mayor se evalúa para el top 5.
2. **Evidencia, antes del 2026-12-08:** subir y fusionar `docs/seguridad`; copiar [C] y el extracto de [L] a `security/evidencia/despues/dast/`.
3. **Reproducciones con `curl -i`** en `security/evidencia/despues/dast/repro/`: `GET /memos` tras `POST memo=;alert(1);`, `POST /profile` por la ruta de éxito y por la de error, y los 500 de H4 (`threshold=ZAP` y `=99`). Correr `Ctx`/`Ctx2` sobre ellas y citarlas en H5 como "Respuesta HTTP capturada".
4. **AF sin usuario admin:** `/benefits` sin escaneo activo; la clase 6 pide un usuario por rol.
5. **Falso negativo de 10202 en CSRF (T-CSRF-01):** `PASS` en [B] y [C] con `csurf` comentado y `_csrf` vacío (§11.6); lo cubren EXC-DAST-04 y WSTG-SESS-05 del plan de pentest.
6. **Aprobación de EXC-DAST-05/06:** dicen "Aprobó: Sirk02", pero el issue #1 tiene 0 comentarios (§11.5).
7. **Sesión del AF:** test `stats.auth.success` y `zap.log` como artefacto (§1).
8. **Pendientes de corrección:** 10017 a FAIL; `fix/errores` y 90022 a FAIL (H4); shim y regresión de `href="javascript:…"` (H5); total mínimo de regresiones (§11.9).
9. **Artefacto `zap-baseline` sin redactar** (Anexo A): aceptarlo o borrarlo en un paso posterior.

---

## Anexo A. `.zap/plan.yaml`

| Elemento | Valor | Para qué |
|---|---|---|
| Contexto | `http://web:4000.*`; excluye `/logout`, `/signup` y `/research` | No cerrar la sesión, no crear sesiones ni disparar SSRF desde el runner |
| Login | `method: form`, `loginRequestUrl: /login`, `userName={%username%}&password={%password%}&_csrf=`; usuario `usuario-ci` de `scripts/crear_usuario_zap.sh` | Usuario y contraseña efímeros (`openssl rand`); la contraseña está enmascarada y el usuario es público, porque no es secreto (`ZAP_AUTH_USER: zapb40db450` en [L]) |
| Verificación | `poll` a `/dashboard` cada 60 peticiones; `loggedInRegex: href="/logout"`, `loggedOutRegex: Redirecting to /login` | Detectar la pérdida de sesión y reautenticarse |
| `requestor` | `GET /dashboard`, `responseCode: 200` | Comprobar la sesión; no falla cerrado (§1) |
| `spider` | `maxDuration: 2`; test `automation.spider.urls.added >= 15`, `onFail: error` | Cobertura mínima (42 URL [L]); no prueba la sesión |
| `activeScan` | `defaultThreshold: off`, `defaultStrength: low`; 90019, 40012, 40014 y 20019 en `medium`; máximo 6 min | Activo limitado a eval, XSS y redirect (00:00:02 [L]) |
| `alertFilter` | EXC-DAST-01 (10099 → FP en `/tutorial`) · -02 (10055 → Low) · -03 (10003 `bootstrap.js` → Low) · -05 (40012 → FP con `url: .*/(memos\|profile).*` **y** `attack: ;alert(1);`) · -06 (40014, `/memos` y el mismo `attack`) | Excepciones del issue #1, vencen el 2027-03-31 |
| `exitStatus` | `errorLevel: Medium` → `exit 1`; `warnLevel: Low` → `exit 0` | Bloquea desde Medium |
| Reportes | XML (DefectDojo), JSON y HTML | `redactar_zap.sh` ("Reportes redactados: 7" [L]) aplica a `rep-dast` y al AF. El artefacto propio de action-baseline (`zap-baseline`) se publica en el paso del baseline, antes de redactar ("Artifact zap-baseline.zip successfully finalized" [L]), y conserva `password=Admin_123` (texto del tutorial, no credencial de la corrida); [B] tiene `[REDACTADO]`. |

## Anexo B. Regresiones con curl (34)

| Archivo | PR | Pruebas | Qué demuestra | Hallazgo |
|---|---|---|---|---|
| `regresiones_dast.sh` (núcleo) | #2 | 9 | 7 rutas privadas sin sesión → `302 /login`; clave incorrecta → 200; usuario de la corrida → `302 /dashboard` | Sesión del AF |
| `10-inyeccion.sh` | #5 | 3 | SSJS en `/contributions`; `$where` rechazado; ReDoS en `bankRouting` < 5 s | NoSQLi (H4) |
| `20-web.sh` | #6 | 6 | Open redirect (2); SSRF en `/research` (2); XSS en `/profile` codificado (2) | H1, H5 |
| `30-cabeceras.sh` | #10 | 6 | CSP `script-src 'self'`; `X-Frame-Options: DENY`; `nosniff`; sin `X-Powered-By`; Permissions-Policy; cookie HttpOnly + SameSite=Lax | H3 |
| `40-librerias.sh` | #11 | 2 | Se sirven jQuery 3.7.1 y Bootstrap 3.4.1 | H2 |
| `50-xss-memos.sh` | #12 | 4 | Memo codificado; `<script>` y `onerror` codificados; `javascript:` eliminado | H5 |
| `60-control-acceso.sh` | #13 | 4 | `/benefits` → 403 sin rol admin (GET y POST); IDOR en `/allocations/1`; admin → 200 | — |
| **Total** | | **34** | `Regresiones: 34 pruebas, todas pasan` [L] (detalle del gate en `politica-de-bloqueo.md` §2, gate 19) | |
