# Requisitos de seguridad: OWASP ASVS 5.0.0 (Fase 1)

| Campo | Valor |
|---|---|
| Versión | **OWASP ASVS 5.0.0**, única versión del documento. La clase 1 usó la 4.0.3; la numeración cambia y aquí no se mezclan. |
| Nivel objetivo | **L2**: la app maneja SSN, fecha de nacimiento y cuentas bancarias (ver [`clasificacion-datos.md`](clasificacion-datos.md#4-nivel-asvs-objetivo)) |
| Corte | `e1f1449`, cabeza de `ci/prueba-integracion` (PR #9, ensayo que no se fusiona): integra el pipeline (#2) y los PR #3 a #8 y #10 a #14. Evidencia "después": corrida `46691199140` sobre ese SHA (secretos, sast, sca, pruebas, build, iac, dast y gate-final en success). Amenazas del catálogo `T-<CAT>-NN` y elementos de [`dfd.md`](dfd.md). |
| Alcance de "Cumple" | Todos los PR siguen **abiertos**. "Cumple" vale para `e1f1449`; en `main` vale solo después del merge, que espera el OK del estudiante. |
| Fecha | 1-dic-2026 |

## 1. Cómo se verificaron los identificadores

| Dato | Fuente oficial consultada (1-dic-2026) | Método |
|---|---|---|
| ID, texto y nivel ASVS | `OWASP/ASVS`, rama `master`, `5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` (sha256 `98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680`) | Cada `req_id` de las tablas se buscó en el CSV y se copió la columna `L`. No hay ningún ID citado de memoria. |
| CWE | `5.0/mappings/v5.0.be_cwe_mapping.json` + `mapping_v5.0.be_to_v5.0.0.yml`. Si no hay entrada, se usa el CWE del requisito 4.0.3 equivalente (`mapping_v5.0.0_to_v4.0.3.yml` + CSV 4.0.3). | Entre paréntesis va el CWE más específico que reportan las herramientas (p. ej. 79 para XSS). Si ninguno de los dos mapeos da un CWE, se marca **"criterio propio"**. |
| Top 10:2025 | Listas de CWE de cada categoría en `owasp.org/Top10/2025/A0x_2025-*` | Se asigna la categoría cuya lista oficial contiene el CWE. "n/a" = el CWE no aparece en ninguna lista. |
| WSTG | `OWASP/wstg`, tag `v4.2`, `document/4-Web_Application_Security_Testing` | ID leído de la tabla `ID` de cada archivo. NoSQL no tiene ID propio: es la sección 4.7.5.6 de WSTG-INPV-05. |
| Reglas de las herramientas | `.semgrep/reglas/*.yml`, `.zap/rules.tsv`, `.zap/rules-full.tsv`, `.zap/plan.yaml`, `scripts/regresiones_dast.sh`, `scripts/regresiones.d/*.sh` y `.github/workflows/devsecops.yml` de `e1f1449` | Las regresiones se citan con su nombre exacto en el script: son 34 (9 en `regresiones_dast.sh` y 25 en los 6 archivos de `regresiones.d/`). Las reglas ZAP activas (90019, 40012, 40014, 20019) corren como gate en el AF autenticado desde el PR #12. |
| Resultados "después" | Artefactos `rep-*` de la corrida `46691199140` | Semgrep 0 ERROR (4 WARNING); Grype app 0; Trivy imagen 0 HIGH/CRITICAL; Grype imagen 0 C/H con fix; ZAP baseline 0 FAIL; AF solo Low/Info y 2 falsos positivos marcados. |
| IDs de hallazgos de la línea base | `security/evidencia/antes/` (reportes reales de upstream): ZAP 10003, 10028, 10054, 10017 y 90022; Grype 14 C / 59 H; hadolint DL3066; Checkov `CKV_DOCKER_2`; Semgrep `code-string-concat` y `express-cookie-session-*` | **Pendiente:** la carpeta está en el commit local `3789148` de la rama `docs/seguridad`, sin subir (no está en `e1f1449` ni en ninguna rama remota). `gitleaks.json` ya viene con `--redact` y los reportes ZAP solo contienen el nombre de la cookie, sin valores. |
| Estado de GitHub (aprobaciones, secretos, Dependabot, runner) | API de GitHub (`/collaborators`, `/invitations`, `/issues/1`, `/pulls/*/reviews`, `gh secret list`, `/vulnerability-alerts`, `/actions/runners`), 1-dic-2026 | Se cita la fecha de la consulta. |

En **Nivel**, ASVS 5.0 da un nivel mínimo por requisito: un requisito L1 aplica también en L2 y L3.

## 2. Tabla de requisitos

**Estado:**
- **Cumple:** con el PR que lo implementa (en `e1f1449`).
- **Parcial:** se indica qué falta.
- **Pendiente:** con el PR previsto o "backlog".
- **Pendiente de aceptación:** la excepción está propuesta o en la tabla del issue #1, pero falta el comentario "Aprobado" de Sirk02 en ese issue.
- **Riesgo aceptado:** con la excepción aprobada y su vencimiento. Al 1-dic-2026 no hay ninguno: el issue #1 no tiene el "Aprobado" y la invitación de Sirk02 como colaborador sigue pendiente.

| # | ID ASVS | Requisito (verifique que…) | Nivel | CWE | Top10:2025 | Amenazas | Control que lo verifica | Estado |
|---|---|---|---|---|---|---|---|---|
| R01 | V6.3.1 | …existen controles contra credential stuffing y fuerza bruta, configurados como dice la documentación de seguridad. | L1 | 307 | A07 | T-AUT-01 | Revisión manual de `session.js` (no hay rate limit ni bloqueo). Regresión curl propuesta: N logins fallidos deben dar 429 o bloqueo. Pentest WSTG-ATHN-03. | Pendiente (backlog) |
| R02 | V6.2.1 | …las contraseñas que fija el usuario tienen al menos 8 caracteres (se recomiendan 15). | L1 | 521 | A07 | T-AUT-01 | Revisión manual de `validateSignup` (`PASS_RE = /^.{1,20}$/`). Pentest WSTG-ATHN-07. | Pendiente (backlog) |
| R03 | V11.4.2 | …las contraseñas se guardan con una función de derivación de claves aprobada y costosa (bcrypt, scrypt, argon2, PBKDF2), con parámetros vigentes. | L2 | 916 | A04 | T-AUT-03 | Revisión manual de `user-dao.js` (`comparePassword` usa `===`; `bcrypt-nodejs` se importa y no se usa) y de `db-reset.js`. Pentest de caja gris: leer `users`. | Pendiente (backlog) |
| R04 | V7.2.4 | …se genera un token de sesión nuevo al autenticarse (también al reautenticarse) y se termina el anterior. | L1 | 384 | A07 | T-SES-01, T-SES-02* | Regresión curl propuesta: `sessionId` antes del login ≠ después. Pentest WSTG-SESS-03. | Pendiente (backlog): `handleLoginRequest` no llama a `req.session.regenerate` (`handleSignup` sí) |
| R05 | V7.3.1 | …hay un tiempo de inactividad tras el cual se exige reautenticación, según el análisis de riesgo. | L2 | 613 | A07 | T-SES-01, T-DOS-03* | Revisión de `server.js`: `cookie.maxAge` de 30 min. Semgrep `express-cookie-session-no-expires` sigue en WARNING porque busca `expires`, no `maxAge` (informativo). Pentest WSTG-SESS-07. | Cumple con PR #10. T-DOS-03* sigue aparte (R28). |
| R06 | V3.3.2 | …el atributo SameSite de cada cookie se fija según su propósito, para limitar el redress de interfaz y el CSRF. | L2 | 1275 | A01 | T-SES-01, T-CSRF-01 | ZAP 10054 en FAIL (PR #10). Regresión "cookie de sesion HttpOnly + SameSite y nombre generico". | Cumple con PR #10 (`sameSite: "lax"`) |
| R07 | V3.3.4 | …las cookies que no deben leer los scripts (el token de sesión) llevan HttpOnly y su valor solo llega al cliente por `Set-Cookie`. | L2 | 1004 | A02 | T-SES-01, T-XSS-01 | ZAP 10010 en FAIL (desde PR #2). La misma regresión de R06. | Cumple (`httpOnly: true` explícito desde PR #10) |
| R08 | V8.2.1 | …el acceso a nivel de función está restringido a consumidores con permisos explícitos. | L1 | 285 | A01 | T-AUT-02, T-ACL-01 | Gate `dast`: las 7 regresiones "anonimo $ruta redirige a /login" y `60-control-acceso.sh` (usuario sin rol: 403 en `GET` y `POST /benefits`; "admin accede a /benefits": 200). Pentest WSTG-ATHZ-02 y WSTG-ATHZ-03. | Cumple con PR #2 (`isLoggedIn`) y PR #13 (`isAdmin` → 403) |
| R09 | V8.2.2 | …el acceso a datos concretos está restringido a consumidores con permiso explícito sobre esos datos (IDOR/BOLA). | L1 | 639 | A01 | T-IDOR-01 | Regresión "IDOR: /allocations/1 no muestra las asignaciones del admin". Pentest WSTG-ATHZ-04. Ni SAST ni ZAP lo detectan. | Cumple con PR #13 (`req.session.userId`; el parámetro de la URL se ignora) |
| R10 | V3.5.1 | …si no se depende del preflight de CORS, las peticiones a funciones sensibles se validan como originadas en la propia aplicación (token anti-CSRF o cabecera no *safelisted*). | L1 | 352 | A01 | T-CSRF-01 | Revisión manual: `csurf` está comentado en `server.js` y nadie valida `_csrf`. Pentest WSTG-SESS-05. **ZAP 10202 no aplica:** los formularios llevan `<input type="hidden" name="_csrf" value="{{csrftoken}}">` vacío y ZAP lo toma como token (falso negativo justo en `/profile`, donde se cambia la cuenta bancaria). Prueba de la corrección futura: `POST /profile` con un `Origin` externo y sin token → 403. | Pendiente de aceptación: EXC-DAST-04 en la tabla del issue #1 (vence 2027-03-31), sin el "Aprobado" de Sirk02. Mitigación parcial: `SameSite=Lax` (PR #10). |
| R11 | V2.2.1 | …la entrada se valida de forma positiva (lista blanca de valores, patrones y rangos) según las reglas del negocio; en L2, toda la entrada. | L1 | 20 | A05 | T-INY-01, T-INY-02, T-SSRF-01, T-DOS-01, T-DOS-02*, T-DOS-04 | Regresiones de `10-inyeccion.sh` (3) y las 2 de SSRF de `20-web.sh`. | Parcial: cumple con PR #5 (contribuciones `^\d{1,2}$`, umbral 0–99, `bankRouting` `^[0-9]{1,17}#$`) y PR #6 (símbolo). Falta: longitudes de perfil y memos, el tipo de `memo` (T-DOS-04) y el de `userName` en login y registro (T-INY-03*). |
| R12 | V1.3.2 | …la aplicación evita `eval()` y la ejecución dinámica de código; si no hay alternativa, sanitiza la entrada antes de ejecutarla. | L1 | 95 | A05 | T-INY-01 | Semgrep `ng-eval-entrada-usuario` (propia) + `code-string-concat` (ERROR, gate `sast`). Regresión "SSJS en /contributions no se ejecuta". ZAP 90019 en el AF autenticado (gate desde PR #12). | Cumple con PR #5 |
| R13 | V1.2.4 | …las consultas a la base de datos (SQL, HQL, **NoSQL**, Cypher) son parametrizadas o están protegidas de otro modo contra inyección. | L1 | 89 (943) | A05 | T-INY-02, T-INY-03*, T-DOS-01 | Semgrep `ng-mongo-where` (propia, gate; demo `demo/gate-sast` preparada). Regresión "NoSQL $where en /allocations se rechaza". Pentest WSTG-INPV-05 (§4.7.5.6). Regresión propuesta: `POST /login` con JSON `{"userName":{"$regex":"^adm"},"password":"x"}` debe responder como con un usuario inexistente (o 400). | Parcial: `$where` eliminado con PR #5. Falta la inyección de operadores: `bodyParser.json()` deja pasar objetos y `req.body.userName` llega sin convertir a `findOne({userName})` en `/login` y `/signup` (enumeración con `$regex`; sin bypass, porque `comparePassword` usa `===`). Corrección: `String(userName)` o rechazar lo que no sea string. |
| R14 | V1.2.1 | …la codificación de salida es la adecuada al contexto (elementos y atributos HTML, comentarios, CSS, cabeceras), para no alterar la estructura del documento. | L1 | 116 (79) | A05 | T-XSS-01 | Semgrep `ng-swig-autoescape-off` (propia, gate). Regresiones "XSS: /profile muestra la entrada codificada" y "XSS: /profile no contiene el script sin codificar" (fallan cerrado). ZAP 40012 y 40014 en el AF (gate desde PR #12; EXC-DAST-05/06 son falsos positivos verificados, respaldados por `50-xss-memos.sh`). Pentest WSTG-INPV-01 y WSTG-INPV-02. | Cumple con PR #6 (autoescape; `/research` responde `text/plain`). Defensa en profundidad: CSP `script-src 'self'` y `nosniff` (PR #10). |
| R15 | V1.2.2 | …al construir URLs, los datos no confiables se codifican según su contexto y solo se permiten protocolos seguros (no `javascript:` ni `data:`). | L1 | 116 | A05 | T-XSS-01 | Revisión manual de `profile.html` (`<a href="{{firstNameSafeString}}">`) y `profile.js` (`encodeForHTML` en contexto URL). Pentest WSTG-INPV-01. | Pendiente (backlog). La CSP de PR #10 (sin `unsafe-inline` en scripts) impide ejecutar un `javascript:` en ese enlace. |
| R16 | V1.3.5 | …se sanitiza o deshabilita el contenido de plantillas o scripts que aporta el usuario (Markdown, CSS, XSL, BBCode). | L2 | 94 | A05 | T-XSS-01 | Revisión manual de `memos.html` (`marked(doc.memo)\|safe`, `sanitize: true`). ZAP 40014 sobre `/memos` en el AF (PR #12). `50-xss-memos.sh`: 4 regresiones (`<script>`, `onerror` y `javascript:`). | Parcial: cumple con PR #6 y #7 gracias a `sanitize`, que en marked 4.3.0 está deprecado. Falta un sanitizador mantenido (p. ej. DOMPurify). |
| R17 | V3.7.2 | …la aplicación solo redirige automáticamente a otro dominio que no controla si el destino está en una lista blanca. | L2 | 601 | A01 | T-RED-01 | Semgrep `ng-open-redirect` (propia, gate). Regresiones "open redirect /learn?url= externo vuelve al dashboard" y "/learn?recurso=ira usa la lista blanca". ZAP 10028 en FAIL (PR #10) y 20019 en el AF (PR #12). Pentest WSTG-CLNT-04. | Cumple con PR #6 |
| R18 | V1.3.6 | …se previene el SSRF validando los datos no confiables contra una lista blanca de protocolos, dominios, rutas y puertos antes de llamar a otro servicio. | L2 | 918 | A01 | T-SSRF-01 | Semgrep `ng-ssrf-url-usuario` (propia, gate). Regresiones "SSRF: simbolo invalido en /research se rechaza (sin peticion saliente)" y "SSRF: /research ignora url=". Pentest WSTG-INPV-19. (El AF excluye `/research` a propósito.) | Cumple con PR #6 (base fija, `encodeURIComponent`, timeouts de 5 s) |
| R19 | V3.4.3 | …las respuestas llevan Content-Security-Policy con al menos `object-src 'none'` y `base-uri 'none'`, y una lista blanca, nonces o hashes. | L2 | 1021 (693) | A06 | T-XSS-01 | ZAP 10038 en FAIL (PR #10). Regresión "CSP presente y sin unsafe-inline en scripts". ZAP 10055 (`style-src 'unsafe-inline'`): WARN en el baseline y Low en el AF por EXC-DAST-02. | Parcial con PR #10: `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`. Falta `base-uri 'none'` (hoy `'self'`); `style-src 'unsafe-inline'` queda como EXC-DAST-02 (aprobación pendiente). |
| R20 | V3.4.4 | …todas las respuestas llevan `X-Content-Type-Options: nosniff`. | L2 | 116 | A05 | T-XSS-01 | ZAP 10021 en FAIL (PR #10). Regresión "X-Content-Type-Options nosniff". | Cumple con PR #10 |
| R21 | V3.4.6 | …cada respuesta usa la directiva CSP `frame-ancestors`, para que por defecto la app no se pueda incrustar. | L2 | 1021 | A06 | T-CSRF-01 (clickjacking; T-UI-01 es solo una propuesta de `dfd.md` §8.3, fuera de las 30 amenazas del modelo) | ZAP 10020 en FAIL (PR #10). Regresión "anti-clickjacking (frame-ancestors / X-Frame-Options)". Pentest WSTG-CLNT-09. | Cumple con PR #10 (`frame-ancestors 'none'` y `X-Frame-Options: DENY`) |
| R22 | V13.3.1 | …los secretos del backend se gestionan con una solución de secretos y no están en el código fuente ni en los artefactos de build. | L2 | 798 | A07 | T-SEC-01 | gitleaks (gate `secretos`; historial con EXC-SEC-01..03) y hook `gitleaks-docker` de pre-commit (PR #14). Semgrep `ng-secreto-en-config` (propia) + `p/secrets` (gate). `${SESSION_SECRET:?}` en compose y fail closed en `server.js`. `.dockerignore`. Demo `demo/gate-secretos` preparada (commit con `--no-verify`). | Parcial: con PR #4 los secretos salieron del código y de la imagen. Falta la solución de gestión de secretos: hoy hay variables de entorno y generación por corrida, sin bóveda, y GitHub Secrets sigue vacío (`DT_*` y `DD_*` no se han creado). |
| R23 | V16.2.5 | …los datos sensibles se registran según su nivel de protección: credenciales nunca, tokens solo enmascarados. | L2 | 532 | A09 | T-SEC-01, T-AUT-03 | `config/config.js` redacta `cookieSecret` y `cryptoKey` (PR #4). Gate `dast` "secretos fuera de los logs" (PR #2): falla si `SESSION_SECRET` o un `cookieSecret` sin redactar aparecen en los logs de `web` o `seed`. `redactar_zap.sh` y `::add-mask::`. | Parcial: falta `db-reset.js`, que imprime los usuarios semilla con su contraseña (líneas 96-97); el gate no busca esas contraseñas. |
| R24 | V13.3.2 | …el acceso a los secretos sigue el principio de mínimo privilegio. | L2 | 320 | A04 | T-CI-01, T-CI-02*, T-SEC-01 | Checkov `CKV2_GHA_1` (gate `iac`). Revisión manual del workflow: `permissions: contents: read` por defecto; `DT_*` y `DD_*` solo en `publicar-plataformas`. | Parcial (T-CI-02): en un `pull_request` del mismo repositorio, la definición de `publicar-plataformas` viene del PR y recibiría `DT_API_KEY` y `DD_API_KEY`. Mitigación: environment con revisores requeridos, o ejecutar el job solo en `push` a `main` o vía `workflow_run`. |
| R25 | V15.2.1 | …la aplicación solo contiene componentes que no superaron los plazos documentados de actualización y remediación. | L1 | 1104 (1026) | A03 | T-SCA-01, T-DOS-01, T-IAC-02 | Gate `sca`: Syft + Grype `--fail-on high --only-fixed --vex` y `kev_gate.sh`. Gate `iac`: Trivy imagen HIGH/CRITICAL, Grype imagen como segundo escáner (PR #8) y KEV sobre la imagen de la app y la de mongo (PR #2). ZAP 10003 para lo vendorizado. Demo `demo/gate-sca` preparada: jQuery 3.4.1 por npm pasa Grype (CVE-2020-11023 es Medium) y lo bloquea el gate KEV. Plazos (V15.1.1) en `politica-de-bloqueo.md`. | Parcial: PR #7 (npm: 14 C / 59 H → 0; swig con VEX), PR #8 (base, OpenSSL y zlib; mongo 4.4.29 → 8.0.38) y PR #11 (jQuery 3.7.1 corrige CVE-2020-11023, que está en CISA KEV; Bootstrap 3.4.1). Falta: (a) Bootstrap 3 es EOL (EXC-DAST-03, aprobación pendiente); (b) swig, bcrypt-nodejs y node-esapi están abandonados; (c) mongo 8.0.38 tiene 3 High con fix (js-yaml 3.13.1 en `/opt/js-yaml`) y sobre esa imagen solo bloquea KEV; (d) `.github/dependabot.yml` está en el PR #14, sin fusionar, y las alertas y security updates seguían desactivadas; (e) Dependency-Track no recibe nada (R22). |
| R26 | V15.1.2 | …se mantiene un inventario (SBOM) de todas las bibliotecas de terceros en uso, y vienen de repositorios confiables y mantenidos. | L2 | 829 | A08 | T-SCA-01, T-CI-01 | SBOM CycloneDX 1.6 de la app (job `sca`) y de la imagen (job `build`) en cada corrida. `app/assets/vendor/VERSIONES.md` (PR #11) registra jQuery y Bootstrap con su hash SRI. | Parcial: el SBOM de Syft (`--select-catalogers javascript`) no incluye lo vendorizado: jQuery 3.7.1, Bootstrap 3.4.1, bootstrap-tour 0.8.0, Morris 0.4.3, Raphaël 2.1.0, html5shiv 3.6.2 y Font Awesome 4.0.1 ([`arquitectura.md` §2.1.1](arquitectura.md#211-librerías-vendorizadas-fuera-del-sbom)). Falta agregarlos como componentes CycloneDX con purl (`pkg:npm/jquery@3.7.1`, etc.) y `cyclonedx merge`, o escanear `app/assets` con retire.js. |
| R27 | V15.2.3 | …producción solo incluye la funcionalidad necesaria, sin código de prueba, ejemplos ni herramientas de desarrollo. | L2 | 1002 (ref. 4.0.3) | n/a | T-IAC-02 | hadolint, Checkov, KICS y Trivy imagen (gate `iac`). Dockerfile sin npm, npx ni yarn. `--omit=dev`. `.dockerignore`. `NODE_ENV=production` (sin livereload; ZAP 10017). | Parcial: PR #7 y #8 quitan herramientas de desarrollo. Falta: la imagen copia `app/` completo, incluido `app/views/tutorial` (origen de las IGNORE 10099 y 10110), y `artifacts/db-reset.js` (borra todas las colecciones y crea `admin`/`Admin_123`); lleva `bcrypt-nodejs` sin uso y `node-esapi` con un uso residual. Plan: documentar el tutorial como decisión aceptada o excluirlo; `db-reset.js` en un target o imagen de seed aparte; quitar `bcrypt-nodejs`. |
| R28 | V15.2.2 | …hay defensas contra la pérdida de disponibilidad por funciones costosas en tiempo o recursos. | L2 | 400 (criterio propio: V15.2.2 es nuevo en 5.0, sin equivalente 4.0.3 ni entrada en el mapeo CWE) | n/a | T-DOS-01, T-IAC-01, T-DOS-02*, T-DOS-03*, T-DOS-04 | KICS sobre compose (gate `iac`). Regresiones "NoSQL $where en /allocations se rechaza" y "ReDoS: bankRouting malicioso responde en < 5 s". Grype (ReDoS de marked 0.3.5). | Parcial: cumple con PR #5 (ReDoS y `$where`), #6 (timeouts de needle de 5 s), #7 y #8. Faltan T-DOS-03* (PR #10 agrega `maxAge`, pero mantiene `saveUninitialized: true` y MemoryStore), T-DOS-04 (un memo que no es string deja `/memos` en 500) y los límites de `seed` (el `kics-scan ignore-block` los oculta). |
| R29 | V16.5.1 | …ante un error inesperado o sensible se devuelve un mensaje genérico, sin stack traces, consultas, llaves ni tokens. | L2 | 210 | A10 (por CWE-209) | T-ERR-01* | ZAP 90022 Application Error Disclosure (WARN). Pentest WSTG-ERRH-01 y WSTG-ERRH-02. | Pendiente (backlog): `error-template.html` muestra `{{error}}` |
| R30 | V16.3.1 | …se registran todas las operaciones de autenticación, exitosas y fallidas. | L2 | 778 | A09 | T-LOG-01, T-AUT-01 | Revisión manual de `session.js`: solo se registra el usuario inexistente | Pendiente (backlog) |
| R31 | V16.2.1 | …cada entrada de log incluye los metadatos necesarios (cuándo, dónde, quién, qué) para investigar. | L2 | 778 | A09 | T-LOG-01 | Revisión manual: `console.log("Updated user profile")` y similares no llevan usuario, IP ni hora | Pendiente (backlog) |
| R32 | V16.4.1 | …todos los componentes de logging codifican los datos para impedir la inyección en logs. | L2 | 117 | A09 | T-LOG-01 | Revisión manual: `userName` se registra sin codificar en `session.js` (CRLF) | Pendiente (backlog) |
| R33 | V14.2.4 | …los controles sobre datos sensibles (cifrado, integridad, retención, logging, privacidad) están implementados como define su nivel de protección. | L2 | 311 (criterio propio: V14.2.4 viene de 4.0.3-1.8.2, que no tiene CWE) | A06 (por CWE-311) | T-PII-01 | Revisión manual de `profile-dao.js` (SSN, DOB y cuenta en claro). Pentest de caja gris. | Pendiente de aceptación: propuesta EXC-PII-01 (vence 2027-01-31), sin fila en el issue #1 ni "Aprobado". Plan: AES-256-GCM (V11.3.2). |
| R34 | V12.2.1 | …toda conexión entre un cliente y un servicio HTTP expuesto usa TLS, sin caer a texto plano. | L1 | 319 | A04 | T-TLS-01* | ZAP 10035 (FAIL; se activa con HTTPS) y 10011 (IGNORE). `COOKIE_SECURE=true` activa `Secure` detrás de TLS (PR #10). Pentest WSTG-CRYP-03. | Pendiente de aceptación: solo 127.0.0.1 y CI efímero. La IGNORE 10011 dice "Aprobó: Sirk02, issue #1", pero el issue no tiene esa fila (propuesta EXC-DAST-07) ni el "Aprobado". Vencimiento propuesto: 2027-03-31. |
| R35 | V14.1.1 | …todos los datos sensibles que crea y procesa la aplicación están identificados y clasificados en niveles de protección. | L2 | 213 | n/a | T-PII-01 | Revisión de diseño: [`clasificacion-datos.md`](clasificacion-datos.md) | Cumple (Fase 1) |

\* Amenaza adicional al catálogo base, descrita en [`dfd.md` §8](dfd.md#8-amenazas-propuestas-fuera-del-catálogo-base). T-INY-03 y T-DOS-04 las propuso `../pentest-plan.md` (PT-16 y sección 5.4) y las adoptó el modelo (`../threat-model/amenazas.md` §4); `dfd.md` §8.3 describe T-INY-03 con sus elementos del DFD.

### 2.1 Resumen

| Estado | Cantidad | Requisitos |
|---|---|---|
| Cumple | 12 | R05, R06, R07, R08, R09, R12, R14, R17, R18, R20, R21, R35 |
| Parcial | 11 | R11, R13, R16, R19, R22, R23, R24, R25, R26, R27, R28 |
| Pendiente (backlog) | 9 | R01, R02, R03, R04, R15, R29, R30, R31, R32 |
| Pendiente de aceptación | 3 | R10 (EXC-DAST-04), R33 (EXC-PII-01 propuesta), R34 (EXC-DAST-07 propuesta) |
| Riesgo aceptado | 0 | Ninguno, hasta que Sirk02 comente "Aprobado" en el issue #1 |
| **Total** | **35** | 13 de nivel L1 y 22 de nivel L2 |

Respecto del corte anterior (`a3afd8a`), pasan a Cumple R05, R06, R20 y R21 (PR #10), R08 y R09 (PR #13) y R14 (PR #6, con `/research` en `text/plain`). R19 pasa de Pendiente a Parcial por `base-uri`.

### 2.2 Selección sugerida para el PDF (17 filas)

Cubren todas las áreas que pide la rúbrica:

| Área | Filas |
|---|---|
| Autenticación | R01 |
| Almacenamiento de contraseñas | R03 |
| Sesión | R04, R06 |
| Control de acceso por función y por objeto | R08, R09 |
| CSRF | R10 |
| Inyección y validación | R12, R13 |
| XSS | R14 |
| Redirecciones | R17 |
| SSRF | R18 |
| Cabeceras y CSP | R19 |
| Secretos | R22 |
| Componentes | R25 |
| Errores y logging | R29, R30 |

## 3. Requisitos complementarios citados por las amenazas

También verificados contra el CSV. No están en la tabla principal para no repetir controles.

| ID ASVS | Nivel | CWE | Top10:2025 | Resumen | Amenaza | Estado |
|---|---|---|---|---|---|---|
| V6.3.2 | L1 | 798 | A07 | No existen cuentas por defecto (`admin`, `root`, `sa`) o están deshabilitadas | T-AUT-01 | Pendiente: `admin/Admin_123` de la semilla (solo laboratorio). Además, `60-control-acceso.sh` la usa como control positivo, así que el CI depende de ella. |
| V3.3.1 | L1 | 614 | A02 | Cookies con `Secure` y prefijo `__Secure-` o `__Host-` | T-SES-01, T-TLS-01* | Pendiente de aceptación, junto con R34. `Secure` ya es configurable (`COOKIE_SECURE`, PR #10); falta el prefijo. |
| V8.3.1 | L1 | 602 | A06 | La autorización se aplica en una capa confiable, no en valores que controla el cliente | T-IDOR-01, T-ACL-01 | Cumple con PR #13: usuario de la sesión y rol leído de la BD |
| V7.4.1 | L1 | 613 | A07 | Al cerrar o expirar la sesión, deja de poder usarse | T-SES-01 | Cumple: `req.session.destroy` en `/logout` |
| V15.3.1 | L1 | — | — | Solo se devuelven los campos necesarios de un objeto | T-IDOR-01, T-ACL-01 | Cumple con PR #13: un usuario sin rol ya no ve `/benefits` ni las asignaciones de otros |
| V15.1.1 | L1 | ref. 1104 | A03 | La documentación define plazos de remediación por riesgo para componentes vulnerables | T-SCA-01 | En `politica-de-bloqueo.md` |
| V11.3.2 | L1 | 326 | A04 | Solo cifrados y modos aprobados (AES-GCM) | T-PII-01 | Pendiente: el código comentado de upstream usa `aes256` (CBC) |
| V13.2.1 | L2 | 287 | A07 | La comunicación entre componentes del backend está autenticada (cuentas de servicio, no credenciales fijas compartidas) | T-IAC-03* | Pendiente: MongoDB sin autenticación; mitigado por `internal: true` |
| V13.2.3 | L2 | 255 | n/a | Las credenciales de servicio no son las de fábrica (`admin/admin`) | T-CI-02* | Pendiente: cambiar las contraseñas de DT y DD al levantarlos (aún no están en la Mac) |
| V13.2.4 | L2 | 732 | A01 | Lista blanca de destinos de salida | T-SSRF-01 | Parcial: la app tiene host fijo; la red `web` no restringe el egress |
| V13.4.2 | L2 | 497 | A01 | Modos de depuración deshabilitados en producción | T-IAC-02 | Cumple con PR #8 (`NODE_ENV=production`) |
| V15.3.2 | L2 | — | — | Las llamadas a URL externas no siguen redirecciones salvo que se pretenda | T-SSRF-01 | Cumple: needle 3.5.0 usa `follow_max: 0` por defecto |
| V11.1.1 | L2 | 320 | A04 | Política documentada de gestión y ciclo de vida de llaves | T-PII-01, T-SEC-01 | Pendiente, hasta implementar `CRYPTO_KEY` |
| V16.4.3 | L2 | — | — | Los logs se envían de forma segura a un sistema lógicamente separado, para que no se comprometan si se compromete la aplicación | T-LOG-02* | Pendiente de aceptación: propuesta EXC-LOG-01 del modelo (sin fila en el issue #1) |
| V6.3.8 | **L3** (adoptado) | — | — | No se pueden deducir usuarios válidos por mensajes, códigos o tiempos de respuesta | T-AUT-01, T-INY-03* | Pendiente: "Invalid username" frente a "Invalid password", también como oráculo de las consultas `$regex`. Pentest WSTG-IDNT-04. |
| V1.3.12 | **L3** (adoptado) | 1333 | n/a | Expresiones regulares sin backtracking exponencial | T-DOS-02* | Cumple con PR #5: `bankRouting` usa `/^[0-9]{1,17}#$/` |
| V13.4.6 | **L3** (adoptado) | 200 | A01 | No se expone información detallada de versiones del backend | T-SES-01 | Cumple con PR #10: sin `X-Powered-By` (ZAP 10037 en FAIL y regresión) |

## 4. Trazabilidad requisito → amenaza (vista inversa)

Sale de la columna Amenazas de las tablas 2 y 3.

| Amenaza | Requisitos |
|---|---|
| T-AUT-01 | R01, R02, R30, V6.3.2, V6.3.8 |
| T-AUT-02 | R08 |
| T-AUT-03 | R03, R23 |
| T-SES-01 | R04, R05, R06, R07, V3.3.1, V7.4.1, V13.4.6 |
| T-SEC-01 | R22, R23, R24, V11.1.1 |
| T-INY-01 | R11, R12 |
| T-INY-02 | R11, R13 |
| T-XSS-01 | R07, R14, R15, R16, R19, R20 |
| T-RED-01 | R17 |
| T-SSRF-01 | R11, R18, V13.2.4, V15.3.2 |
| T-CSRF-01 | R06, R10, R21 |
| T-IDOR-01 | R09, V8.3.1, V15.3.1 |
| T-ACL-01 | R08, V8.3.1, V15.3.1 |
| T-PII-01 | R33, R35, V11.3.2, V11.1.1 |
| T-LOG-01 | R30, R31, R32 |
| T-DOS-01 | R11, R13, R25, R28 |
| T-SCA-01 | R25, R26, V15.1.1 |
| T-CI-01 | R24, R26 |
| T-IAC-01 | R28 |
| T-IAC-02 | R25, R27, V13.4.2 |
| T-SES-02* | R04 |
| T-DOS-02* | R11, R28, V1.3.12 |
| T-DOS-03* | R05, R28 |
| T-DOS-04 | R11, R28 |
| T-ERR-01* | R29 |
| T-IAC-03* | V13.2.1 |
| T-CI-02* | R24, V13.2.3 |
| T-LOG-02* | V16.4.3 |
| T-TLS-01* | R34, V3.3.1 |
| T-INY-03* | R13, V6.3.8 |

## 5. Observaciones de verificación

Salieron de contrastar `e1f1449`, los artefactos de `46691199140` y el estado de GitHub con los controles. Conviene resolverlas antes de la entrega o explicarlas en la defensa. (Las del corte `a3afd8a` sobre la regresión XSS que no probaba nada, ZAP 10028 en WARN y el AF fuera del workflow quedaron resueltas en los PR #6, #10 y #12.)

1. **Excepciones que faltan en el issue #1.** Al 1-dic-2026 lista EXC-SEC-01..03, EXC-IAC-01, EXC-DAST-01..06 (EXC-DAST-02 corregida; EXC-DAST-03 ya describe Bootstrap 3.4.1 y tiene su `alertFilter`) y EXC-VEX-01. Faltan EXC-DAST-07 (10011), EXC-DAST-08 (10110), EXC-DAST-09 (10109), EXC-PII-01 y EXC-LOG-01. Mientras no haya "Aprobado" de Sirk02, R10, R33 y R34 van como "Pendiente de aceptación".
2. **Tope del gate de excepciones: 15 de 16.** `verificar_excepciones.sh` sobre `e1f1449`: 3 bloques de `.gitleaksignore`, 1 KICS, 4 IGNORE de `rules.tsv`, 5 `alertFilter` de `plan.yaml` y 2 statements VEX. Queda 1 lugar. Registrar EXC-PII-01 o EXC-LOG-01 en el issue no suma (no tienen mecanismo en el repo); una supresión nueva para mongo (punto 5) sí. EXC-DAST-04 es WARN en `rules.tsv` y no cuenta.
3. **El gate de excepciones valida texto, no aprobaciones.** Solo busca "Aprobó:" y una fecha "Vence:" en cada mecanismo; hoy pasa en verde sin ningún "Aprobado" en el issue #1. La aprobación real es el comentario de Sirk02.
4. **CSP y `login.html`.** `server.js` dice "las vistas no tienen scripts inline", pero `login.html:148` conserva un bloque `<script>` (aviso de cookies deshabilitadas). Con `script-src 'self'` el navegador no lo ejecuta: no es una brecha, pero ese aviso dejó de funcionar. Moverlo a un archivo en `app/assets/js`. Además, `base-uri` es `'self'` y V3.4.3 pide `'none'` (R19).
5. **Mongo solo tiene gate KEV.** Grype sobre `mongo:8.0@sha256:479e…` da 3 High con fix (js-yaml 3.13.1 de mongosh) y ninguno bloquea. Extender `--fail-on high --only-fixed` a esa imagen la dejaría en rojo hoy: hay que decidir entre la excepción propuesta EXC-IAC-02 (`../excepciones.md` §4; ocuparía el último lugar del tope) o documentarlo como residual.
6. **Los dos escáneres de la imagen no coinciden.** Trivy da 0 HIGH/CRITICAL. El JSON de Grype (`grype-imagen.json`, sin VEX) lista 11 High sin fix conocido: 10 de libssl3/libcrypto3 3.5.9-r2 (entre ellos CVE-2026-124709, que Trivy da por corregido en esa versión) y swig. `--only-fixed` no los bloquea. Conviene explicarlo como límite del segundo escáner.
7. **Mapeo Top 10:2025 que conviene alinear** con las listas oficiales:
   - PR #4 y la regla `ng-secreto-en-config` usan A04 para CWE-798. La lista oficial pone CWE-798 en **A07** y CWE-532 en **A09**.
   - `gha-gate-silenciado` usa A08 para CWE-693, que está en **A06**.
   - `ng-ssrf-url-usuario` marca A01 como "verificar": CWE-918 **sí** está en A01:2025.
8. **Controles que siguen sin bloquear.** ZAP 10003 (WARN en el baseline; Low en el AF por EXC-DAST-03), 10055 (EXC-DAST-02) y 90022 siguen en WARN, y 10202 no puede saltar por el campo `_csrf` vacío (R10). Ningún control automático cubre T-INY-03, T-SES-02 ni T-DOS-03/04. Y un login fallido del AF solo da warning: el `requestor` no hace fallar el plan (`../politica-de-bloqueo.md` §11.1).
