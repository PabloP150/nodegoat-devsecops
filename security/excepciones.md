# Registro de excepciones y aceptación de riesgo

| Campo | Valor |
|---|---|
| Proceso | Clase 5, en cuatro pasos: solicitud → aprobación → vencimiento → revisión |
| Registro formal | Issue [#1](https://github.com/PabloP150/nodegoat-devsecops/issues/1), "Aceptación de riesgo: excepciones iniciales del pipeline DevSecOps". Su última edición (1-dic, 15:12 UTC) lista EXC-SEC-01..03, EXC-IAC-01, EXC-DAST-01..06 y EXC-VEX-01. Le faltan EXC-DAST-07..09, EXC-PII-01 y EXC-LOG-01 (sección 5). Tiene 0 comentarios. |
| Dueño del riesgo / aprobador | Sirk02 (revisor y CODEOWNER **previsto**: `.github/CODEOWNERS` está en el PR #14 y su invitación como colaborador está pendiente). PabloP150 solicita. |
| Verificación automática | `bash scripts/verificar_excepciones.sh`, gate 18 del job `iac` (ver `politica-de-bloqueo.md`) |
| Tope | `MAXIMO=12` en #2 (`f955a5a`). `MAXIMO=16` desde #12 (`b14fd4e`), que es el valor de la integración (`e1f1449`). |
| Estado al 1-dic-2026 | **15 entradas vigentes y 0 vencidas**, que corresponden a 13 IDs. Fuente: corrida [`46691199140`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140) (cabeza `e1f1449`), job `iac`: `Excepciones vigentes: 15 (tope: 16)`. |

> Una excepción no corrige nada: deja pasar un hallazgo conocido, justificado y con fecha de vencimiento. Todo lo que se puede corregir se corrige por PR (`security/remediacion.md`).

## 1. Proceso de cuatro pasos (clase 5)

| Paso | Qué dice la clase | Cómo se hace en este repo | Evidencia |
|---|---|---|---|
| 1. Solicitud | "El equipo justifica por qué no puede corregir ahora" | Se agrega una fila a la tabla del issue #1 con el ID `EXC-<ÁREA>-NN`, el mecanismo, el hallazgo y la justificación. Además, el propio mecanismo de la herramienta lleva un comentario con el ID, la justificación, `Aprobó:` y `Vence: AAAA-MM-DD`. La supresión entra por PR. El PR #14 agrega la plantilla `.github/ISSUE_TEMPLATE/aceptacion-riesgo.md`. | Issue #1 y el diff del PR |
| 2. Aprobación | "Seguridad o el dueño del riesgo aprueba" | Sirk02 comenta "Aprobado" en el issue #1 y aprueba el PR. Su revisión será obligatoria cuando se fusione `.github/CODEOWNERS` (#14) y se active la protección de `main` (`politica-de-bloqueo.md`, sección 5). **Hoy no lo es**: no hay CODEOWNERS en `main`, la rama no está protegida y la invitación sigue pendiente. | Comentario en #1 y review del PR |
| 3. Vencimiento | "Toda excepción tiene fecha de expiración" | `Vence: AAAA-MM-DD`, con un máximo de 120 días. Hoy todas vencen el **2027-03-31**, a 120 días del 1-dic. El verificador todavía no controla ese máximo (sección 2). Trivy tiene `exp:` nativo en `.trivyignore`. | El texto de cada mecanismo |
| 4. Revisión | "Al vencer, se corrige o se renueva con evidencia" | Desde el día siguiente al vencimiento, el gate 18 deja `iac` en rojo, también en el escaneo nocturno. Eso obliga a corregir el hallazgo o a renovarlo por PR con evidencia nueva. También se revisa antes si cambia el código relacionado. | Corrida en rojo y PR de renovación |

En DefectDojo, cada excepción se registra como *Risk Acceptance* con la misma fecha de expiración (clase 5). Esto está pendiente (sección 5).

## 2. Cómo lo verifica `scripts/verificar_excepciones.sh`

El script está escrito para bash 3.2 (macOS) y corre con `set -euo pipefail`. Revisa 7 mecanismos y falla (`exit 1`, con una anotación `::error file=…,line=…::` en el PR) en cualquiera de estos casos:
- una excepción no tiene `Aprobó:`/`Aprobo:`;
- no tiene `Vence: AAAA-MM-DD`;
- ya venció;
- falta uno de los archivos esperados (`.gitleaksignore`, `.trivyignore`, `.zap/rules.tsv`, `.zap/plan.yaml` o `security/vex`);
- el total supera `MAXIMO`.

La fecha de hoy se toma en UTC (`date -u +%F`). La comparación `[[ "$vence" < "$HOY" ]]` hace que la excepción siga vigente el mismo día de su vencimiento y falle desde el día siguiente.

| # | Mecanismo | Qué lee | Regla | Entradas en #2 | Entradas en la integración |
|---|---|---|---|---|---|
| 1 | `.gitleaksignore` | El comentario `#` anterior a cada bloque de fingerprints | Un fingerprint sin comentario es error | 3 bloques (5 fingerprints) | 3 |
| 2 | `nosemgrep`, `checkov:skip=`, `hadolint ignore=` | La misma línea, en `app`, `config`, `server.js`, `artifacts`, `infra` y `.github` (archivos `.js`, `.yml`, `.yaml` y `Dockerfile*`) | La justificación va en la línea | 0 | 0 |
| 3 | `# kics-scan ignore-block` (en `infra/`) | Las 3 líneas anteriores a la directiva | Verificado: la directiva tiene que ir justo encima del bloque; si la justificación queda en medio, KICS no la aplica | 1 | 1 |
| 4 | `.trivyignore` | `exp:` (se lee como `Vence:`) y el comentario `Aprobó:` de la línea anterior | — | 0 | 0 |
| 5 | `.zap/rules.tsv` | El texto de cada fila `IGNORE` | Las filas `WARN` no se cuentan porque no suprimen | 4 | 4 |
| 6 | `.zap/plan.yaml` | El comentario anterior a cada `- ruleId:` de un `alertFilter` | — | 2 | 5 (desde #12) |
| 7 | `security/vex/*.json` | El `impact_statement` de cada *statement* | — | 2 | 2 |
| | **Total** | | | **12 (tope 12)** | **15 (tope 16)** |

**Por qué el tope cuenta entradas y no IDs.** El verificador suma una por cada mecanismo que suprime algo. Por eso EXC-DAST-01 (`rules.tsv` + `plan.yaml`) y EXC-VEX-01 (un *statement* con el GHSA para Grype y otro con el CVE para Trivy) cuentan 2 cada una. Así, 15 entradas equivalen a 13 IDs. Se deja así a propósito: cada entrada es una supresión distinta, con su propio texto `Aprobó:`/`Vence:`, que puede vencer o dejar de ser necesaria por separado. Por ejemplo, si Trivy empieza a reportar el GHSA, el *statement* del CVE sobra. Contar entradas es más conservador.

Límites conocidos del verificador:
- Comprueba que el texto diga `Aprobó:`, no que la aprobación haya ocurrido en el issue #1.
- **No controla el máximo de 120 días**: solo compara `vence < HOY`, así que `Vence: 2099-12-31` pasa. La corrección está en `politica-de-bloqueo.md`, sección 11.8.
- Solo busca supresiones en línea en los directorios y extensiones de la fila 2. Por ejemplo, un `nosemgrep` dentro de `scripts/*.sh` no se contaría.

Mejoras previstas: comprobar el máximo de 120 días, y comprobar con `gh api` que el issue #1 tenga un comentario "Aprobado" de un CODEOWNER.

## 3. Registro de las 15 entradas vigentes

El orden es el de la salida del verificador en `46691199140`: gitleaks → KICS → `rules.tsv` → `plan.yaml` → VEX. Las líneas citadas son las de la cabeza de la integración (`e1f1449`). Los IDs de los `IGNORE` de `rules.tsv` se renumeraron para no chocar con `plan.yaml`: allí EXC-DAST-05 y -06 ya son 40012 y 40014, como en el issue #1.

| # | ID | Mecanismo (archivo:línea) | Hallazgo | Justificación | Amenaza | Aprobó | Vence | Efecto medido (CI `46691199140`) |
|---|---|---|---|---|---|---|---|---|
| 1 | EXC-SEC-01 | `.gitleaksignore:1-2`, fingerprint `c5f265d7a32f4a3d6478c1badedde944219d48b5:artifacts/cert/server.key:private-key:1` | Llave privada TLS en el historial | Es la llave de demo de upstream: su certificado venció en 2016 y nunca se desplegó. Se borró del árbol en el PR #4. Reescribir el historial de un fork público no sirve, porque la llave ya es pública. | T-SEC-01 | Sirk02, #1 | 2027-03-31 | En un PR no aplica (solo se escanea el rango del PR). En push y en el escaneo nocturno suprime 1 hallazgo. |
| 2 | EXC-SEC-02 | `.gitleaksignore:3-4`, fingerprint `e0045e653a53b846c22aa261cc80989bfc4ddb24:app/cert/key.pem:private-key:1` | La misma llave, en una ruta histórica | Igual que EXC-SEC-01 | T-SEC-01 | Sirk02, #1 | 2027-03-31 | Suprime 1 hallazgo del historial |
| 3 | EXC-SEC-03 | `.gitleaksignore:5-8`, 3 fingerprints: `57f638b3…:config/env/test.js:generic-api-key:6`, `32f597ad…:config/env/test.js:generic-api-key:5` y `32f597ad…:config/env/development.js:generic-api-key:18` | `zapApiKey` de laboratorio en el historial | Es la API key de un ZAP de laboratorio en 192.168.56.20, que no existe. Se eliminó del árbol en el PR #4. | T-SEC-01 | Sirk02, #1 | 2027-03-31 | Suprime 3 hallazgos del historial. La línea base de gitleaks tenía 5; quedan 0 sin excepcionar. |
| 4 | EXC-IAC-01 | `infra/docker-compose.yml:24-26`: justificación en 24-25 y `# kics-scan ignore-block` en 26, sobre `seed:` | KICS *Healthcheck Not Set* en el servicio `seed` | `seed` es un job que corre una sola vez (`restart: "no"`). Su éxito lo verifica `depends_on: service_completed_successfully` en `web`. | T-IAC-02 | Sirk02, #1 | 2027-03-31 | KICS: 0 MEDIUM y 1 INFO |
| 5 | EXC-DAST-07 *(propuesto; falta en #1)* | `.zap/rules.tsv:16`, `10011 IGNORE` | ZAP 10011 *Cookie Without Secure Flag* | El ambiente es HTTP local y efímero (justificación de la clase 6). `Secure` entra con TLS: #10 ya lo activa con `COOKIE_SECURE=true`. | T-TLS-01 | Sirk02, #1 (según el texto de la fila) | 2027-03-31 | **No se dispara**: `PASS: Cookie Without Secure Flag [10011]`, porque ZAP solo la evalúa sobre HTTPS. Es la candidata a retirar (sección 5). |
| 6 | EXC-DAST-01 (baseline) | `.zap/rules.tsv:17`, `10099 IGNORE` | ZAP 10099 *Source Code Disclosure - SQL* en el baseline | Falso positivo: `/tutorial` muestra SQL de ejemplo como texto, y la app usa MongoDB. `rules.tsv` no permite limitar por URL, así que en el baseline la supresión es global. Riesgo residual bajo: la app no tiene SQL. | — (FP) | Sirk02, #1 | 2027-03-31 | `IGNORE: Source Code Disclosure - SQL [10099] x 2` |
| 7 | EXC-DAST-08 *(propuesto; falta en #1)* | `.zap/rules.tsv:18`, `10110 IGNORE` | ZAP 10110 *Dangerous JS Functions* | Falso positivo: es el texto `eval(` en `/tutorial` y en las librerías vendorizadas. El `eval` real del servidor lo cubre Semgrep (gate 3). | — (FP) | Sirk02, #1 (según el texto de la fila) | 2027-03-31 | `IGNORE: Dangerous JS Functions [10110] x 2` |
| 8 | EXC-DAST-09 *(propuesto; falta en #1)* | `.zap/rules.tsv:19`, `10109 IGNORE` | ZAP 10109 *Modern Web Application* | Es informativa y no describe una vulnerabilidad | — | Sirk02, #1 (según el texto de la fila) | 2027-03-31 | `IGNORE: Modern Web Application [10109] x 5` |
| 9 | EXC-DAST-01 (AF) | `.zap/plan.yaml:46-50`, `alertFilter` 10099 → `False Positive`, solo en `url: .*/tutorial.*` | ZAP 10099 en el AF | El mismo falso positivo, limitado a `/tutorial` | — (FP) | Sirk02, #1 | 2027-03-31 | 10099 no aparece en `zap-af-autenticado.json` |
| 10 | EXC-DAST-02 (AF) | `.zap/plan.yaml:51-53`, `alertFilter` 10055 → `newRisk: Low`, **sin `url` ni `evidence`** | ZAP 10055 con dos variantes: 10055-6, *CSP: style-src unsafe-inline*, y 10055-13, *Failure to Define Directive with No Fallback* | `style-src 'unsafe-inline'` existe por los 28 atributos `style=` de `app/views`: 17 en `app/views/tutorial` (8 en `a3.html` y 1 en cada uno de los otros 9), 1 en `contributions.html:127`, 8 en `login.html` y 2 en `layout.html`. `script-src` es solo `'self'` (#10). 10055-13 viene del 404 de Express: el `finalhandler` pone `default-src 'none'`, sin `frame-ancestors`, `form-action` ni `base-uri`, en `/robots.txt` y `/sitemap.xml`. Riesgo bajo. **El filtro baja cualquier variante**, no solo la justificada (sección 5, acción 3). | T-XSS-01 (defensa en profundidad) | Sirk02, #1 | 2027-03-31 | En el AF, 10055 ×4 en Low (2 de 10055-13 y 2 de 10055-6). En el baseline sigue visible como WARN ×7 (sección 4). |
| 11 | EXC-DAST-03 | `.zap/plan.yaml:54-58`, `alertFilter` 10003 → `newRisk: Low`, solo en `url: .*/vendor/bootstrap/bootstrap\.js` | ZAP 10003: Bootstrap 3.4.1 vendorizado, que es EOL (CVE-2024-6485 y CVE-2025-1647, sin corrección libre en la rama 3) | No alcanzable: la app no usa el plugin *button*, y los popovers de bootstrap-tour tienen texto fijo. jQuery ya está en 3.7.1 (#11), que corrige CVE-2020-11023 (KEV). Próximo paso: Bootstrap 5. | T-SCA-01 | Sirk02, #1 | 2027-03-31 | En el AF, 10003 ×1 en Low. En el baseline, WARN ×1 (`rules.tsv:11`). |
| 12 | EXC-DAST-05 | `.zap/plan.yaml:59-64`, `alertFilter` 40012 → `False Positive`, solo con `attack: ;alert(1);` en `url: .*/(memos\|profile).*` | ZAP 40012 *XSS reflejado* | Falso positivo verificado: `;alert(1);` queda como texto codificado dentro de `<p>` o `value=`, sin contexto JavaScript. Los payloads reales (`<script>`, `onerror` y `javascript:`) se codifican o eliminan; lo respaldan `regresiones.d/50-xss-memos.sh` y `20-web.sh`. | T-XSS-01 | Sirk02, #1 | 2027-03-31 | 40012 con 0 instancias en el AF (como FP); las 4 pruebas de `50-xss-memos.sh` pasan |
| 13 | EXC-DAST-06 | `.zap/plan.yaml:65-70`, `alertFilter` 40014 → `False Positive`, solo con `attack: ;alert(1);` en `url: .*/memos.*` | ZAP 40014 *XSS persistente* | El mismo análisis: marked y el autoescape dejan el payload como texto | T-XSS-01 | Sirk02, #1 | 2027-03-31 | 40014 con 0 instancias en el AF (como FP) |
| 14 | EXC-VEX-01 (Grype) | `security/vex/nodegoat-2026-001.openvex.json`, statement 1: `GHSA-2rq5-699j-x7p6` (alias CVE-2023-25345), `pkg:npm/swig@1.4.2` | swig 1.4.2, High **sin corrección** (`fix.state: not-fixed`) | `not_affected` / `vulnerable_code_cannot_be_controlled_by_adversary`: las plantillas de `app/views` son estáticas y ninguna ruta renderiza contenido del usuario como plantilla. Grype solo aplica OpenVEX si `name` es el GHSA que reporta (verificado). | T-SCA-01 | Sirk02, #1 | 2027-03-31 | **El VEX no cambia ningún gate**: como swig no tiene corrección, ya lo excluyen `--only-fixed` (gates 5 y 17), `--ignore-unfixed` (gate 15) y el filtro `fix.state=="fixed"` de `kev_gate.sh`. Su efecto es documental: pasa el hallazgo a `ignoredMatches` en `grype.json` (`vex-status: not_affected`) y en el SARIF, y deja trazable el análisis. Si se borra el VEX, los gates siguen en verde. |
| 15 | EXC-VEX-01 (Trivy) | El mismo archivo, statement 2: `CVE-2023-25345` (alias GHSA) | El mismo componente | El mismo análisis. Trivy reporta el CVE, así que necesita un statement con ese ID (verificado). | T-SCA-01 | Sirk02, #1 | 2027-03-31 | El mismo efecto documental que la fila 14. Trivy imagen da 0 vulnerabilidades por `--ignore-unfixed`, con o sin VEX. |

**Sobre la columna "Aprobó":** el texto `Aprobó: Sirk02, issue #1` está en los 15 mecanismos, pero al 1-dic-2026 el issue #1 tiene 0 comentarios. La aprobación tiene que quedar registrada como comentario de Sirk02 antes de la entrega (sección 5, acción 1).

**Dependency-Track no ve el VEX.** `scripts/publicar.sh` solo llama a `/api/v1/bom`, así que DT muestra swig como vulnerable. Además, DT importa VEX solo en formato CycloneDX (`/api/v1/vex`), no OpenVEX. Hay que convertir el análisis a CycloneDX VEX y subirlo, o registrarlo con `PUT /api/v1/analysis` (estado `NOT_AFFECTED`) o a mano en la UI. Después se guarda la captura (sección 5, acción 4).

## 4. Riesgos aceptados sin supresión, y propuestas (no cuentan para el tope)

Estos riesgos no ocultan ningún hallazgo en las herramientas: siguen visibles como WARN o ninguna herramienta los detecta, así que el verificador no los cuenta. Igual pasan por el mismo proceso de cuatro pasos.

| ID | Hallazgo | Por qué no se corrige ahora | Control compensatorio | Vence / plan |
|---|---|---|---|---|
| EXC-DAST-02 (baseline) | ZAP 10055 en `rules.tsv:12` (`WARN`). En `46691199140` aparece ×7: 5 de 10055-6 (`style-src 'unsafe-inline'` de la CSP de #10) y 2 de 10055-13 (la CSP `default-src 'none'` del 404 de Express, sin `frame-ancestors`, `form-action` ni `base-uri`). Antes de #10 la app no tenía CSP (10038 ×5 en `security/evidencia/antes/zap-baseline.json`). | Quitar los 28 atributos `style=` (17 del tutorial, 8 de `login.html`, 2 de `layout.html` y 1 de `contributions.html`) queda fuera de esta entrega. La variante del 404 se corrige con un manejador 404 propio, para que la respuesta lleve la CSP de helmet. | `script-src 'self'`, `script-src-attr 'none'`, `object-src 'none'` y `frame-ancestors 'none'` (#10); regresión `30-cabeceras.sh` | 2027-03-31 |
| EXC-DAST-04 | T-CSRF-01: no hay token anti-CSRF (`csurf` está comentado en `server.js`). ZAP 10202 en `rules.tsv:13` (`WARN`). | Hay 6 formularios POST. Login, signup, profile y contributions envían un `_csrf` vacío, que habría que llenar; memos y benefits no tienen el campo. Además, habría que adaptar el login automatizado de ZAP (`loginRequestBody` envía `_csrf=`). **ZAP no lo detecta**: toma el `_csrf` vacío como token, y en memos y benefits 10202 no alertó. El baseline no llega a esas páginas sin sesión, y el AF de `46691199140` llegó a `/memos` sin alertar. Da `PASS`, un falso negativo. | `SameSite=Lax` (#10, mitigación parcial). Caso WSTG-SESS-05 en el plan de pentest. | 2027-03-31 |
| EXC-PII-01 *(propuesto)* | T-PII-01: SSN, fecha de nacimiento y cuenta bancaria sin cifrar en MongoDB | Ninguna herramienta lo detecta. El arreglo comentado de upstream está roto (IV de 512 bytes y clave de 28 bytes), así que hay que diseñarlo de nuevo. | Mongo en la red `datos` (`internal: true`), sin puertos publicados, con `read_only`, `cap_drop: [ALL]` y solo datos ficticios | Plan `fix/cifrado-pii`: AES-256-GCM con la clave fuera del repo. Vence (propuesto): 2027-01-31, como en el modelo de amenazas. |
| EXC-LOG-01 *(propuesto)* | T-LOG-02: los logs viven en el stdout de los contenedores y se pierden con `docker compose down -v` | Es un laboratorio sin operador real: solo el equipo tiene acceso a Docker en la Mac. | Si se despliega: un colector de logs append-only fuera del host (ASVS V16.4.3) | 2027-03-31 |
| EXC-IAC-02 *(propuesto, solo si se agrega el gate CVSS de Mongo)* | `mongo:8.0@sha256:479e85ce…` (8.0.38): 3 High con corrección en js-yaml 3.13.1 (`/opt/js-yaml`), según `grype-mongo.json` de `46691199140` | La imagen oficial todavía trae esa versión. Mongo pasó de 4.4.29 (EOL) a 8.0.38 en el #8. | Mongo en la red interna `datos`, sin puertos publicados; js-yaml solo lo usa el entrypoint de la imagen | Registrar con vencimiento (≤ 120 días) si se agrega el gate Grype de Mongo (`politica-de-bloqueo.md`, sección 11.2) |
| EXC-REV-01 *(solo si se aplica el plan B de protección)* | Protección de `main` sin revisión obligatoria de un segundo integrante (`required_approving_review_count: 0`) | Sirk02 no aceptó la invitación antes de la hora límite (2-dic, 12:00, hora de Guatemala) | Los 8 checks siguen siendo obligatorios con `enforce_admins: true`. Sirk02 revisa después cada PR fusionado. | Cuando Sirk02 acepte; a más tardar el 2026-12-09 |

## 5. Acciones pendientes antes de la entrega (2-dic-2026, 18:00)

1. **Registrar la aprobación.** Sirk02 acepta la invitación (enviada el 1-dic a las 13:55 UTC) y comenta "Aprobado" en el issue #1. Sin ese comentario, el paso 2 del proceso no tiene evidencia.
2. **Completar la tabla del issue #1 con los IDs finales.** Hay que agregar:
   - EXC-DAST-07 (10011), -08 (10110) y -09 (10109), que tienen `Aprobó`/`Vence` en `rules.tsv` pero no aparecen en el issue;
   - EXC-PII-01 y EXC-LOG-01.

   Además hay que corregir dos filas que ya están en el issue: la de EXC-DAST-04 dice "3 plantillas" (también `rules.tsv:13`), y son 6 formularios POST más el `loginRequestBody` de ZAP (sección 4); la de EXC-DAST-02 dice que no hay scripts inline, y hay uno (acción 3).

   EXC-DAST-05 y -06 se conservan para 40012 y 40014, como en `plan.yaml`. También hay que escribir el ID en el texto de cada fila `IGNORE` de `rules.tsv`. Hoy solo llevan un ID `EXC-` tres filas, y las tres son `WARN`: 10003 (`rules.tsv:11`, menciona EXC-DAST-03, sin `Aprobó`/`Vence` y todavía con el texto de jQuery 1.10.2 y Bootstrap 3.0.0), 10055 (EXC-DAST-02) y 10202 (EXC-DAST-04). Si el verificador contara las filas `WARN` con `EXC-`, el total pasaría a 18 con tope 16.
3. **Acotar EXC-DAST-02.**
   - Agregar al `alertFilter` de `plan.yaml:52-53` `evidence: .*unsafe-inline.*` y `evidenceRegex: true`, para que solo baje la variante justificada.
   - Antes, hay que agregar un manejador 404 propio que devuelva la CSP de helmet. Si no, el AF bloquearía por la variante 10055-13 (Medium) en `/robots.txt` y `/sitemap.xml`.
   - Corregir la afirmación de que no hay scripts inline donde todavía está: la fila EXC-DAST-02 del issue #1 ("no hay scripts inline") y el comentario de `server.js:87` ("las vistas no tienen scripts inline"). En `app/views` hay un solo `<script>` inline: el aviso de cookies de `login.html:148`. Con el `script-src 'self'` de #10 ya no se ejecuta, así que hay que moverlo a un archivo.
4. **Plataformas.** Requiere fusionar #2 (para que `scripts/publicar.sh` exista en `main`) y crear los secretos `DT_URL`, `DT_API_KEY`, `DD_URL` y `DD_API_KEY`; el runner `mac-pablo-devsecops` ya está online.
   - Cargar las excepciones en DefectDojo como *Risk Acceptance*, con vencimiento el 2027-03-31.
   - Registrar en Dependency-Track el análisis `not_affected` de swig (sección 3).
   - Guardar las capturas de las dos cosas.
5. **Retirar EXC-DAST-07 (10011), opcional.** No se dispara sobre HTTP. Retirarla baja el conteo a 14.
6. **Implementar el límite de 120 días** en el verificador (`politica-de-bloqueo.md`, sección 11.8), o dejarlo explícito como límite conocido (sección 2).

## 6. Usos de break-glass (EXC-BG)

Procedimiento: `politica-de-bloqueo.md`, sección 9.

| Fecha | Issue | PR | Check en rojo | Causa | Autorizó | Corrección posterior |
|---|---|---|---|---|---|---|
| — | — | — | — | Sin usos al 1-dic-2026 (la protección de rama todavía no está activa) | — | — |

## 7. Historial del registro

| Fecha | Cambio | Referencia |
|---|---|---|
| 2026-12-01 | Alta de las excepciones iniciales: EXC-SEC-01..03, EXC-IAC-01, EXC-DAST-01/02/04 y EXC-VEX-01. El verificador cuenta 12/12. | Issue #1, PR #2 |
| 2026-12-01 | El #12 agrega a `plan.yaml` EXC-DAST-03 (Bootstrap 3.4.1) y EXC-DAST-05/06 (FP de 40012/40014), y sube el tope a 16. El verificador cuenta 15. El #10 reescribe EXC-DAST-02 como `style-src` en `rules.tsv` y `plan.yaml`. El issue #1 se actualiza a las 15:12 UTC. | `b14fd4e`, `67ebcb9`, issue #1 |
| 2026-12-01 | Los `IGNORE` sin ID se renumeran como EXC-DAST-07 (10011), -08 (10110) y -09 (10109), para no chocar con los 05 y 06 de `plan.yaml`. Se proponen EXC-LOG-01, EXC-IAC-02 y EXC-REV-01. 10011 se traza a T-TLS-01, igual que en el modelo de amenazas. | Este documento |
| 2026-12-01 | Corte movido a `e1f1449` (integra también #14 y el gate Grype de imagen del #8). Ninguna excepción nueva: el verificador sigue en 15/16. zlib (CVE-2026-4738) se corrigió con `zlib=1.4-r0`, sin excepción. | Corrida `46691199140` |
