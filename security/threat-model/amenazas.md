# Modelo de amenazas STRIDE: OWASP NodeGoat (Fase 2)

| Dato | Valor |
|---|---|
| Sistema | OWASP NodeGoat (Express 4 + MongoDB + Swig) en el fork `PabloP150/nodegoat-devsecops`. Mongo: `mongo:4.4` en upstream; `mongo:8.0` (8.0.38) por digest desde el PR #8 |
| Modelo en Threat Dragon | `security/threat-model/nodegoat.json`: OWASP Threat Dragon 2.6.2, esquema v2, 3 diagramas (nivel 0, nivel 1 de la aplicación y nivel 1 del CI/CD) |
| Trazabilidad | `security/threat-model/trazabilidad.md` |
| DFD y requisitos | `security/diseño/dfd.md` y sus diagramas `dfd-n0.mmd`, `dfd-n1-app.mmd` y `dfd-n1-ci.mmd`, con los mismos IDs de elementos; `security/diseño/requisitos-asvs.md` (R01 a R35) |
| Pentest | `security/pentest-plan.md`: los casos PT-01 a PT-16 salen de este modelo (sección 8) |
| Versión del modelo | 1.2, 2026-12-01: corte `e1f1449` (la 1.1 usaba `a3afd8a`; incorpora la revisión de Sirk02) |
| Elaboró / revisó | Pablo (PabloP150) / Sirk02 (revisor y aprobador de las aceptaciones de riesgo, issue #1). Al 1-dic-2026 Sirk02 tiene una invitación de colaborador (write) sin aceptar y el issue #1 no tiene ningún comentario: **todas las aprobaciones están pendientes** |
| Estado del código modelado | Riesgo inherente: línea base de upstream. Columna Estado: commit `e1f1449` de `ci/prueba-integracion` (PR #9, ensayo de integración que no se fusiona), que integra el pipeline (#2) y los PR #3 a #8 y #10 a #14. Corrida `46691199140`: los 7 jobs de análisis y `gate-final` en success; `publicar-plataformas` en failure (`scripts/publicar.sh` aún no está en `main` y faltan los secretos de DT y DD). **Al 1-dic-2026 los PR #2 a #14 siguen abiertos** (`mergedAt: null`): en `main` siguen `eval`, `$where` y `autoescape: false`, y el pipeline aún no está en `main`. "Mitigada" significa corregida en `e1f1449`, con el PR pendiente de merge |
| Uso de IA | Borrador asistido con Claude Code; el equipo revisó cada amenaza contra el código y los reportes reales |

## 1. Alcance y supuestos

**Dentro del alcance:**
- La aplicación: `server.js`, `app/routes`, `app/data` y las vistas Swig.
- MongoDB, la configuración y los secretos, los logs y los contenedores de `infra/`.
- El pipeline `.github/workflows/devsecops.yml`, con Dependency-Track y DefectDojo locales (todavía sin levantar; el runner self-hosted de la Mac ya está en línea).

**Fuera del alcance:**
- La seguridad interna de GitHub, npm y los registros de imágenes.
- `finance.yahoo.com` y `khanacademy.org`.
- La Mac del equipo, salvo Docker y el runner.

**Supuestos:**
- La app corre solo en contenedores propios. Se levanta con `infra/docker-compose.yml`, con el puerto 4000 publicado en 127.0.0.1, o de forma efímera en el job `dast`.
- Mongo vive en la red `datos` (`internal: true`), sin puerto publicado.
- No hay TLS en local.
- Los datos son ficticios: los siembra `artifacts/db-reset.js` (P6), más los usuarios que se registran por `/signup`.
- El registro está abierto. Por eso tener una cuenta propia no es una barrera para el atacante (ATK).

## 2. Metodología

### 2.1 Proceso

Se siguen las 4 preguntas de Shostack y los 6 pasos de la clase de modelado:

| Pregunta | Paso de la clase | Dónde se responde |
|---|---|---|
| ¿En qué trabajamos? | 1. Alcance · 2. DFD con límites de confianza | Sección 1, sección 3 y `security/diseño/dfd.md` |
| ¿Qué puede salir mal? | 3. STRIDE por elemento | Sección 4 (30 amenazas) y árbol de ataque (sección 8) |
| ¿Qué hacemos al respecto? | 4. Riesgo · 5. Respuesta (mitigar, eliminar, transferir o aceptar) | Columnas Prioridad, Mitigación y Estado; registro de riesgos aceptados (sección 6) y plan de tratamiento (sección 7) |
| ¿Lo hicimos bien? | 6. Validar | `trazabilidad.md`: cada mitigación con su requisito ASVS, su control del pipeline y su evidencia. El pentest (PT-01 a PT-16) prueba las de mayor riesgo |

### 2.2 STRIDE por elemento

Para cada elemento del DFD se pregunta solo por las letras que aplican (tabla de la clase):

| Elemento | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Entidad externa | ✓ | | ✓ | | | |
| Proceso | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Almacén de datos | | ✓ | ✓ (solo DS3, que es un log) | ✓ | ✓ | |
| Flujo de datos | | ✓ | | ✓ | ✓ | |

**Regla para el tipo en Threat Dragon:**
- Una amenaza puede tener varias letras (por ejemplo, T/E), pero Threat Dragon solo admite un tipo.
- En `nodegoat.json`, el tipo es la **primera letra de la columna STRIDE que admite el elemento** donde se registra la amenaza.
- Ejemplo: T-SEC-01 es S/I y cuelga de DS4, un almacén que no admite S. Por eso se registra como *Information disclosure*. La suplantación es su consecuencia en P1.

### 2.3 Matriz de riesgo 3×3

Riesgo = Impacto × Probabilidad, con Alto = 3, Medio = 2 y Bajo = 1. Es la matriz de la clase, celda por celda:

| Impacto \ Probabilidad | Baja (1) | Media (2) | Alta (3) |
|---|---|---|---|
| **Alto (3)** | Medio (3) | Alto (6) | **Crítico (9)** |
| **Medio (2)** | Bajo (2) | Medio (4) | Alto (6) |
| **Bajo (1)** | Bajo (1) | Bajo (2) | Medio (3) |

**Impacto:**
- **Alto:** expone o modifica la PII o los datos financieros de todos los usuarios, o da ejecución de código, control de administrador o control del repositorio o del host.
- **Medio:** afecta a un usuario a la vez, expone datos menos sensibles (nombres, asignaciones) o degrada la disponibilidad de forma temporal.
- **Bajo:** solo filtra información técnica, sin datos de usuarios.

**Probabilidad:**
- **Alta:** basta usar el sitio, con o sin cuenta propia, con un payload público o una herramienta gratuita.
- **Media:** requiere interacción de la víctima, una falla previa (por ejemplo, un RCE para llegar a Mongo) o un tercero comprometido.
- **Baja:** requiere posición en la red, acceso al host, permiso de escritura en el repositorio o evadir un control que ya existe.

**En Threat Dragon:**
- **Severidad:** Crítico = Critical, Alto = High, Medio = Medium, Bajo = Low.
- **Campo `score`:** el producto, de 1 a 9.

**Riesgo inherente y estado:**
- La prioridad se calcula sobre la línea base de upstream, porque fue lo que ordenó la remediación.
- La columna Estado dice qué se hizo y con qué PR, y si ese PR ya está fusionado (al 1-dic-2026, ninguno).

### 2.4 Criterio de prioridad y plazos

**Orden de atención:**
1. Prioridad: Crítico > Alto > Medio > Bajo.
2. A igual prioridad, primero lo alcanzable desde TB1 sin cuenta o con cuenta propia.
3. Después, lo que abre más caminos del árbol de ataque (sección 8).
4. Al final, lo que ya tiene un control automático contra la regresión. Cada corrección entra con su gate en el mismo PR.

**Plazos.** Se cuentan desde la fecha del modelo (2026-12-01). Son los de `security/politica-de-bloqueo.md` (sección 4), los mismos que cita el plan de pentest:

| Prioridad | Plazo para mitigar | Si no se cumple |
|---|---|---|
| Crítico | 7 días | Aceptación temporal aprobada por Sirk02 en el issue #1, con vencimiento ≤ 30 días |
| Alto | 30 días | Aceptación con aprobación, dueño y fecha de revisión |
| Medio | 90 días | Aceptación con revisión trimestral |
| Bajo | Revisión semestral, según capacidad | Puede aceptarse con justificación |

Cada fila termina con una decisión: mitigar, eliminar, transferir o aceptar.

## 3. Elementos del DFD (IDs compartidos)

**Fuente de los IDs:**
- `security/diseño/dfd.md`, secciones 5 a 7, y sus diagramas `dfd-n0.mmd`, `dfd-n1-app.mmd` y `dfd-n1-ci.mmd`.
- `nodegoat.json` reproduce los 3 diagramas con los mismos elementos.
- Cada celda empieza con su ID (por ejemplo, "P3.2 Beneficios").
- DS1 (MongoDB) se dibuja como sus colecciones DS1.1 a DS1.5 dentro de TB3.

**Elementos con amenazas registradas:**

| ID | Tipo | Nombre | Código o artefacto | Límite | Amenazas |
|---|---|---|---|---|---|
| P1 | Proceso | Login, registro y sesión | `session.js` + `express-session` (MemoryStore; cookie `sessionId` desde el PR #10) + `isLoggedIn` + `user-dao.js` | TB2 | T-AUT-01, T-AUT-02, T-SES-01, T-SES-02, T-INY-03 |
| P2.1 | Proceso | Perfil | `profile.js`, `profile-dao.js` | TB2 | T-CSRF-01, T-LOG-01, T-DOS-02 |
| P2.2 | Proceso | Contribuciones | `contributions.js`, `contributions-dao.js` | TB2 | T-INY-01 |
| P3.1 | Proceso | Asignaciones | `allocations.js`, `allocations-dao.js` | TB2 | T-IDOR-01, T-DOS-01 |
| P3.2 | Proceso | Beneficios | `benefits.js`, `benefits-dao.js` | TB2 | T-ACL-01 |
| P3.3 | Proceso | Memos | `memos.js` + vistas Swig + `marked` | TB2 | T-XSS-01, T-DOS-04 |
| P4.1 | Proceso | Research | `research.js` (`needle` → YHO) | TB2 | T-SSRF-01 |
| P4.2 | Proceso | Learn | `/learn` en `index.js` (302 → KHN) | TB2 | T-RED-01 |
| P5.1 | Proceso | Análisis: secretos, sast, sca y pruebas | Jobs de `devsecops.yml` | TB5 | T-CI-01 |
| P5.2 | Proceso | Build: imagen + SBOM | `docker build -f infra/Dockerfile` | TB5 | T-IAC-02 (anclaje: ver nota) |
| P7 | Proceso | publicar-plataformas | Runner self-hosted con la etiqueta `devsecops-local` (`mac-pablo-devsecops`, en línea), `scripts/publicar.sh` | TB6 | T-CI-02 |
| DS1.1 | Almacén | `users` | Colección de MongoDB | TB3 | T-AUT-03, T-PII-01 |
| DS1.2 | Almacén | `allocations` | Colección de MongoDB | TB3 | T-IAC-01 (anclaje: ver nota) |
| DS2 | Almacén | Sesiones (MemoryStore) | Memoria del proceso web | TB2 | T-DOS-03 |
| DS3 | Almacén (log) | Logs stdout de web y seed | `console.*`, `docker logs` | TB2/TB3 | T-LOG-02 |
| DS4 | Almacén | Configuración y secretos de runtime | `config/env/*.js`; `SESSION_SECRET` y `CRYPTO_KEY` por variables de entorno desde el PR #4 | TB2 | T-SEC-01 |
| F01 | Flujo | VIS → P1: usuario y contraseña | HTTP :4000 | TB1→TB2 | T-TLS-01 |
| F09 | Flujo | P1 ↔ DS1.1: usuario, contraseña en claro, isAdmin | MongoDB wire :27017 | TB2↔TB3 | T-IAC-03 |
| F11a | Flujo | P3.1 ↔ DS1.2: consulta por userId y stocks | MongoDB wire | TB2↔TB3 | T-INY-02 |
| F14b | Flujo | P3.1 → EMP/ATK: página de error 500 con `{{error}}` (`error.js` atiende todas las rutas; la evidencia es `/allocations`) | HTTP 500 | TB2→TB1 | T-ERR-01 |
| F19 | Flujo | REG → P5.1: imágenes por digest, `npm ci`, acciones por SHA | HTTPS | TB7→TB5 | T-SCA-01 |

**Notas de modelado:**
- **F14 y F14b.** F14 (`error.js` → DS3: mensaje y stack al log) queda dentro de TB2. F14b separa la salida al usuario que `dfd.md` describe dentro de F14 ("además, `{{error}}` al usuario", TB2 → TB1); T-ERR-01 cuelga de F14b porque la divulgación ocurre al cruzar el límite.
- **T-IAC-01 en DS1.2.** El riesgo es de los contenedores `web` y `mongo`, que el DFD no dibuja como elementos sino como los límites TB2 y TB3. Se ancla en DS1.2 porque el bucle de `$where` (T-INY-02, T-DOS-01), que agotaba la CPU, corría en Mongo sobre esta colección.
- **T-IAC-02 en P5.2.** El riesgo se materializa en el contenedor web en runtime (TB2), pero la imagen se construye y se verifica en P5.2 (F19b → P5.2 → F26): ahí corren el Dockerfile endurecido, hadolint, Checkov, Trivy imagen y Grype imagen. Coincide con `dfd.md` ("Imagen (P5.2) y compose").

**Resto de los elementos del JSON.** No tienen amenazas propias: se revisaron con la tabla STRIDE y sus riesgos quedan cubiertos por los de los elementos con los que se conectan.

- **Diagrama de la aplicación:**
  - Entidades: VIS, EMP, ADM, ATK, YHO, KHN y OPS.
  - Proceso: P6.
  - Almacenes: DS1.3, DS1.4 y DS1.5.
  - Flujos: F02, F03a, F03b, F04a, F04b, F05a, F05b, F06a, F06b, F07, F08, F09b, F09c, F10a, F10b, F11b, F11c, F12, F13, F14, F15, F15a, F15c, F16, F20, F22, F23 y F24.
- **Diagrama de CI/CD:**
  - Entidades: DEV, REV y REG.
  - Procesos: P5.3, P5.4 y P5.5.
  - Almacenes: DS5, DS6, DS7 (cifrado por GitHub) y DS8.
  - Flujos: F17, F17b, F18, F19b, F25, F25b, F25c, F25d, F26, F26b, F26c, F27, F28, F29, F30, F31 y F32.
- **Límites de confianza:**
  - TB1: Internet / navegador.
  - TB2: contenedor web.
  - TB3: red interna `datos`.
  - TB4: servicios de terceros.
  - TB5: GitHub.
  - TB6: host o Mac del equipo.
  - TB7: registros externos.

## 4. Tabla de amenazas

**Composición.** Son 30 amenazas:
- **20 del catálogo canónico.**
- **6 adicionales propuestas en `security/diseño/dfd.md`, sección 8:** T-SES-02, T-DOS-02, T-DOS-03, T-ERR-01, T-IAC-03 y T-CI-02. El modelo las adopta.
- **4 propias de este modelo:**
  - T-LOG-02 y T-TLS-01 formalizan riesgos que ya estaban aceptados en la práctica.
  - T-INY-03 (caso PT-16, P1) y T-DOS-04 (sección 5.4) las propuso `pentest-plan.md`.

**Columnas de riesgo.** Impacto, Probabilidad y Prioridad son el riesgo inherente de la línea base de upstream.

| ID | STRIDE | Componente/elemento | Descripción | Impacto | Probabilidad | Prioridad | Mitigación | Estado (con PR) |
|---|---|---|---|---|---|---|---|---|
| T-AUT-01 | S | P1 Login, registro y sesión | **Fuerza bruta y enumeración de usuarios en /login.** `session.js` responde "Invalid username" o "Invalid password" según el caso (líneas 60-61). No hay límite de intentos ni bloqueo, y `PASS_RE` acepta contraseñas de 1 a 20 caracteres. Las cuentas semilla (`admin`/`Admin_123`, `user1`, `user2`) están publicadas en el README. | Alto | Alta | **Crítico** (9) | Mensaje único: "Invalid username and/or password". Rate limit por IP y por cuenta, con bloqueo progresivo. Contraseñas de al menos 8 caracteres (se recomiendan 15). Cuentas semilla solo en el laboratorio efímero. | Abierta: backlog `fix/autenticacion` (sin PR todavía), objetivo 2026-12-08 |
| T-AUT-02 | S/E | P1 Login, registro y sesión | **Acceso sin sesión a páginas privadas.** Un visitante pide `/dashboard`, `/profile`, `/contributions`, `/allocations/:id`, `/memos`, `/benefits`, `/learn` o `/research` sin una cookie válida para leer o modificar datos. Upstream ya aplica el middleware `isLoggedIn` (`app/routes/index.js`). | Alto | Baja | Medio (3) | Mantener `isLoggedIn` en toda ruta privada (denegar por defecto) y no aceptar rutas nuevas sin él. La regresión pide sin sesión las 7 páginas GET privadas y exige un 302 a `/login`; el AF autenticado (PR #12) pide `/dashboard` con un `requestor`, pero un login fallido solo da warning y el plan no falla (corrección pendiente: `failOnWarning: true` o test `stats.auth.success >= 1` con `onFail: error`, `../politica-de-bloqueo.md` §11.1). Faltan `/learn` y los POST anónimos a `/profile`, `/contributions`, `/memos` y `/benefits`. | Mitigada: control de upstream, ya vigente en `main`; el gate llega con el PR #2 (abierto; pendiente de merge) |
| T-AUT-03 | I/S | DS1.1 users | **Contraseñas en texto plano en `users.password`.** `user-dao.js:25` guarda la contraseña tal como llega y `validateLogin` la compara con `===`. La semilla de `db-reset.js` también está en claro, y P6 la imprime en DS3 (F15c). Quien lea la colección o el log (RCE, backup u operador) obtiene todas las contraseñas y puede reutilizarlas (S). | Alto | Media | Alto (6) | bcrypt con costo 12 o más, o argon2id, al registrar y al sembrar. Las contraseñas existentes se migran en el siguiente login. Se reemplaza `bcrypt-nodejs`, que está abandonado, y se deja de imprimir los usuarios sembrados. | Abierta: backlog `fix/autenticacion`, objetivo 2026-12-31 |
| T-SES-01 | S | P1 Login, registro y sesión | **Cookie de sesión débil.** `express-session` (`server.js:91-98`) usa el nombre por defecto `connect.sid` y no fija `SameSite`, `Secure`, `maxAge` ni expiración por inactividad; además tiene `saveUninitialized: true`. Esto facilita CSRF, fingerprinting y sesiones que no expiran. Lo detectan Semgrep `express-cookie-session-*` (6 WARNING) y ZAP 10054. | Alto | Media | Alto (6) | `name: "sessionId"`, `cookie: {httpOnly: true, sameSite: "lax", maxAge: 30 min}` (expiración absoluta, sin `rolling`) y `secure` con `COOKIE_SECURE=true` detrás de TLS (`server.js:121` en `e1f1449`). `saveUninitialized: false` se trata en T-DOS-03 y T-SES-02. | Mitigada: PR #10 `fix/cabeceras` (abierto; pendiente de merge). Residual: `Secure` depende de TLS (T-TLS-01) |
| T-SEC-01 | S/I | DS4 Configuración y secretos de runtime | **Secretos en el código y en los logs.** `cookieSecret` y `cryptoKey` eran literales en `config/env/all.js:8-9`. Como el repo es público, con `cookieSecret` se firman cookies con cualquier `userId`. También había una `zapApiKey` de laboratorio y una llave TLS de demo en `artifacts/cert/`, y `config/config.js:13` imprimía la configuración completa (CWE-532). | Alto | Alta | **Crítico** (9) | Respuesta: **eliminar**. Se borran del árbol los literales de `cookieSecret` y `cryptoKey`, la llave TLS de demo y la `zapApiKey`. Lo que sigue haciendo falta se mitiga: `SESSION_SECRET` y `CRYPTO_KEY` por variable de entorno; en producción la app no arranca sin secreto (fail closed). La configuración se registra con `[REDACTADO]` y un gate del job `dast` falla si los logs de `web` o `seed` contienen el secreto. Lo que queda en el historial se cubre con EXC-SEC-01 a 03. | Mitigada: PR #4 (abierto; pendiente de merge). Excepciones del historial en el issue #1 (aprobación pendiente) |
| T-INY-01 | T/E | P2.2 Contribuciones | **Inyección de código en el servidor (SSJS).** `contributions.js:32-34` ejecutaba `eval()` sobre `preTax`, `afterTax` y `roth`. `res.end(require('fs').readFileSync('/etc/passwd'))` lee archivos y `process.exit()` tumba el servicio. Desde ahí se llega a Mongo y a toda la PII. | Alto | Alta | **Crítico** (9) | Sin `eval`: validación positiva con `/^\d{1,2}$/` y `parseInt(v, 10)`. Un valor inválido muestra "Invalid contribution percentages", y la suma no puede pasar de 30. | Mitigada: PR #5 (abierto; pendiente de merge) |
| T-INY-02 | T/I/D | F11a P3.1 ↔ DS1.2 | **Inyección NoSQL con `$where` en /allocations.** `allocations-dao.js:78` concatenaba `threshold` dentro de un `$where`. `1'; return 1 == '1` devuelve las asignaciones de todos los usuarios y `0';while(true){}'` deja colgado a Mongo. | Alto | Alta | **Crítico** (9) | Consulta sin `$where`: `{userId, stocks: {$gt: n}}`, con un umbral entero entre 0 y 99 validado en el servidor (`/^\d{1,2}$/`) y en el formulario. | Mitigada: PR #5 (abierto; pendiente de merge) |
| T-XSS-01 | T/I | P3.3 Memos | **XSS almacenado y reflejado.** `swig.setDefaults({autoescape: false})` (`server.js:135`) imprimía cualquier variable sin codificar: memos, el nombre del perfil y los parámetros. `marked` 0.3.5 permitía saltarse `sanitize` (CVE-2016-10531). El script corre en el navegador de todos los usuarios, incluido el admin. | Alto | Alta | **Crítico** (9) | `autoescape: true` en todas las vistas. El filtro `safe` solo se aplica a la salida de `marked` 4.3.0 con `sanitize` (`memos.html:31`). **Pendiente:** `sanitize` está deprecado desde marked 0.7.0 (`lib/marked.cjs:351` avisa que se eliminará); hay que sanitizar esa salida con DOMPurify o sanitize-html antes de `\|safe`. Defensa en profundidad: CSP con `script-src 'self'` (PR #10). | Mitigada: PR #6 y CSP del PR #10 (abiertos; pendientes de merge). Residual: `sanitize` de marked deprecado |
| T-RED-01 | S/T | P4.2 Learn | **Redirección abierta en `/learn?url=`.** `index.js:72` hacía `res.redirect(req.query.url)`, así que un enlace con el dominio de la app llevaba a un phishing que pedía credenciales. En la línea base, ZAP 10028 lo marcó como High. | Medio | Alta | Alto (6) | Mapa fijo de clave a URL (`/learn?recurso=ira` → KHN); cualquier otro valor redirige a `/dashboard`. | Mitigada: PR #6 (abierto; pendiente de merge); ZAP 10028 en FAIL desde el PR #10 |
| T-SSRF-01 | I/E | P4.1 Research | **SSRF en /research.** `research.js:15-16` hacía `needle.get(req.query.url + req.query.symbol)` y devolvía el cuerpo. Desde el servidor se podía explorar la red interna o la metadata de una nube (169.254.169.254). | Medio | Alta | Alto (6) | URL base fija (`BASE_COTIZACIONES`, YHO). El símbolo se valida con `/^[A-Za-z0-9.^-]{1,10}$/` y se codifica con `encodeURIComponent`; si no es válido, la app responde 400 sin hacer la petición saliente. Timeout de 5 s y respuesta `text/plain`. | Mitigada: PR #6 (abierto; pendiente de merge) |
| T-CSRF-01 | T | P2.1 Perfil | **CSRF en los formularios POST.** `csurf` está comentado en `server.js` y los formularios envían `_csrf` vacío. Un sitio externo (F24) logra que la víctima envíe `POST /profile` con el `bankAcc` del atacante, o `POST /contributions`, `/memos` o `/benefits`. | Alto | Media | Alto (6) | Respuesta: **aceptar** temporalmente (EXC-DAST-04). Compensación: `SameSite=Lax` (PR #10, abierto; T-SES-01; la verifica `30-cabeceras.sh`); en una iteración siguiente, token anti-CSRF o validación de `Origin`. Ningún control automático lo verifica: ZAP 10202 no se dispara, porque reconoce el campo `_csrf` vacío como token, y ningún gate vigila el vencimiento (sección 6). | Aceptada: EXC-DAST-04 (fila en el issue #1, **aprobación pendiente**, vence 2027-03-31); caso PT-04 del pentest |
| T-IDOR-01 | I | P3.1 Asignaciones | **IDOR en `/allocations/:userId`.** `allocations.js:16-18` toma el `userId` de `req.params` y no de la sesión. Como los IDs son secuenciales (DS1.5 `counters`), cualquier empleado ve el nombre y las asignaciones de los demás. | Medio | Alta | Alto (6) | Se usa `req.session.userId` y el parámetro del URL se ignora (`allocations.js`, PR #13). No se responde 403 por desajuste, porque eso rompería `10-inyeccion.sh`, que consulta `/allocations/1` con un usuario no admin. Autorización por objeto en un middleware común. | Mitigada: PR #13 `fix/control-acceso` (abierto; pendiente de merge) |
| T-ACL-01 | E | P3.2 Beneficios | **/benefits accesible para usuarios normales.** `index.js:55-56` registra `GET` y `POST /benefits` solo con `isLoggedIn`, porque `isAdmin` está comentado. Cualquier empleado (F05b) lista a los usuarios con su ID y cambia el `benefitStartDate` de otros. | Alto | Alta | **Crítico** (9) | Middleware `isAdmin` (`isAdminUserMiddleware`) en GET y POST: un usuario autenticado sin rol de admin recibe **403** (`res.status(403)`, PR #13). Denegación por defecto y autorización en el servidor. Registrar los intentos denegados (T-LOG-01). | Mitigada: PR #13 `fix/control-acceso` (abierto; pendiente de merge) |
| T-PII-01 | I | DS1.1 users | **PII sin cifrar en MongoDB.** `ssn`, `dob`, `bankAcc` y `bankRouting` se guardan en claro (`profile-dao.js:55-66`). El cifrado de upstream está comentado y roto (`profile-dao.js:23-34`): IV de 512 bytes guardado en una variable global (`config.iv`) que se sobrescribe y no se persiste, llave de 28 bytes y AES-CBC sin autenticación. Quien llega a la colección o a su volumen lee toda la PII. | Alto | Media | Alto (6) | Cifrado por campo con AES-256-GCM, llave en un secreto (`CRYPTO_KEY`) e IV aleatorio por registro, guardado junto al dato. Evaluar la respuesta **eliminar**: no guardar el SSN completo (solo los últimos 4 dígitos). Compensación vigente: red `internal`, 27017 sin publicar (PR #8) e inyecciones cerradas (PR #5). La autenticación de Mongo se trata en T-IAC-03. | Aceptada temporalmente: propuesta EXC-PII-01 (falta agregarla al issue #1 y aprobarla), plan `fix/cifrado-pii`, vence 2027-01-31 |
| T-LOG-01 | R | P2.1 Perfil | **No hay auditoría de cambios en perfil, contribuciones y beneficios.** Solo hay `console.log` sin usuario, IP ni resultado, así que nadie puede probar quién cambió una cuenta bancaria o una fecha de beneficios (P3.2). Además, `session.js:64` registra el `userName` sin neutralizar CRLF (log forging). | Medio | Alta | Alto (6) | Logger estructurado en JSON con quién, qué, cuándo, IP y resultado para login, perfil, contribuciones, beneficios y accesos denegados. Neutralizar CR/LF y registrar en UTC. | Abierta: backlog `fix/auditoria`, objetivo 2026-12-31 |
| T-DOS-01 | D | P3.1 Asignaciones | **DoS por consulta y por ReDoS.** Un `$where` con `while(true)` deja a Mongo en un bucle (vía T-INY-02). `marked` 0.3.5 en P3.3 tenía ReDoS (CVE-2017-16114, CVE-2022-21680 y CVE-2022-21681) que bloqueaba el único hilo de Node. | Medio | Alta | Alto (6) | Se eliminó `$where` (PR #5) y `marked` subió a 4.3.0 (PR #7). Los límites de los contenedores (T-IAC-01) acotan el daño. | Mitigada: PR #5 y PR #7 (abiertos; pendientes de merge) |
| T-SCA-01 | T/E | F19 REG → P5.1 | **Dependencias vulnerables y cadena de suministro.** La línea base tenía 14 Critical, 59 High, 23 Medium y 10 Low según Grype. Había casos alcanzables (bson CVE-2020-7610, marked, express), `forever` aportaba 8 de los 12 CRITICAL de producción y las devDependencies estaban obsoletas. Fuera del SBOM, `app/assets/vendor/` sirve en todas las páginas jQuery 1.10.2 (CVE-2020-11023, en CISA KEV) y Bootstrap 3.0.0. Ni Syft, ni Grype, ni `kev_gate.sh` los ven: solo ZAP 10003 avisa (WARN). | Alto | Media | Alto (6) | Respuesta: **eliminar** `forever`, que no era alcanzable, y las devDependencies sin uso. El resto se mitiga: se subieron mongodb (3.7.4), express (4.22.3), marked (4.3.0), underscore y body-parser; `npm ci --ignore-scripts`; VEX `not_affected` para swig (CVE-2023-25345, sin parche). JS vendorizado (punto ciego del SCA, solo visible por DAST): el PR #11 sube jQuery a 3.7.1 (corrige CVE-2020-11023, en KEV) y Bootstrap a 3.4.1, con SRI verificado al descargar; Bootstrap 3 EOL queda como EXC-DAST-03. Dependabot: `dependabot.yml` en el PR #14, **no activo** (alertas desactivadas en el repo). | Mitigada: PR #7 (npm; Grype de la app en 0) y PR #11 (JS vendorizado), abiertos; pendientes de merge. Residual aceptado: swig (EXC-VEX-01) y Bootstrap 3.4.1 (EXC-DAST-03) |
| T-CI-01 | T/E | P5.1 Análisis | **Acciones de CI por tag y token con permisos de escritura.** `lint.yml` y `e2e-test.yml` de upstream usaban acciones `@v1`/`@v2`, que se pueden mover (caso tj-actions, 2025), y no declaraban `permissions`, así que el token tenía permisos de escritura. | Alto | Media | Alto (6) | Respuesta: **eliminar**. Se borraron `lint.yml`, `e2e-test.yml` y `.travis.yml` de upstream. El workflow nuevo, `devsecops.yml`, nace endurecido: acciones por SHA, imágenes por digest, `permissions: contents: read` global, `persist-credentials: false` y ningún `\|\| true`. | Mitigada: PR #3 (abierto; pendiente de merge) |
| T-IAC-01 | D | DS1.2 allocations | **Contenedores sin límites de memoria, CPU ni pids.** El compose de upstream no ponía límites en `mongo` ni en `web`. Un bucle (T-INY-01, T-INY-02) o una ReDoS se comía todo el host. KICS lo reportó como "Memory Not Limited" y "Cpus Not Limited". Anclaje en DS1.2: ver la nota de la sección 3. | Medio | Media | Medio (4) | `mem_limit`, `cpus`, `pids_limit` y `restart: unless-stopped` en `mongo` y `web`, más healthchecks. **Brecha:** solo `mem_limit` lo verifica un gate (KICS "Memory Not Limited", MEDIUM). "Cpus Not Limited" es LOW y solo avisa, y `pids_limit` no lo revisa ninguna herramienta. | Mitigada: PR #8 (abierto; pendiente de merge) |
| T-IAC-02 | E | P5.2 Build | **Imagen y contenedor inseguros (todo el contenedor web, TB2).** La imagen de upstream usaba `node:12-alpine` sobre Alpine 3.15.4 (EOSL), con 1 CRITICAL y 8 HIGH en paquetes del SO (Trivy), Node 12 EOL, sin HEALTHCHECK y con npm en runtime. El compose no usaba `cap_drop` ni `no-new-privileges` y publicaba el puerto en todas las interfaces. Tras un RCE (T-INY-01), el atacante podía modificar la app o instalar herramientas. Anclaje en P5.2: ver la nota de la sección 3. | Alto | Media | Alto (6) | `infra/Dockerfile` multietapa sobre `node:24.23.0-alpine3.24` por digest: USER 1000, código de root en solo lectura, sin npm ni npx y con HEALTHCHECK; `libssl3` 3.5.9-r2 (CVE-2026-124709, HIGH) y `zlib` 1.4-r0 (CVE-2026-4738: Critical en Grype; Trivy lo clasifica MEDIUM y no lo bloquea, solo Grype lo bloquea: por eso Grype es el segundo escáner bloqueante). En el compose: `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, red `datos` interna y puerto solo en 127.0.0.1. Mongo 4.4.29 (104 Critical y 399 High con fix) → 8.0.38 (3 High con fix, que solo vigila el gate KEV). | Mitigada: PR #8 (abierto; pendiente de merge; EXC-IAC-01 para el healthcheck de `seed`) |
| T-SES-02 | S | P1 Login, registro y sesión | **Fijación de sesión.** El login no llama a `req.session.regenerate()` (`session.js:116`), y `saveUninitialized: true` emite una sesión antes de autenticar (el PR #10 lo mantiene). Si el atacante logra plantar su cookie (por HTTP o con un XSS), la víctima inicia sesión sobre un ID que él conoce. | Alto | Baja | Medio (3) | `req.session.regenerate()` al autenticar y `saveUninitialized: false`. El `destroy()` en el logout ya existe. | Abierta: backlog `fix/autenticacion`, objetivo 2027-03-01 |
| T-DOS-02 | D | P2.1 Perfil | **ReDoS en `/profile`.** `profile.js:59` valida `bankRouting` con `/([0-9]+)+\#/`, que tiene cuantificadores anidados. Unos 30 a 40 dígitos sin `#` (body-parser admite hasta 100 kB) bloquean el hilo de Node para todos los usuarios. | Medio | Alta | Alto (6) | `/^[0-9]{1,17}#$/` (`profile.js:55`): anclada, de longitud acotada y sin cuantificadores anidados. Los límites de CPU (T-IAC-01) acotan el daño. | Mitigada: PR #5 `fix/inyeccion` (abierto; pendiente de merge); `10-inyeccion.sh` exige respuesta en menos de 5 s |
| T-DOS-03 | D | DS2 Sesiones (MemoryStore) | **Agotamiento de memoria por sesiones.** Con `saveUninitialized: true` y sin `maxAge` ni `store`, cada petición sin cookie crea una sesión en MemoryStore que no expira. `express.static` va después del middleware de sesión. Con `mem_limit: 256m` y `restart`, el ataque termina en reinicios y en la pérdida de todas las sesiones. | Medio | Alta | Alto (6) | `saveUninitialized: false` y `maxAge`; `express.static` antes de la sesión; un store con TTL (por ejemplo, Mongo con índice TTL) y rate limit. El PR #10 solo agrega `maxAge` (30 min): mantiene `saveUninitialized: true` (`server.js:127` en `e1f1449`), así que cada petición sin cookie sigue creando una sesión y la amenaza no se cierra. Compensación vigente: límites del PR #8. | Abierta: backlog (después del PR #10), objetivo 2026-12-31 |
| T-ERR-01 | I | F14b P3.1 → EMP/ATK | **Divulgación de errores.** `error.js` registra `err.stack` y pasa el objeto de error a `error-template.html` (`{{error}}`), que responde 500 con el detalle. En la línea base, `/allocations/4?threshold=ZAP` devolvía 500 (ZAP 90022). Después del PR #5 la regla ya no se dispara, pero la amenaza sigue: `/allocations/1?threshold=x` responde 500 y muestra el mensaje interno ("El umbral debe ser un entero entre 0 y 99"). | Bajo | Alta | Medio (3) | Página de error genérica con un identificador de correlación. El detalle y el stack quedan solo en el log del servidor. | Abierta: backlog `fix/errores`, objetivo 2027-03-01 |
| T-LOG-02 | R | DS3 Logs stdout | **Logs volátiles y sin protección.** Los logs viven en el stdout de los contenedores y se pierden con `docker compose down -v` o al recrearlos. Así, el operador (OPS) puede negar haber ejecutado `db-reset.js` o haber cambiado la configuración. | Medio | Baja | Bajo (2) | Respuesta: **aceptar** en el laboratorio. Si se despliega: driver de logging hacia un colector append-only fuera del host. | Aceptada: propuesta EXC-LOG-01 (falta agregarla al issue #1 y aprobarla), vence 2027-03-31 |
| T-TLS-01 | I | F01 VIS → P1 | **Credenciales, cookie y PII por HTTP sin TLS (F01, F02, F03a).** `http.createServer` escucha en el puerto 4000 sin TLS. Quien esté en la ruta lee la contraseña, la cookie de sesión y el SSN. | Alto | Baja | Medio (3) | Respuesta: **aceptar** en local y en el CI efímero, porque solo se escucha en 127.0.0.1 o dentro del runner. En un despliegue real: TLS en el proxy, HSTS (ZAP 10035 ya está en FAIL) y cookie `Secure` (`COOKIE_SECURE=true`, soportado desde el PR #10). | Aceptada: ZAP 10011 en IGNORE (propuesta EXC-DAST-07; aprobación pendiente en el issue #1; vence 2027-03-31) |
| T-IAC-03 | S/I | F09 P1 ↔ DS1.1 | **MongoDB sin autenticación ni TLS.** Mongo (4.4 en upstream; 8.0.38 desde el PR #8) arranca sin `--auth` ni `MONGO_INITDB_ROOT_*`, y la app se conecta sin credenciales (`mongodb://mongo:27017/nodegoat`). Cualquier proceso de la red `datos` (`web` tras un RCE, o `seed`) se hace pasar por la app (S), y lee y modifica todas las colecciones (I). El tráfico MongoDB wire va en claro. | Alto | Baja | Medio (3) | Usuario de aplicación con `readWrite` solo sobre `nodegoat` y credenciales por secreto (`MONGODB_URI` fuera del repo), con `--auth`. TLS interno si se despliega en más de un host. Compensación vigente: red `internal` y 27017 sin publicar (PR #8, abierto). KICS solo verifica la publicación de puertos; `internal: true` solo lo verifica la revisión manual. | Abierta: backlog `fix/cifrado-pii` (junto con T-PII-01), objetivo 2027-01-31 |
| T-CI-02 | E | P7 publicar-plataformas | **El workflow del PR se ejecuta en el runner de la Mac.** En un `pull_request` del mismo repositorio, GitHub ejecuta el `devsecops.yml` **del PR**. Un colaborador con escritura, o una cuenta comprometida, puede cambiar los pasos de `publicar-plataformas` y ejecutar código en la Mac con `DT_API_KEY` y `DD_API_KEY`. `ref: main` protege los scripts, no la definición del job. | Alto | Baja | Medio (3) | Mover el job a un `environment` con aprobación obligatoria de Sirk02, o ejecutarlo solo en `push` a `main`. Llaves de DT y DD con el mínimo privilegio. Compensación vigente: la condición `if:` del job (no corre en PR de forks ni para `dependabot[bot]`) y `ref: main` para los scripts. La revisión obligatoria no compensa: el `pull_request` corre al abrir o actualizar el PR, antes de cualquier revisión. Además, hoy `main` no tiene protección y CODEOWNERS solo existe en el PR #14 (abierto). | Abierta: backlog `fix/ci-runner`, objetivo 2027-03-01. En `46691199140` el job falló porque `scripts/publicar.sh` aún no está en `main`: `ref: main` no toma scripts del PR |
| T-INY-03 | S/T | P1 Login, registro y sesión | **Inyección de operadores NoSQL en /login y /signup.** `bodyParser.json()` (`server.js:84`) acepta objetos, y `validateLogin` (`user-dao.js:91-93`) y `getUserByUserName` (`user-dao.js:104-106`) hacen `findOne({userName})` sin tipar la entrada. `{"userName":{"$regex":"^a"},"password":"x"}` enumera usuarios a ciegas por prefijo, a partir de la diferencia entre "Invalid username" e "Invalid password" (T-AUT-01). Con `{"$ne":null}` y una contraseña conocida se entra como el primer usuario (en la semilla, el admin). Impacto Medio y no Alto: la contraseña se compara en JS con `===`, así que el operador no la salta; lo que se gana es la lista de usuarios. | Medio | Alta | Alto (6) | Tipar `userName` y `password` como string (`typeof === 'string'`; si no, 400 antes de llamar al DAO) o usar `express-mongo-sanitize`. Mensaje único (T-AUT-01). | Abierta: backlog `fix/autenticacion`, objetivo 2026-12-08 |
| T-DOS-04 | D | P3.3 Memos | **Un memo que no es string deja /memos en 500 para todos.** `memos.js:13` guarda `req.body.memo` sin validar el tipo. Un POST JSON con `{"memo":{}}`, o sin el campo (se guarda `null`), deja en DS1.4 un memo que no es string. `memos.html:31` le pasa ese valor a `marked()`, y marked 4.3.0 lanza "string expected" (`lib/marked.cjs:2422`). Cada visita a `/memos` responde 500 hasta limpiar la colección. | Medio | Alta | Alto (6) | En `addMemos`, aceptar solo `typeof memo === 'string'` con una longitud máxima (si no, 400). En la vista, no pasar a `marked()` documentos que no sean string. | Abierta: backlog `fix/validacion-tipos`, objetivo 2026-12-31 |

## 5. Resumen

**Distribución STRIDE.** La primera columna cuenta cada letra en la columna STRIDE de la tabla; la segunda, el tipo que se registró en Threat Dragon.

| Letra | Aparece en la columna STRIDE | Tipo registrado en Threat Dragon |
|---|---|---|
| S | 9 | 6 (T-AUT-01, T-AUT-02, T-SES-01, T-RED-01, T-SES-02, T-INY-03) |
| T | 8 | 6 (T-INY-01, T-INY-02, T-XSS-01, T-CSRF-01, T-SCA-01, T-CI-01) |
| R | 2 | 2 (T-LOG-01, T-LOG-02) |
| I | 10 | 8 (T-AUT-03, T-SEC-01, T-SSRF-01, T-IDOR-01, T-PII-01, T-ERR-01, T-TLS-01, T-IAC-03) |
| D | 6 | 5 (T-DOS-01, T-IAC-01, T-DOS-02, T-DOS-03, T-DOS-04) |
| E | 8 | 3 (T-ACL-01, T-IAC-02, T-CI-02) |
| **Total** | | **30** |

**Amenazas ubicadas en la matriz de riesgo:**

| Impacto \ Probabilidad | Baja | Media | Alta |
|---|---|---|---|
| **Alto** | Medio: T-AUT-02, T-SES-02, T-TLS-01, T-IAC-03, T-CI-02 | Alto: T-AUT-03, T-SES-01, T-CSRF-01, T-PII-01, T-SCA-01, T-CI-01, T-IAC-02 | **Crítico: T-AUT-01, T-SEC-01, T-INY-01, T-INY-02, T-XSS-01, T-ACL-01** |
| **Medio** | Bajo: T-LOG-02 | Medio: T-IAC-01 | Alto: T-RED-01, T-SSRF-01, T-IDOR-01, T-LOG-01, T-DOS-01, T-DOS-02, T-DOS-03, T-INY-03, T-DOS-04 |
| **Bajo** | — | — | Medio: T-ERR-01 |

**Estado por prioridad.** "Mitigada" es el estado en `e1f1449`; los PR siguen abiertos.

| Prioridad | Total | Mitigadas | Abiertas (a mitigar) | Aceptadas |
|---|---|---|---|---|
| Crítico | 6 | 5 (T-SEC-01, T-INY-01, T-INY-02, T-XSS-01, T-ACL-01) | 1 (T-AUT-01) | 0 |
| Alto | 16 | 9 (T-SES-01, T-RED-01, T-SSRF-01, T-IDOR-01, T-DOS-01, T-SCA-01, T-CI-01, T-IAC-02, T-DOS-02) | 5 (T-AUT-03, T-LOG-01, T-DOS-03, T-INY-03, T-DOS-04) | 2 (T-CSRF-01, T-PII-01) |
| Medio | 7 | 2 (T-AUT-02, T-IAC-01) | 4 (T-SES-02, T-ERR-01, T-IAC-03, T-CI-02) | 1 (T-TLS-01) |
| Bajo | 1 | 0 | 0 | 1 (T-LOG-02) |
| **Total** | **30** | **16** | **10** | **4** |

**Respuesta a "¿qué hacemos?":**
- **Mitigar:** 16 amenazas quedaron mitigadas en la rama de integración (`e1f1449`: PR #2 a #8 y #10 a #14, todos abiertos). Hay que fusionarlos antes del 2-dic-2026 a las 18:00; si no, en `main` siguen abiertas.
- **Eliminar:** es la respuesta principal de T-CI-01 (workflows de upstream borrados), T-SEC-01 (llave, `zapApiKey` y literales borrados) y T-SCA-01 (`forever` y devDependencies quitados). Para T-PII-01 se evalúa no guardar el SSN completo.
- **Aceptar:** 4 amenazas, con dueño y vencimiento (sección 6), más los residuales de T-SCA-01 (EXC-VEX-01 y EXC-DAST-03). Ninguna tiene todavía el "Aprobado" de Sirk02.
- **Transferir:** no se usa. No hay seguro ni un servicio gestionado al que pasarle el riesgo.
- **Abiertas:** 10, cada una con una rama y una fecha (sección 7). La única Crítica es T-AUT-01: `fix/autenticacion` (sin PR todavía), dentro del plazo de 7 días (2026-12-08).

## 6. Registro de riesgos aceptados

Cada aceptación tiene:
- dueño;
- aprobación del revisor (Sirk02 comenta "Aprobado" en el issue #1);
- vencimiento;
- controles compensatorios.

**Estado al 1-dic-2026.** El issue #1 ya lista EXC-DAST-02 (corregida), 03, 05 y 06, pero tiene 0 comentarios, y Sirk02 todavía no acepta la invitación de colaborador. Por lo tanto **ninguna aceptación está aprobada**, aunque el texto de `.zap/rules.tsv` y `plan.yaml` diga "Aprobó: Sirk02". Antes de la entrega, Sirk02 acepta la invitación y comenta "Aprobado" en el issue #1.

**Dónde queda registrada:**
- **DefectDojo:** se registra como *Risk Acceptance*, con la misma fecha.
- **Threat Dragon:** la versión 2.6.2 no tiene un estado "Accepted". En el JSON quedan en `Open`, con "Respuesta: Aceptar" en la mitigación.

| Registro | Amenaza | Riesgo | Justificación | Controles compensatorios | Dueño | Aprobación | Vence |
|---|---|---|---|---|---|---|---|
| EXC-DAST-04 | T-CSRF-01 | Alto (6) | El token obliga a adaptar 6 formularios POST: login, signup, profile y contributions envían un `_csrf` vacío (`login.html:117`, `signup.html:104`, `profile.html:73`, `contributions.html:91`), y memos y benefits no tienen el campo. Además rompe el login automatizado de ZAP, cuyo `loginRequestBody` envía `_csrf=` y habría que adaptar. Queda fuera del alcance de esta entrega. | `SameSite=Lax` en el PR #10 (abierto; lo verifica `30-cabeceras.sh`; baja la probabilidad a Baja: riesgo 3). Toda acción que cambia estado va por POST. La app solo corre en 127.0.0.1 o en el CI efímero. Caso PT-04 (WSTG-SESS-05). | Pablo | **Pendiente:** la fila está en el issue #1, falta el "Aprobado". **Ningún gate vigila el vencimiento:** `verificar_excepciones.sh` solo revisa las filas IGNORE, y 10202 está en WARN (`rules.tsv:13`) y sin `alertFilter` en `plan.yaml` | 2027-03-31 |
| EXC-DAST-07 (propuesta; ZAP 10011) | T-TLS-01 | Medio (3) | No hay red pública: el puerto 4000 solo escucha en 127.0.0.1 o dentro del runner efímero. | ZAP 10035 (HSTS) queda en FAIL para cuando haya TLS. KICS "Container Traffic Not Bound To Host Interface" vigila el binding. `verificar_excepciones.sh` vigila el vencimiento de la línea IGNORE. | Pablo | **Pendiente:** agregar la fila al issue #1 y obtener el "Aprobado" | 2027-03-31 |
| EXC-PII-01 (propuesta) | T-PII-01 | Alto (6) | Los datos son ficticios (semilla de laboratorio). Cifrar por campo exige gestionar llaves (V11.1.1) y migrar los datos, y no cabe en esta entrega. | Red `datos` interna sin puerto publicado (PR #8). RCE y NoSQLi cerradas (PR #5). Contenedor de Mongo `read_only` y sin capacidades. Plan `fix/cifrado-pii`: AES-256-GCM por campo y usuario de Mongo propio (T-IAC-03). | Pablo | **Pendiente:** agregar la fila al issue #1 y obtener el "Aprobado" | 2027-01-31 |
| EXC-LOG-01 (propuesta) | T-LOG-02 | Bajo (2) | Es un laboratorio sin operador real: solo el equipo tiene acceso a Docker en la Mac. | Si se despliega: colector de logs append-only fuera del host (V16.4.3). | Pablo | **Pendiente:** agregar la fila al issue #1 | 2027-03-31 |
| EXC-DAST-03 (residual de T-SCA-01; no cuenta entre las 4 aceptadas) | T-SCA-01 | Medio | Con el PR #11 solo queda Bootstrap 3.4.1 EOL (CVE-2024-6485, CVE-2025-1647), sin corrección libre y no alcanzable: no se usa el plugin *button* y los popovers tienen texto fijo. jQuery 1.10.2 (CVE-2020-11023, en KEV) **no se aceptó**: el PR #11 lo corrige con 3.7.1. | `40-librerias.sh` comprueba las versiones servidas. El `alertFilter` de `plan.yaml` baja 10003 a Low solo para `bootstrap.js`, así que otra librería vulnerable da Medium y bloquea el AF. | Pablo | **Pendiente:** la fila está en el issue #1, falta el "Aprobado" | 2027-03-31 |

**Para que el vencimiento de EXC-DAST-04 bloquee.** Hay dos caminos:
1. Extender `verificar_excepciones.sh` a las filas WARN de `rules.tsv` que llevan un ID `EXC-`.
2. Mover 10202 a un `alertFilter` comentado de `plan.yaml`, que el script ya revisa.

Hoy el conteo es 15 con tope `MAXIMO=16`: cabe una entrada más sin subir el tope.

**Excepciones del pipeline vinculadas a amenazas.** No son riesgos aceptados de amenazas, pero se trazan. Las valida `scripts/verificar_excepciones.sh`, salvo las que están en WARN sin `alertFilter`. Los IDs son los del issue #1; las propuestas EXC-DAST-07 a 09 usan los siguientes IDs libres.

| Excepción | Amenaza | Qué cubre |
|---|---|---|
| EXC-SEC-01, EXC-SEC-02 y EXC-SEC-03 | T-SEC-01 | La llave TLS de demo y la `zapApiKey`, que siguen en el historial público. El árbol ya está limpio (PR #4) |
| EXC-VEX-01 | T-SCA-01 | swig 1.4.2, CVE-2023-25345, sin parche: VEX `not_affected` porque las plantillas son estáticas |
| EXC-IAC-01 | T-IAC-02 | `seed` sin healthcheck: es un job de una sola ejecución y `service_completed_successfully` verifica que termine bien |
| EXC-DAST-02 | T-XSS-01 | CSP con `style-src 'unsafe-inline'` (ZAP 10055) por los atributos `style=` del tutorial; `script-src` queda solo en `'self'` (PR #10). `rules.tsv:12` y el issue #1 ya dicen lo mismo |
| EXC-DAST-03 | T-SCA-01 | ZAP 10003 (`alertFilter` de `plan.yaml`): Bootstrap 3.4.1 EOL, no alcanzable |
| EXC-DAST-05 y EXC-DAST-06 | T-XSS-01 | Falsos positivos verificados de ZAP 40012 y 40014 en el AF autenticado (PR #12): el ataque `;alert(1);` queda como texto codificado. Los respaldan `50-xss-memos.sh` y `20-web.sh` |
| EXC-DAST-07 (propuesta) | T-TLS-01 | ZAP 10011 en IGNORE (`rules.tsv:16`); ver el registro de arriba |
| EXC-DAST-08 (propuesta) | — | ZAP 10110 en IGNORE (`rules.tsv:18`): falso positivo por el texto `eval(` en `/tutorial` y en las librerías vendorizadas |
| EXC-DAST-09 (propuesta) | — | ZAP 10109 en IGNORE (`rules.tsv:19`): alerta informativa, no es una vulnerabilidad |
| EXC-DAST-01 | — | Falso positivo de ZAP 10099 en `/tutorial` (IGNORE en `rules.tsv` y `alertFilter` en `plan.yaml`). No corresponde a ninguna amenaza |

**Tope de excepciones.** `verificar_excepciones.sh` cuenta **15 de 16** (`MAXIMO=16`): 3 bloques de `.gitleaksignore` (EXC-SEC-01 a 03), 1 de KICS (EXC-IAC-01), 4 IGNORE de `rules.tsv` (10011, 10099, 10110 y 10109), 5 `alertFilter` de `plan.yaml` (EXC-DAST-01, 02, 03, 05 y 06) y 2 statements VEX de swig. EXC-DAST-04 está en WARN y no cuenta. EXC-PII-01 y EXC-LOG-01 son entradas del registro de riesgos, no supresiones del pipeline. Dar ID a EXC-DAST-07 a 09 no cambia el conteo, porque esas líneas IGNORE ya cuentan.

## 7. Plan de tratamiento de las amenazas abiertas

| Amenaza | Prioridad | PR o tarea | Fecha objetivo | Verificación que entra en el mismo PR |
|---|---|---|---|---|
| T-AUT-01 | Crítico | `fix/autenticacion` | 2026-12-08 | `scripts/regresiones.d/70-autenticacion.sh` (siguiente prefijo libre tras `60-control-acceso.sh`): mismo mensaje para un usuario inexistente y para una contraseña errónea, y HTTP 429 tras N intentos |
| T-INY-03 | Alto | `fix/autenticacion` | 2026-12-08 | `70-autenticacion.sh`: `POST /login` con JSON `{"userName":{"$regex":"^a"},"password":"x"}` → 400 y mensaje único. Regla Semgrep propia: `req.body.*` sin tipar que llega a `findOne`. Retest PT-16 |
| T-DOS-03 | Alto | Backlog, después del PR #10 | 2026-12-31 | `saveUninitialized: false` más la regresión "`GET /login` sin cookie no devuelve `Set-Cookie`". Hay que ajustar a la vez la prueba de cookie de `30-cabeceras.sh`, que lee el `Set-Cookie` de un `POST /login` fallido: con `saveUninitialized: false` esa cookie ya no se emite |
| T-AUT-03 | Alto | `fix/autenticacion` | 2026-12-31 | Después del signup, `users.password` empieza con `$2b$` o `$argon2id$` (lectura con `docker compose exec mongo`) |
| T-DOS-04 | Alto | `fix/validacion-tipos` | 2026-12-31 | Regresión en el job `dast`, sobre la base efímera: `POST /memos` con `{"memo":{}}` y sin el campo → 400, y `GET /memos` sigue en 200. Prueba unitaria de `addMemos` |
| T-LOG-01 | Alto | `fix/auditoria` | 2026-12-31 | Tras un `POST /profile`, `docker compose logs web` contiene un evento JSON con el usuario, la acción y el resultado |
| T-PII-01 y T-IAC-03 | Alto / Medio | `fix/cifrado-pii` | 2027-01-31 | En caja gris, `users` guarda `ssn`, `dob` y `bankAcc` cifrados, y una conexión sin credenciales a `mongo:27017` es rechazada |
| T-SES-02 | Medio | `fix/autenticacion` | 2027-03-01 | `70-autenticacion.sh`: la cookie de sesión cambia al autenticarse |
| T-ERR-01 | Medio | `fix/errores` | 2027-03-01 | Regresión `curl` con sesión a `/allocations/1?threshold=x`: página de error genérica, sin el mensaje interno ni el stack. Pasar 90022 a FAIL no sirve: ya no se dispara aunque la amenaza sigue abierta. Como `10-inyeccion.sh` busca "El umbral debe ser un entero" en esa misma respuesta, las dos pruebas se ajustan juntas (por ejemplo, con un 400 controlado para la validación del umbral) |
| T-CI-02 | Medio | `fix/ci-runner` | 2027-03-01 | `publicar-plataformas` usa un `environment` con aprobación obligatoria o solo corre en `push` a `main`. Regla Semgrep propia: job `self-hosted` alcanzable desde `pull_request`. CODEOWNERS (PR #14) asigna la revisión de `/.github/`, pero no evita que el job corra antes de esa revisión |

**Ya corregidas en `e1f1449` (salen del plan).** T-ACL-01 y T-IDOR-01 (PR #13), T-SES-01 (PR #10), T-DOS-02 (PR #5) y el JS vendorizado de T-SCA-01 (PR #11). Sus regresiones (`60-control-acceso.sh`, `30-cabeceras.sh`, `10-inyeccion.sh` y `40-librerias.sh`) pasan en `46691199140`.

**DAST autenticado en el pipeline.** El PR #12 lleva `.zap/plan.yaml` al job `dast` como gate (`exitStatus` Medium): login por formulario con el usuario efímero de la corrida, `requestor` a `/dashboard` (un login fallido solo da warning; corrección pendiente: `failOnWarning: true` o test `stats.auth.success >= 1` con `onFail: error`, `../politica-de-bloqueo.md` §11.1), spider de 15 URL o más y escaneo activo acotado a 90019, 40012, 40014 y 20019. Verifica de forma continua T-AUT-02, T-INY-01, T-XSS-01 y T-RED-01. En `46691199140` solo deja alertas Low e Info, más 40012 y 40014 marcadas como falsos positivos (EXC-DAST-05 y 06). Se fusiona después de #10 y #11; si no, el AF bloquea por 10038, 10020 y 10003.

**Tareas de gobierno antes de la entrega (2-dic-2026, 18:00).**
1. Fusionar #2 → #3 … #8 → #14 → protección de `main` → #10 → #11 → #12 → #13 (`politica-de-bloqueo.md`, sección 5). Si no se fusionan, la columna Estado se lee como "corregida en PR abierto".
2. Que Sirk02 acepte la invitación de colaborador y comente "Aprobado" en el issue #1. Agregar al issue las filas EXC-DAST-07 a 09, EXC-PII-01 y EXC-LOG-01.
3. Activar la protección de `main`: checks requeridos `secretos`, `sast`, `sca`, `pruebas`, `build`, `iac`, `dast` y `gate-final`; 1 aprobación y revisión de code owners (`.github/CODEOWNERS` del PR #14).
4. Activar Dependabot alerts y security updates en Settings (hoy desactivadas) y fusionar el `.github/dependabot.yml` del PR #14 (npm, github-actions y docker).
5. Levantar Dependency-Track y DefectDojo locales y crear `DT_URL`, `DT_API_KEY`, `DD_URL` y `DD_API_KEY`; hasta entonces `publicar-plataformas` falla.
6. Con `main` en verde, subir las demos ya preparadas en local y tomar las capturas: `demo/gate-sca` (T-SCA-01: jQuery 3.4.1 pasa Grype porque CVE-2020-11023 es Medium, pero lo bloquea el gate KEV), `demo/gate-sast` (T-INY-02: `ng-mongo-where`) y `demo/gate-secretos` (T-SEC-01: gitleaks; commit con `--no-verify`).

## 8. Árbol de ataque: "Obtener la PII de otros usuarios"

**Objetivo del atacante (ATK).** Leer el SSN, la fecha de nacimiento y la cuenta bancaria de otros empleados. Esos datos solo se muestran en el `/profile` del propio usuario (P2.1) o se leen de DS1.1 `users`.

**Leyenda:**
- **Nodos:** O son caminos alternativos; Y son pasos que se necesitan todos.
- **Colores:** rojo, abierta; verde, mitigada en la rama de integración (`e1f1449`); amarillo, aceptada.

```mermaid
flowchart TD
  R["OBJETIVO: PII de otros empleados<br/>(ssn, dob, bankAcc, bankRouting)"]
  R --> A["O: entrar como la víctima<br/>y abrir su /profile"]
  R --> B["O: leer la colección users (DS1.1)"]
  R --> C["O: reconocimiento con cuenta propia<br/>(signup abierto)"]
  A --> A1["O: obtener su contraseña"]
  A --> A2["O: obtener o fijar su sesión"]
  A1 --> H1["H1 Cuentas semilla publicadas<br/>T-AUT-01"]
  A1 --> H2["H2 Enumeración + fuerza bruta sin límite<br/>T-AUT-01"]
  A1 --> H3["H3 Phishing vía /learn?url=<br/>T-RED-01"]
  A1 --> H4["H4 Sniffing HTTP sin TLS<br/>T-TLS-01"]
  A1 --> H15["H15 Enumeración ciega con $regex<br/>en /login (JSON)<br/>T-INY-03"]
  A2 --> H5["H5 Forjar cookie con cookieSecret público<br/>T-SEC-01"]
  A2 --> H6["H6 Fijación de sesión<br/>T-SES-02"]
  A2 --> H7["H7 XSS en memos que actúa como la víctima<br/>T-XSS-01"]
  B --> B1["Y: RCE en el contenedor web<br/>+ Mongo sin autenticación"]
  B1 --> H8["H8 eval en /contributions<br/>T-INY-01"]
  B1 --> H9["H9 Mongo sin usuario ni cifrado de campo<br/>T-IAC-03 / T-PII-01 / T-AUT-03"]
  B --> H10["H10 NoSQL $where en /allocations<br/>T-INY-02"]
  B --> H11["H11 SSRF a servicios internos o metadata<br/>T-SSRF-01"]
  B --> H12["H12 Volumen, backup o log de siembra (insider)<br/>T-PII-01 / T-AUT-03"]
  C --> H13["H13 /benefits sin isAdmin: IDs y nombres<br/>T-ACL-01"]
  C --> H14["H14 IDOR /allocations/:userId<br/>T-IDOR-01"]
  H13 -. "alimenta" .-> H2
  H14 -. "alimenta" .-> H2
  H15 -. "alimenta" .-> H2
  classDef abierta fill:#fde2e2,stroke:#c00,color:#000
  classDef mitigada fill:#e3f5e1,stroke:#2a7a2a,color:#000
  classDef aceptada fill:#fff4ce,stroke:#b8860b,color:#000
  class H1,H2,H6,H9,H15 abierta
  class H3,H5,H7,H8,H10,H11,H13,H14 mitigada
  class H4,H12 aceptada
```

**Hojas, costo y caso de pentest.**
- La última columna enlaza cada hoja con su caso en `security/pentest-plan.md`.
- **Orden de ataque:** primero los caminos abiertos más baratos (prioridad P1). Después se confirma que las mitigaciones resisten una variante manual (P2 y P3).

| Hoja | Camino | Amenaza | Estado | Costo para el atacante | WSTG v4.2 | Caso del pentest |
|---|---|---|---|---|---|---|
| H1 | Entrar con `admin`/`Admin_123` o con `user1`/`User1_123` | T-AUT-01 | Abierta | Muy bajo | WSTG-ATHN-02 | PT-03 (P1) |
| H2 | Enumerar usuarios por el mensaje y probar contraseñas sin límite | T-AUT-01 | Abierta | Bajo | WSTG-IDNT-04, WSTG-ATHN-03, WSTG-ATHN-07 | PT-03 (P1) |
| H15 | `POST /login` con JSON `{"userName":{"$regex":"^a"},"password":"x"}` para enumerar usuarios por prefijo | T-INY-03 | Abierta | Bajo | WSTG-INPV-05 (subguía 05.6, NoSQL), WSTG-IDNT-04 | PT-16 (P1) |
| H13 | Con una cuenta propia, abrir `/benefits` y obtener los IDs y nombres de todos | T-ACL-01 | Mitigada (PR #13, abierto) | Muy bajo en la línea base | WSTG-ATHZ-02, WSTG-ATHZ-03 | PT-01 (P1, retest) |
| H14 | Recorrer `/allocations/1..N` con una cuenta propia | T-IDOR-01 | Mitigada (PR #13, abierto) | Muy bajo en la línea base | WSTG-ATHZ-04 | PT-02 (P1, retest) |
| H7 | Publicar un memo con un script que lee el `/profile` de quien lo abre | T-XSS-01 | Mitigada (PR #6 y CSP del PR #10, abiertos) | Bajo en la línea base | WSTG-INPV-02, WSTG-INPV-01 | PT-05 (P1, retest) |
| H6 | Plantar una cookie antes del login y reutilizarla después | T-SES-02 | Abierta | Medio (hay que plantar la cookie) | WSTG-SESS-03 | PT-06 (P2) |
| H9, H12 | Leer `users` directamente, con la PII en claro y las contraseñas sin hash; el log de `seed` imprime los usuarios sembrados | T-IAC-03, T-PII-01, T-AUT-03 | Abierta / aceptada temporalmente | Alto (requiere RCE o acceso al host) | WSTG-CRYP-04 (caja gris) | PT-07, PT-08 (P2) |
| H8 | `eval` en `/contributions` y luego `require('mongodb')` hacia `mongo:27017` | T-INY-01 (+ T-IAC-03) | Mitigada (PR #5, abierto) | Bajo en la línea base | WSTG-INPV-11 | PT-10 (P2, retest) |
| H10 | `threshold=1'; return 1 == '1` | T-INY-02 | Mitigada (PR #5, abierto) | Bajo en la línea base | WSTG-INPV-05 (subguía 05.6, NoSQL) | PT-11 (P2, retest) |
| H11 | `/research?url=` hacia la red interna o la metadata | T-SSRF-01 | Mitigada (PR #6, abierto) | Medio | WSTG-INPV-19 (contra un listener canario local) | PT-12 (P3, retest) |
| H3 | Enlace `/learn?url=` hacia un login falso | T-RED-01 | Mitigada (PR #6, abierto) | Bajo en la línea base | WSTG-CLNT-04 (por analogía) | PT-13 (P3, retest) |
| H5 | Firmar `connect.sid` con el secreto público de upstream | T-SEC-01 | Mitigada (PR #4, abierto) | Muy bajo en la línea base | WSTG-SESS-01 | PT-14 (P3, retest) |
| H4 | Capturar la contraseña o la cookie en la red | T-TLS-01 | Aceptada (solo local; aprobación pendiente) | Alto (requiere posición en la red) | WSTG-ATHN-01, WSTG-CRYP-03 | Fuera del alcance local; aplica a un despliegue real |

**Lectura del árbol:**
- **Lo que queda abierto.** En `e1f1449` el reconocimiento H13/H14 ya está cerrado (PR #13). Los caminos baratos que siguen abiertos son H1/H2 (T-AUT-01) y H15 (T-INY-03), que además alimenta a H2.
- **Qué se hace primero.** Por eso `fix/autenticacion` es lo siguiente (sección 7), y PT-03 y PT-16 van primero en el pentest; PT-01 y PT-02 quedan como retest del PR #13.
- **Rama que no entra en el árbol.** La variante de integridad no lee PII: cambiar por CSRF el `bankAcc` de la víctima (T-CSRF-01, F24). Se prueba aparte como PT-04, porque es el riesgo aceptado de mayor impacto.

## 9. Mantenimiento del modelo

**Versionado.** El modelo vive en el repositorio y se revisa por PR, como el código. Cada PR de remediación actualiza en el mismo commit:
- la columna Estado de la sección 4 (y la marca "pendiente de merge" cuando el PR se fusiona);
- el `status` de la amenaza en `nodegoat.json`, sin cambiar su `id`;
- su fila en `trazabilidad.md`.

**Revisión.** El modelo se revisa:
- cada trimestre;
- antes de cada vencimiento del registro de riesgos;
- ante un cambio de arquitectura: un flujo o límite de confianza nuevo, una dependencia que cruza TB4 o TB7, o un cambio de despliegue.

**Validación del JSON:**
1. Ejecutar `python3 -I -m json.tool security/threat-model/nodegoat.json`, que debe terminar sin error.
2. Abrirlo en Threat Dragon 2.6.2 (Open an existing threat model) para revisar los diagramas y exportar el reporte para el documento técnico.
