# Arquitectura de OWASP NodeGoat (Fase 1)

| Campo | Valor |
|---|---|
| Proyecto | Desarrollo seguro de una aplicación: Seguridad en el Desarrollo, Universidad Galileo |
| Aplicación | OWASP NodeGoat (Node.js, Express 4, MongoDB, plantillas swig), fork `PabloP150/nodegoat-devsecops` |
| Corte | `e1f1449`, cabeza de `ci/prueba-integracion` (PR #9, ensayo que no se fusiona): pipeline (#2) + PR #3 a #8 y #10 a #14, **todos abiertos**. Evidencia: corrida `46691199140` sobre ese SHA. Cuando algo cambia respecto de upstream se indica el PR. En `main` (upstream sin cambios) nada de esto rige hasta el merge. |
| Fecha | 1-dic-2026 |
| Equipo | Pablo Pineda (PabloP150, autor). Sirk02: revisor, aprobador previsto (CODEOWNER en el PR #14) y co-defensor. **Al 1-dic-2026 su invitación como colaborador sigue pendiente** y el issue #1 no tiene su comentario "Aprobado": toda aceptación de riesgo que cite este documento está pendiente. |
| Uso de IA | Redactado con apoyo de Claude Code. El equipo revisó cada dato contra el código del repositorio. |
| Documentos relacionados | [`dfd.md`](dfd.md), [`clasificacion-datos.md`](clasificacion-datos.md), [`requisitos-asvs.md`](requisitos-asvs.md), `../threat-model/`, `../politica-de-bloqueo.md`, `../excepciones.md` |

Las fuentes de los diagramas están en `diagramas/*.mmd` y los PNG para el PDF en `img/*.png`. Se renderizaron con `minlag/mermaid-cli:12.0.1`:

```bash
docker run --rm -v "$PWD/security/diseño:/data" minlag/mermaid-cli:12.0.1 -q \
  -i /data/diagramas/<nombre>.mmd -o /data/img/<nombre>.png -s 2 -b white
```

Los tres bloques Mermaid de este documento cambiaron con el corte `e1f1449` (helmet, cookie, mongo 8.0, gates nuevos): hay que regenerar `arquitectura-componentes`, `despliegue-compose` y `despliegue-ci` desde ellos.

## 1. Alcance y supuestos

| Dentro del alcance | Fuera del alcance |
|---|---|
| Código de la app: `server.js`, `app/routes`, `app/data`, `app/views`, `config/` | La seguridad interna de GitHub, npm, Docker Hub y GHCR |
| MongoDB y el contenedor de siembra `seed` (`artifacts/db-reset.js`) | finance.yahoo.com y khanacademy.org (solo se modela la interacción) |
| Imagen y despliegue: `infra/Dockerfile`, `infra/docker-compose.yml` | La Mac del equipo más allá de Docker y del runner |
| Pipeline `.github/workflows/devsecops.yml`, runner self-hosted, Dependency-Track y DefectDojo locales | Despliegue en la nube: no hay |

**Supuestos:**
- La aplicación solo corre en contenedores propios: en la Mac (`127.0.0.1`) o de forma efímera en el job `dast`. No hay TLS porque el puerto solo escucha en loopback (T-TLS-01); la cookie lleva `Secure` solo con `COOKIE_SECURE=true` (PR #10). La IGNORE 10011 de `.zap/rules.tsv` dice "Aprobó: Sirk02, issue #1", pero el issue #1 no tiene esa fila (propuesta: EXC-DAST-07) ni el "Aprobado": la aceptación está **pendiente**.
- `NODE_ENV=production` en `web` y `seed`. Así se carga `config/env/production.js`, que no inyecta el script de livereload de `development.js`.
- NodeGoat es vulnerable a propósito. El objetivo es demostrar el ciclo de detección, corrección y verificación, no eliminar todas las fallas. Las que siguen abiertas tienen ID de amenaza, PR previsto o excepción propuesta.

## 2. Vista de componentes

![Componentes](img/arquitectura-componentes.png)

```mermaid
flowchart LR
  subgraph NAV["Navegador del usuario (no confiable)"]
    UI["Páginas HTML renderizadas en el servidor<br/>7 librerías JS y CSS vendorizadas, fuera del SBOM<br/>(jQuery 3.7.1, Bootstrap 3.4.1 EOL y otras)"]
  end
  subgraph HOST["Host Docker: Mac del equipo (local) o runner ubuntu-24.04 (job dast)"]
    subgraph WEB["Contenedor web: node 24.23.0-alpine3.24, USER 1000, read_only"]
      MW["server.js - Express 4.22.3<br/>helmet 8.3.0 (CSP, X-Frame-Options, nosniff) + Permissions-Policy,<br/>body-parser 1.20.9 (json acepta objetos),<br/>express-session 1.19.0 (MemoryStore, cookie sessionId<br/>HttpOnly, SameSite=Lax, 30 min), express.static app/assets"]
      RT["app/routes/index.js<br/>isLoggedIn en rutas privadas<br/>isAdmin en /benefits (403)"]
      H["Handlers: session, profile, contributions,<br/>allocations (userId de la sesión), benefits, memos,<br/>research, learn (lista blanca), tutorial, error"]
      V["Vistas swig 1.4.2 vía consolidate 0.14.5<br/>autoescape true; memos con marked 4.3.0 sanitize"]
      D["DAOs app/data: user, profile, contributions,<br/>allocations, benefits, memos<br/>driver mongodb 3.7.4"]
      CFG["config/ (env/all.js según NODE_ENV)<br/>SESSION_SECRET y MONGODB_URI por entorno"]
    end
    subgraph DATA["Red datos (internal: true)"]
      M[("MongoDB 8.0.38 por digest<br/>BD nodegoat: users, allocations, contributions,<br/>memos, counters")]
      SEED["seed: misma imagen<br/>artifacts/db-reset.js, una sola ejecución"]
    end
  end
  YH["finance.yahoo.com<br/>/quote/SIMBOLO"]
  KH["www.khanacademy.org<br/>recurso ira"]
  UI -- "HTTP 127.0.0.1:4000" --> MW
  CFG --> MW
  MW --> RT
  RT --> H
  H --> V
  H --> D
  D -- "MongoDB wire 27017, sin TLS ni autenticación" --> M
  SEED -- "drop + insert de usuarios semilla" --> M
  H -- "needle 3.5.0, HTTPS GET, base fija,<br/>timeouts de 5 s; respuesta text/plain" --> YH
  H -. "302 Location desde mapa fijo" .-> UI
  UI -. "el navegador sigue la redirección" .-> KH
```

### 2.1 Componentes y versiones

Versiones tomadas de `package-lock.json` (lockfileVersion 2, 131 paquetes de producción), `infra/Dockerfile`, `infra/docker-compose.yml` y los archivos vendorizados.

| Capa | Componente | Versión | Rol | Nota de seguridad | Amenazas |
|---|---|---|---|---|---|
| Navegador | Librerías JS y CSS vendorizadas en `app/assets/vendor` (detalle en [2.1.1](#211-librerías-vendorizadas-fuera-del-sbom)) | jQuery 3.7.1, Bootstrap 3.4.1 y 5 más | UI | PR #11: jQuery 1.10.2 → 3.7.1 (corrige CVE-2020-11023, que está en CISA KEV) y Bootstrap 3.0.0 → 3.4.1, con SRI verificado en `VERSIONES.md`. Siguen fuera del SBOM: el hallazgo solo lo vio el DAST (ZAP 10003), punto ciego del SCA. Bootstrap 3 es EOL (CVE-2024-6485 y CVE-2025-1647, no alcanzables): EXC-DAST-03. | T-SCA-01 |
| Runtime | `node` (imagen base por digest) | 24.23.0-alpine3.24 | Proceso de la app | Sin npm, npx, corepack ni yarn en la etapa final; `libssl3`/`libcrypto3` 3.5.9-r2 y `zlib` 1.4-r0 fijados (PR #8). | T-IAC-02 |
| Web | express | 4.22.3 | HTTP en :4000 con `http.createServer` (sin TLS) | `app.disable("x-powered-by")` (PR #10; ZAP 10037 en FAIL). | T-SES-01, T-TLS-01* |
| Web | express-session | 1.19.0 | Sesión en **MemoryStore** (memoria del proceso) | PR #10: cookie `sessionId`, `httpOnly`, `sameSite: "lax"`, `maxAge` 30 min y `secure` si `COOKIE_SECURE=true`. Siguen `saveUninitialized: true` y `resave: true` (T-DOS-03). | T-SES-01, T-DOS-03* |
| Web | body-parser | 1.20.9 | `json` y `urlencoded` (`extended: false`) | Límite por defecto de 100 kB. **`json()` acepta objetos**: `req.body.userName` puede llegar como `{"$regex": ...}` y pasa sin convertir a `findOne` en `/login` y `/signup`. | T-DOS-01, T-INY-03* |
| Web | helmet | 8.3.0 | Cabeceras de seguridad | **Activo** desde PR #10: CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`. `Permissions-Policy` con un middleware propio. | T-XSS-01, T-SES-01, T-CSRF-01 (clickjacking; T-UI-01 es solo una propuesta de `dfd.md` §8.3) |
| Web | swig vía consolidate | 1.4.2 / 0.14.5 | Vistas HTML | `autoescape: true` (PR #6). swig está abandonado: CVE-2023-25345 sin parche, cubierto por VEX `not_affected` (PR #7; EXC-VEX-01, aprobación pendiente). | T-XSS-01, T-SCA-01 |
| Web | marked | 4.3.0 | Markdown de `/memos` | `sanitize: true`: opción vigente en 4.3.0 pero deprecada. ReDoS de 0.3.5 corregido (PR #7). | T-XSS-01, T-DOS-01 |
| Web | needle | 3.5.0 | HTTP saliente de `/research` | Host fijo y símbolo codificado (PR #6). No sigue redirecciones (`follow_max: 0`); `open_timeout`, `response_timeout` y `read_timeout` de 5 s (PR #6). | T-SSRF-01 |
| Web | node-esapi | 0.0.1 | `encodeForHTML(website)` en `/profile` | Contexto equivocado (URL); hoy no hay ruta que escriba `website`. Paquete abandonado. | — |
| Web | bcrypt-nodejs | 0.0.3 | **Sin usar**: las contraseñas se comparan en claro | Paquete abandonado: se reemplaza por bcrypt o argon2 y se quita de `package.json`. | T-AUT-03 |
| Datos | driver mongodb / bson | 3.7.4 / 1.1.6 | DAOs | Subido desde 2.2.36 (PR #7); es el mínimo que exige mongo 8. | T-SCA-01 |
| Datos | MongoDB | 8.0.38 (`mongo:8.0@sha256:479e…`) | Colecciones `users`, `allocations`, `contributions`, `memos`, `counters` | PR #8: sale de 4.4.29 (EOL; Grype: 104 Critical y 399 High con fix). **Sin autenticación**; solo accesible desde la red `datos` (`internal: true`). El job `iac` la escanea con Grype y solo bloquea KEV: quedan 3 High con fix (js-yaml 3.13.1 de mongosh). | T-PII-01, T-AUT-03, T-IAC-02, T-SCA-01 (residual) |
| Externo | finance.yahoo.com | — | Cotizaciones de `/research` | La respuesta se reenvía como `text/plain; charset=utf-8` (PR #6) y con `nosniff` (PR #10): el navegador no interpreta el HTML del tercero en el origen de la app. | T-SSRF-01, T-XSS-01 |
| Externo | khanacademy.org | — | Destino único de `/learn?recurso=ira` | El navegador llega por un 302 con destino fijo. | T-RED-01 |

#### 2.1.1 Librerías vendorizadas (fuera del SBOM)

| Archivo en `app/assets/vendor/` | Componente | Versión | Cómo se identificó | purl para el SBOM manual | Lo detecta hoy |
|---|---|---|---|---|---|
| `jquery.min.js` | jQuery | 3.7.1 (PR #11) | Cabecera `/*! jQuery v3.7.1` y SRI en `VERSIONES.md` | `pkg:npm/jquery@3.7.1` | Regresión `40-librerias.sh`; ZAP 10003 ya no lo reporta |
| `bootstrap/bootstrap.js`, `bootstrap.css` | Bootstrap | 3.4.1 (PR #11) | Cabecera `Bootstrap v3.4.1` y SRI en `VERSIONES.md` | `pkg:npm/bootstrap@3.4.1` | ZAP 10003 (WARN en el baseline, Low en el AF por EXC-DAST-03); regresión `40-librerias.sh` |
| `bootstrap/bootstrap-tour.js`, `bootstrap-tour.css` | bootstrap-tour | 0.8.0 | Cabecera `bootstrap-tour - v0.8.0` | `pkg:npm/bootstrap-tour@0.8.0` | Nada |
| `chart/morris-0.4.3.min.js` | Morris.js | 0.4.3 | Nombre del archivo | `pkg:npm/morris.js@0.4.3` | Nada |
| `chart/raphael-min.js` | Raphaël | 2.1.0 | Cadena `Raphaël 2.1.0` | `pkg:npm/raphael@2.1.0` | Nada |
| `html5shiv.js` | html5shiv | 3.6.2 | Cabecera `HTML5 Shiv v3.6.2` | `pkg:npm/html5shiv@3.6.2` | Nada |
| `theme/font-awesome/` | Font Awesome | 4.0.1 | `?v=4.0.1` en `font-awesome.min.css` | `pkg:npm/font-awesome@4.0.1` | Nada |

Además hay un tema CSS sin versión (`theme/sb-admin.css`). Para cerrar R26, estos componentes tienen que entrar al SBOM: como componentes CycloneDX escritos a mano con su purl y unidos al de Syft con `cyclonedx merge`, o escaneando `app/assets` con retire.js.

### 2.2 Cadena de middleware (orden en `server.js`)

`MongoClient.connect` → `app.disable("x-powered-by")` → `helmet` → `Permissions-Policy` → `serve-favicon` → `body-parser` (json, urlencoded) → `express-session` → motor de vistas swig → `express.static(app/assets)` → rutas (`app/routes/index.js`) → `ErrorHandler` (`app/routes/error.js`).

Consecuencias:
- helmet va primero (PR #10): todas las respuestas, estáticos incluidos, llevan las cabeceras. `login.html:148` conserva un `<script>` inline que la CSP bloquea (ver [`requisitos-asvs.md` §5](requisitos-asvs.md#5-observaciones-de-verificación)).
- `express.static` va **después** de la sesión. Con `saveUninitialized: true`, cada petición sin cookie (estáticos incluidos) crea una sesión en MemoryStore (T-DOS-03).
- `bodyParser.json()` va antes de las rutas y ningún handler convierte `userName` a string: un POST con `Content-Type: application/json` entrega objetos a los DAOs (T-INY-03*).
- Fail closed (PR #4): con `NODE_ENV=production` y sin `SESSION_SECRET`, la app termina con `exit 1`. En desarrollo usa un secreto aleatorio por arranque.
- Swig recibe `autoescape: true` después de registrar las rutas pero antes de `listen`; consolidate compila cada plantilla en su primer render, así que aplica a todas las vistas. Lo demuestran las regresiones XSS de `20-web.sh` y `50-xss-memos.sh`, que fallan cerrado.

### 2.3 Rutas, handlers y datos

| Ruta | Método | Middleware | Handler | Colecciones | Entrada del usuario | Estado en `e1f1449` | Amenazas |
|---|---|---|---|---|---|---|---|
| `/` | GET | — (redirige a /login sin sesión) | `session.displayWelcomePage` | users | — | — | T-AUT-02 |
| `/login` | GET, POST | — | `session.handleLoginRequest` | users | userName, password (urlencoded o JSON) | Mensajes distintos para usuario y contraseña; sin rate limit ni bloqueo; comparación en claro; **no** regenera el ID de sesión. `userName` llega sin convertir a `findOne({userName})`: con JSON `{"userName":{"$regex":"^adm"},"password":"x"}` se enumeran usuarios (sin bypass, porque `comparePassword` usa `===`). | T-AUT-01, T-AUT-03, T-SES-02*, T-INY-03* |
| `/signup` | GET, POST | — | `session.handleSignup` | users, counters, allocations | userName, firstName, lastName, password, verify, email | `PASS_RE = /^.{1,20}$/` (acepta 1 carácter); guarda la contraseña en claro; sí regenera la sesión. `getUserByUserName` recibe `userName` sin convertir ("User name already in use" sirve de oráculo). | T-AUT-01, T-AUT-03, T-INY-03* |
| `/logout` | GET | — | `session.displayLogoutPage` | (sesión) | — | `req.session.destroy` | — |
| `/dashboard` | GET | `isLoggedIn` | `session.displayWelcomePage` | users | — | — | T-AUT-02 |
| `/profile` | GET, POST | `isLoggedIn` | `profile.js` | users (`$set`) | firstName, lastName, ssn, dob, address, bankAcc, bankRouting | userId de la sesión. PII en claro. `bankRouting` con `/^[0-9]{1,17}#$/` (PR #5; antes ReDoS). Sin token CSRF (el campo `_csrf` va vacío; `SameSite=Lax` mitiga en parte). firstName se refleja en `<a href="{{firstNameSafeString}}">` (contexto URL; la CSP impide ejecutar `javascript:`). | T-PII-01, T-CSRF-01, T-DOS-02*, T-XSS-01 |
| `/contributions` | GET, POST | `isLoggedIn` | `contributions.js` | contributions, users | preTax, afterTax, roth | `eval()` eliminado; enteros `^\d{1,2}$` (PR #5) | T-INY-01, T-CSRF-01 |
| `/benefits` | GET, POST | `isLoggedIn`, `isAdmin` | `benefits.js` | users | userId, benefitStartDate | PR #13: sin rol de admin (leído de la BD) responde **403** en GET y POST | T-ACL-01, T-CSRF-01 |
| `/allocations/:userId` | GET | `isLoggedIn` | `allocations.js` | allocations, users | threshold (el `userId` de la URL se ignora) | `$where` eliminado; umbral entre 0 y 99 (PR #5). PR #13: el userId sale de `req.session`. | T-INY-02, T-IDOR-01 |
| `/memos` | GET, POST | `isLoggedIn` | `memos.js` | memos | memo (Markdown) | autoescape + `marked(...)\|safe` con sanitize; los memos son visibles para todos los autenticados (diseño de la app). `memo` no se valida como string (T-DOS-04 del modelo). | T-XSS-01 |
| `/learn` | GET | `isLoggedIn` | `index.js` (inline) | — | recurso | Mapa fijo `{ira: khanacademy}`; cualquier otro valor va a `/dashboard` (PR #6) | T-RED-01 |
| `/research` | GET | `isLoggedIn` | `research.js` | — | symbol | Base fija `https://finance.yahoo.com/quote/`; símbolo validado contra `^[A-Za-z0-9.^-]{1,10}$` y codificado; timeouts de 5 s; respuesta `text/plain` (PR #6) | T-SSRF-01, T-XSS-01 |
| `/tutorial/*` | GET | — | `tutorial.js` | — | — | Público y estático; contenido de ataque de ejemplo que va dentro de la imagen (R27) | — |
| Estáticos | GET | `express.static` | `app/assets` | — | — | JS vendorizado fuera del SBOM (Bootstrap 3 EOL) | T-SCA-01 |
| Errores | — | `error.js` | `error-template.html` | — | — | Muestra `{{error}}` (autoescapado) al usuario y registra `err.stack` | T-ERR-01* |

\* Amenaza adicional al catálogo base, en [`dfd.md` §8](dfd.md#8-amenazas-propuestas-fuera-del-catálogo-base). T-DOS-04 la agregó el modelo (`../threat-model/amenazas.md`). El clickjacking se traza a T-CSRF-01: T-UI-01 es solo una propuesta de `dfd.md` §8.3 y no está entre las 30 amenazas del modelo.

## 3. Despliegue

### 3.1 Contenedores (`infra/docker-compose.yml`)

Es el mismo archivo para el despliegue local y para el job `dast`:

```bash
SESSION_SECRET=$(openssl rand -hex 32) NODEGOAT_IMAGE=nodegoat:local \
  docker compose -f infra/docker-compose.yml up -d --wait
```

![Despliegue con compose](img/despliegue-compose.png)

```mermaid
flowchart LR
  USR["Navegador / ZAP / curl<br/>en el mismo host"]
  subgraph HOST["Host Docker: Mac del equipo o runner ubuntu-24.04"]
    LO["127.0.0.1:NG_PORT (4000)<br/>no escucha en otras interfaces"]
    subgraph NWEB["red web (bridge, con salida a Internet)"]
      WEB["web: NODEGOAT_IMAGE<br/>NODE_ENV=production, SESSION_SECRET obligatorio<br/>read_only, tmpfs /tmp, cap_drop ALL, no-new-privileges<br/>256m, 0.5 CPU, 100 pids, healthcheck GET /login<br/>conectado también a la red datos"]
    end
    subgraph NDATOS["red datos (internal: true, sin salida a Internet)"]
      MONGO["mongo: 8.0.38 por digest, user 999:999<br/>read_only, tmpfs /tmp, cap_drop ALL, no-new-privileges<br/>512m, 1 CPU, 200 pids, healthcheck mongosh ping"]
      SEED["seed: NODEGOAT_IMAGE<br/>node artifacts/db-reset.js, restart no<br/>sin healthcheck (EXC-IAC-01) y sin límites"]
      VOL[("volumen mongo-data")]
    end
  end
  YH["finance.yahoo.com"]
  USR -- "HTTP" --> LO
  LO --> WEB
  WEB -- "27017" --> MONGO
  SEED -- "27017" --> MONGO
  MONGO --- VOL
  WEB -- "HTTPS saliente /research" --> YH
  MONGO -. "1. service_healthy" .-> SEED
  SEED -. "2. service_completed_successfully" .-> WEB
```

**Qué escáner analiza cada artefacto (job `iac`):**
- `infra/Dockerfile`: hadolint, Checkov (`--framework dockerfile`) y Trivy config.
- Imagen de la app (`imagen/nodegoat.tar`): Trivy imagen, Grype como segundo escáner bloqueante (PR #8) y gate KEV.
- `infra/docker-compose.yml`: **solo KICS** (`--type Dockerfile,DockerCompose,Ansible`). Checkov no tiene framework para compose y Trivy config no lo analiza.
- Imagen de `mongo` (la lee del compose): Grype + gate KEV (PR #2). Solo bloquea KEV con fix.

**Controles del Dockerfile** (imagen de `web` y `seed`):

| Control | Detalle | Lo verifica | Amenaza |
|---|---|---|---|
| Usuario no root | `USER 1000:1000` numérico | hadolint DL3066, Checkov `CKV_DOCKER_3`, Trivy config | T-IAC-02 |
| Healthcheck de la imagen | `HEALTHCHECK` con GET `/login` | Checkov `CKV_DOCKER_2`, Trivy config | T-IAC-02 |
| Base fijada | `node:24.23.0-alpine3.24@sha256:da56…` | Revisión manual; Trivy y Grype sobre el resultado | T-IAC-02 |

**Controles del compose** (por servicio):

| Control | web | mongo | seed | Lo verifica | Amenaza |
|---|---|---|---|---|---|
| Imagen fijada | `NODEGOAT_IMAGE` (`nodegoat:<sha>` en CI) | `mongo:8.0@sha256:479e…` (8.0.38) | igual que web | Grype + KEV sobre mongo; Trivy y Grype sobre la de la app | T-IAC-02, T-SCA-01 |
| Usuario no root | Lo fija el Dockerfile | `user: "999:999"` | Lo fija el Dockerfile | Revisión manual | T-IAC-02 |
| Sistema de archivos de solo lectura | `read_only` + `tmpfs /tmp` | `read_only` + `tmpfs /tmp` | `read_only` | KICS | T-IAC-02 |
| Capacidades | `cap_drop: [ALL]`, `no-new-privileges` | igual | igual | KICS | T-IAC-02 |
| Límites de recursos | 256m, 0.5 CPU, 100 pids | 512m, 1.0 CPU, 200 pids | **sin límites** (ver la nota) | KICS (en `seed`, silenciado por el `ignore-block`) | T-IAC-01 |
| Healthcheck | GET `/login` = 200 | `mongosh` `db.adminCommand('ping')` | no (EXC-IAC-01, vence 2027-03-31, aprobación pendiente) | KICS | T-IAC-02 |
| Exposición de red | `127.0.0.1:${NG_PORT:-4000}:4000` | sin `ports`; solo red `datos` | solo red `datos` | KICS, revisión manual | T-IAC-02 |
| Secreto de sesión | `${SESSION_SECRET:?...}`: compose no arranca sin él | — | — | gitleaks, Semgrep `ng-secreto-en-config` | T-SEC-01 |
| Arranque ordenado | `depends_on: seed: service_completed_successfully` | — | `depends_on: mongo: service_healthy` | `up --wait` en el job dast | — |

**Nota sobre `seed` y EXC-IAC-01.** EXC-IAC-01 solo cubre "seed sin healthcheck", pero el `# kics-scan ignore-block` silencia el bloque entero y también oculta que `seed` no tiene `mem_limit`, `cpus` ni `pids_limit`. Corrección que no suma excepciones: agregar esas 3 líneas a `seed`. Si no, hay que ampliar el texto de EXC-IAC-01 en el issue #1 y en el compose.

**Brechas del despliegue:**
- MongoDB no tiene autenticación ni TLS. La mitigación es de red (`internal: true`), y la amenaza T-IAC-03 lo deja registrado.
- La imagen de mongo tiene 3 High con fix (js-yaml 3.13.1 de mongosh) que no bloquean: sobre ella solo rige el gate KEV.
- La red `web` tiene salida a Internet sin lista blanca de egress. Hoy solo la necesita `/research`. Es defensa en profundidad pendiente para T-SSRF-01 (ASVS V13.2.4).

### 3.2 Imagen (`infra/Dockerfile`)

| Decisión | Detalle | Verificación |
|---|---|---|
| Multi-stage | La etapa `deps` hace `npm ci --omit=dev --ignore-scripts`; la final copia `node_modules`, `server.js`, `app/` completo y `artifacts/db-reset.js`. Eso mete en producción `app/views/tutorial` (origen de las IGNORE 10099 y 10110) y `db-reset.js` (borra todas las colecciones y crea `admin`/`Admin_123`): R27 queda en Parcial. | hadolint, Trivy imagen |
| Base mínima fijada | `node:24.23.0-alpine3.24@sha256:da56…` (índice multi-arch: amd64 en el runner, arm64 en la Mac) | Revisión manual, Trivy imagen |
| Superficie mínima | Se borran npm, npx, corepack y yarn; los archivos quedan como propiedad de root (el proceso no puede reescribir su código) | Trivy imagen (CVE de npm fuera) |
| Parche del SO | `libssl3`/`libcrypto3` 3.5.9-r2 (CVE-2026-124709, HIGH, lo detectó Trivy) y `zlib` 1.4-r0 (CVE-2026-4738: Critical en Grype; Trivy lo clasifica MEDIUM y no lo bloquea, **solo Grype lo bloquea**) | Trivy imagen: 0 HIGH/CRITICAL. Grype imagen: 0 Critical/High con fix. |
| Usuario | `USER 1000:1000` numérico | hadolint DL3066, Checkov `CKV_DOCKER_3`, Trivy config |
| HEALTHCHECK | GET `/login` | Checkov `CKV_DOCKER_2` |
| `.dockerignore` | Excluye `.git`, `.github`, `node_modules`, `test`, `infra`, `security`, `docs`, `.zap`, `.semgrep`, `scripts`, `artifacts/cert`, `*.md`, `*.key`, `*.pem`, `.env*` | revisión manual |

### 3.3 CI/CD (GitHub Actions y runner self-hosted)

![Despliegue del pipeline](img/despliegue-ci.png)

```mermaid
flowchart LR
  subgraph REGS["Registros externos: cadena de suministro"]
    DH["Docker Hub y GHCR<br/>herramientas, base y mongo por digest"]
    NPM["registry.npmjs.org<br/>npm ci --ignore-scripts con lockfile"]
    ACT["Acciones de GitHub<br/>fijadas por SHA"]
  end
  subgraph GH["GitHub: PabloP150/nodegoat-devsecops"]
    EV["Eventos: PR hacia main, push a main,<br/>cron 07:00 UTC, workflow_dispatch"]
    subgraph GHA["GitHub Actions devsecops.yml, runners ubuntu-24.04, permissions contents read"]
      SEC["secretos<br/>gitleaks"]
      SAST["sast<br/>semgrep --test y scan"]
      SCA["sca<br/>Syft SBOM, Grype + VEX,<br/>KEV, licencias"]
      PRU["pruebas<br/>jshint"]
      BUILD["build<br/>docker build + SBOM de imagen"]
      IAC["iac<br/>hadolint, Checkov, KICS, Trivy config e imagen,<br/>Grype imagen, KEV app y mongo, excepciones"]
      DAST["dast<br/>compose efímero, 34 regresiones curl,<br/>ZAP baseline, ZAP AF autenticado,<br/>secretos fuera de los logs"]
      PUB["publicacion<br/>needs las 7, if always<br/>reporte consolidado"]
      GATE["gate-final<br/>needs las 7, if always<br/>falla si alguna no es success"]
    end
    CS[("Code scanning<br/>SARIF por herramienta")]
    ART[("Artefactos del run<br/>imagen.tar 1 día, rep-* 7 días,<br/>devsecops-reportes 30 días")]
    SECR[("GitHub Secrets: vacío<br/>previstos DT_URL, DT_API_KEY,<br/>DD_URL, DD_API_KEY")]
  end
  subgraph MAC["Mac del equipo"]
    RUN["runner self-hosted devsecops-local (online)<br/>job publicar-plataformas, no es gate<br/>publicar.sh de main, pasos del workflow del PR<br/>hoy falla: main sin publicar.sh"]
    DT[("Dependency-Track<br/>pendiente de levantar")]
    DD[("DefectDojo<br/>pendiente de levantar")]
  end
  DH -- "pull por digest" --> GHA
  NPM -- "paquetes del lockfile" --> GHA
  ACT -- "uses por SHA" --> GHA
  EV --> SEC
  EV --> SAST
  EV --> SCA
  EV --> PRU
  SEC --> BUILD
  SAST --> BUILD
  SCA --> BUILD
  BUILD -- "imagen.tar" --> ART
  ART -- "imagen.tar" --> IAC
  ART -- "imagen.tar" --> DAST
  SEC -- "SARIF" --> CS
  SAST -- "SARIF" --> CS
  SCA -- "SARIF" --> CS
  IAC -- "SARIF" --> CS
  PUB -- "devsecops-reportes-SHA" --> ART
  IAC --> GATE
  DAST --> GATE
  PRU --> GATE
  GATE ~~~ PUB
  PUB -. "needs: publicacion en success" .-> RUN
  ART -- "HTTPS, descarga de reportes" --> RUN
  SECR -- "variables del step" --> RUN
  RUN -- "POST /api/v1/bom, X-Api-Key" --> DT
  RUN -- "POST /api/v2/reimport-scan/, Token" --> DD
  GATE -. "check requerido del PR" .-> EV
```

| Job | Runner | needs | Qué hace | Gate (bloquea si…) | Permisos del token | Resultado en `46691199140` |
|---|---|---|---|---|---|---|
| `secretos` | ubuntu-24.04 | — | gitleaks sobre el rango del PR (`base..head`) o sobre el historial alcanzable (`--full-history`) | cualquier secreto no excepcionado (`--exit-code 1`) | `contents: read`, `security-events: write` | success: 0 hallazgos (5 históricos excepcionados en EXC-SEC-01..03) |
| `sast` | ubuntu-24.04 | — | `semgrep --test .semgrep/reglas` + scan con `.semgrep/reglas`, `p/javascript`, `p/nodejs`, `p/expressjs`, `p/secrets` | severidad ERROR (`--severity ERROR --error`) o falla una prueba de regla propia | igual | success: 0 ERROR; 4 WARNING (`express-cookie-session-no-domain`, `-no-expires`, `-no-path`, `-no-secure`) |
| `sca` | ubuntu-24.04 | — | `npm ci --omit=dev --ignore-scripts`; SBOM CycloneDX 1.6 (Syft, solo manifiestos JavaScript); Grype con VEX | KEV con fix; High/Critical con fix (`--fail-on high --only-fixed`); licencia prohibida | igual | success: Grype 0 (swig, por VEX); 0 licencias prohibidas |
| `pruebas` | ubuntu-24.04 | — | jshint con la versión del lockfile | error de lint | `contents: read` | success |
| `build` | ubuntu-24.04 | secretos, sast, sca | `docker build --pull -f infra/Dockerfile`; `docker save`; SBOM de la imagen | falla del build | `contents: read` | success |
| `iac` | ubuntu-24.04 | build | hadolint; Checkov `dockerfile ansible` y `github_actions`; KICS (único que analiza compose); Trivy config; Trivy imagen (VEX + `.trivyignore`); KEV sobre la imagen de la app y la de mongo (PR #2); Grype imagen como segundo escáner (PR #8); `verificar_excepciones.sh` | hadolint ≥ warning; cualquier check de Checkov o Checkov sin recursos; KICS ≥ Medium; Trivy HIGH/CRITICAL; KEV con fix; Grype High/Critical con fix; excepción sin "Aprobó:", vencida o por encima del tope | `contents: read`, `security-events: write` | success: hadolint 0; Checkov `dockerfile` 48/0 y `github_actions` 308/0; KICS 0 Medium o más (1 INFO); Trivy 0; Grype 0 con fix; excepciones 15 (tope 16) |
| `dast` | ubuntu-24.04 | build | Credenciales efímeras (`SESSION_SECRET` y `ZAP_AUTH_PASS` enmascarados); compose endurecido; usuario de prueba; 34 regresiones curl (fallan cerrado sin credenciales); ZAP baseline con `.zap/rules.tsv`; ZAP AF autenticado con `.zap/plan.yaml` (PR #12: login por formulario, `requestor` a `/dashboard`, spider ≥ 15 URLs, activo acotado a 90019, 40012, 40014 y 20019); gate de secretos en los logs de `web` y `seed`; artefacto solo si la redacción terminó bien | regresión que falla; regla del baseline en FAIL; AF con spider corto o alerta Medium o más (un login fallido del `requestor` solo da warning: `../politica-de-bloqueo.md` §11.1); `SESSION_SECRET` o `cookieSecret` en los logs | `contents: read` | success: 34 regresiones pasan; baseline 0 FAIL; AF solo Low e Info más 40012/40014 como falsos positivos (EXC-DAST-05/06) |
| `publicacion` | ubuntu-24.04 | las 7 (`if: always()`) | Resumen de la corrida y artefacto `devsecops-reportes-<sha>` (30 días) | — | `contents: read` | success |
| `publicar-plataformas` | **self-hosted** `devsecops-local` (Mac) | publicacion = success | `scripts/publicar.sh`: SBOM a Dependency-Track, reportes a DefectDojo (`reimport-scan`) | no es gate ni check requerido | `contents: read`; usa `DT_*`/`DD_*` de GitHub Secrets | **failure** (ver abajo) |
| `gate-final` | ubuntu-24.04 | las 7 (`if: always()`) | `jq -e 'to_entries \| all(.value.result == "success")'` | cualquier etapa que no sea success (un skipped no cuenta como verde) | `contents: read` | success |

**Demostración de los gates.** Preparada en local y sin subir hasta que `main` esté en verde: `demo/gate-sca` (jQuery 3.4.1 por npm: Grype `--fail-on high` lo deja pasar porque CVE-2020-11023 es Medium, y lo bloquea el gate KEV), `demo/gate-sast` (`$where` con `req.query` → `ng-mongo-where`) y `demo/gate-secretos` (token falso de alta entropía → gitleaks; commit con `--no-verify` para saltar el pre-commit).

**Cómo viaja la imagen:**
- No se publica en ningún registro de contenedores. `build` la guarda con `docker save` como artefacto `imagen` (retención de 1 día) y `iac` y `dast` la descargan.
- El único cruce con registros es de entrada: las imágenes de herramientas, la base y `mongo`, por digest; los paquetes npm del lockfile; y las acciones, por SHA.

**Controles del runner self-hosted:**
- **Control principal frente a forks:** el ajuste del repositorio `approval_policy = all_external_contributors` (verificado por API el 1-dic-2026): un PR de un colaborador externo no ejecuta workflows hasta que alguien con permisos lo apruebe.
- El `if:` del job (solo PR del mismo repositorio, nunca `dependabot[bot]`) es una defensa secundaria: en `pull_request` el workflow sale del propio PR y quien lo abre puede editarlo.
- `publicar.sh` sale de `main` (`checkout` con `ref: main`), pero los pasos del job los define el workflow del PR (T-CI-02). Mitigación propuesta: un environment con revisores requeridos, o ejecutar el job solo en `push` a `main` o vía `workflow_run`.
- La exclusividad de la etiqueta la da el registro del runner (`mac-pablo-devsecops`, labels `["devsecops-local"]`, online); `.github/actionlint.yaml` solo la declara para actionlint. Recibe reportes como artefacto, no el código del PR (`persist-credentials: false`).
- `sha_pinning_required` está en `false`: el pinning por SHA hoy solo lo vigila la regla Semgrep `gha-accion-sin-sha`.

**Estado de la publicación a Dependency-Track y DefectDojo.** No funciona desde el pipeline: en `46691199140`, `publicar-plataformas` terminó en failure porque `scripts/publicar.sh` todavía no está en `main` (#2 sin fusionar) y los secretos `DT_URL`, `DT_API_KEY`, `DD_URL` y `DD_API_KEY` no se han creado. DT y DD tampoco están levantados todavía en la Mac. Falta: levantarlos, crear los 4 secretos y fusionar #2; mientras tanto, el respaldo es `scripts/publicar.sh --dir <carpeta con devsecops-reportes-<sha>>` desde la Mac, con la respuesta de DT y DD como evidencia.

**Guardrails del repositorio** (detalle en `../politica-de-bloqueo.md`), con su estado al 1-dic-2026:
- Protección de `main`: **pendiente** hasta fusionar. Prevista: checks requeridos `secretos`, `sast`, `sca`, `pruebas`, `build`, `iac`, `dast` y `gate-final`; 1 aprobación y revisión de code owners.
- PR #14 `chore/guardrails` (abierto): `.github/CODEOWNERS` (PabloP150 y Sirk02), `.github/dependabot.yml` (npm `/`, github-actions `/`, docker `/infra`), plantilla de PR, plantilla de issue de aceptación de riesgo y `.pre-commit-config.yaml` (`gitleaks-docker` v8.30.1 y `semgrep` v1.187.0).
- La aprobación de Sirk02 no puede darse hasta que acepte la invitación como colaborador.
- Secret scanning y push protection: activos (verificado por API).
- Dependabot alerts y security updates: desactivados en Settings al 1-dic-2026; hay que activarlos al fusionar el PR #14.

## 4. Decisiones de seguridad de la arquitectura

| Principio | Decisión | Dónde | Requisito ASVS 5.0 |
|---|---|---|---|
| Fail closed | La app no arranca sin `SESSION_SECRET` en producción, y compose tampoco (`:?`). Los gates no usan `\|\| true` ni `continue-on-error` (regla propia `gha-gate-silenciado`). Las regresiones fallan si faltan las credenciales y el artefacto DAST solo se sube si la redacción terminó bien. Excepción conocida: un login fallido del AF solo da warning (`../politica-de-bloqueo.md` §11.1). | `server.js`, compose, workflow | V13.3.1 (parcial: variables de entorno, no una solución de gestión de secretos) |
| Mínimo privilegio | Contenedores no root, `cap_drop ALL`, solo lectura. Token del CI con `contents: read`. Llaves de DT/DD previstas solo para el job del runner local (sin crear; los pasos de ese job los define el PR: T-CI-02). | infra/, workflow | V13.3.2 (parcial), V15.2.3 (parcial) |
| Segmentación | MongoDB en la red `internal`, sin puerto publicado. La app solo escucha en loopback del host. | compose | V13.2.1 (parcial) |
| Lista blanca en lugar de lista negra | `/learn` con mapa clave→URL; `/research` con host fijo y símbolo validado; contribuciones, umbral y `bankRouting` con regex acotadas. Falta tipar `userName` como string (T-INY-03). | `index.js`, `research.js`, `contributions.js`, `profile.js`, `allocations-dao.js` | V3.7.2, V1.3.6, V2.2.1 |
| Autorización en el servidor | `isAdmin` lee el rol de la BD y responde 403; `/allocations` usa el usuario de la sesión (PR #13). | `index.js`, `session.js`, `allocations.js` | V8.2.1, V8.2.2, V8.3.1 |
| Defensa en profundidad | Autoescape (PR #6) + CSP `script-src 'self'`, `nosniff`, `frame-ancestors 'none'` y cookie `HttpOnly`/`SameSite=Lax` (PR #10). Dos escáneres sobre la imagen (Trivy y Grype) y KEV como criterio aparte de la severidad. | `server.js`, workflow | V1.2.1, V3.4.3 (parcial), V3.3.2 |
| Eliminar antes que mitigar | Se quitan `forever` y las devDependencies vulnerables (PR #7), la llave TLS de demo y la `zapApiKey` (PR #4), y los workflows de upstream (PR #3) | repo | V15.2.1, V13.3.1 |
| Componentes mantenidos | helmet 8 activo, mongo 8.0, jQuery 3.7.1. Quedan sin mantenimiento swig, bcrypt-nodejs, node-esapi y Bootstrap 3; csurf, si se usa para T-CSRF-01, está deprecado. | `package.json`, compose, `app/assets/vendor` | V15.2.1 (parcial) |

## 5. Brechas abiertas de arquitectura

| Brecha | Componente | Amenaza | Plan |
|---|---|---|---|
| Contraseñas en claro | `user-dao.js`, `db-reset.js` | T-AUT-03 | Backlog: bcrypt o argon2 (no `bcrypt-nodejs`) |
| PII sin cifrar | `profile-dao.js` | T-PII-01 | Pendiente de aceptación: propuesta EXC-PII-01 (sin fila en el issue #1; vence 2027-01-31). Plan: AES-256-GCM con `CRYPTO_KEY` por entorno. |
| Sin token CSRF | formularios POST | T-CSRF-01 | Pendiente de aceptación: EXC-DAST-04 (issue #1, vence 2027-03-31, sin "Aprobado"). ZAP 10202 no lo detecta (campo `_csrf` vacío). `SameSite=Lax` (PR #10) mitiga en parte. |
| CSP con `base-uri 'self'` y `style-src 'unsafe-inline'` | `server.js` | T-XSS-01 | `base-uri 'none'`; mover los `style=` del tutorial y el `<script>` de `login.html` a archivos; retirar EXC-DAST-02 |
| Sin rate limit, mensajes de login distintos y sin regenerar la sesión | `session.js` | T-AUT-01, T-SES-02* | Backlog |
| Inyección de operadores NoSQL en login y registro | `server.js` (`bodyParser.json()`), `session.js`, `user-dao.js` | T-INY-03* | `String(userName)` o rechazar valores que no sean string; regresión curl con `Content-Type: application/json` |
| Sin auditoría | todos los handlers | T-LOG-01 | Backlog |
| MemoryStore + `saveUninitialized: true` | `server.js` | T-DOS-03* | Backlog: store con TTL y `saveUninitialized: false` (PR #10 solo agregó `maxAge`) |
| `memo` sin validar como string | `memos.js` | T-DOS-04 | Backlog: aceptar solo string con longitud máxima (400 si no) |
| Bootstrap 3 EOL y librerías vendorizadas fuera del SBOM | `app/assets/vendor` | T-SCA-01 (residual) | EXC-DAST-03 hasta migrar a Bootstrap 5; agregarlas al SBOM (R26) |
| Imagen de mongo con 3 High con fix que no bloquean | `infra/docker-compose.yml`, job `iac` | T-SCA-01, T-IAC-02 | Extender `--fail-on high --only-fixed` a mongo o registrarlo como residual |
| `seed` sin límites de recursos, oculto por el `kics-scan ignore-block` | `infra/docker-compose.yml` | T-IAC-01 | Agregar `mem_limit`, `cpus` y `pids_limit` a `seed` |
| Funcionalidad innecesaria en la imagen | `infra/Dockerfile`, `package.json` | T-IAC-02 | Excluir `app/views/tutorial` o documentarlo como decisión aceptada; `db-reset.js` en un target o imagen de seed aparte; quitar `bcrypt-nodejs` (R27) |
| El job self-hosted se define en el workflow del propio PR | `devsecops.yml` (`publicar-plataformas`) | T-CI-02* | Environment con revisores obligatorios, o ejecutarlo solo en `push` a `main` o vía `workflow_run` |
| Publicación a DT y DD no operativa | `devsecops.yml`, GitHub Secrets, Mac | T-SCA-01 (monitoreo continuo) | Levantar DT y DD, crear los 4 secretos y fusionar #2; mientras tanto, `scripts/publicar.sh --dir` y evidencia |
| Guardrails sin fusionar | `main`, Settings | T-CI-01 | Fusionar #14, activar la protección de `main` y Dependabot alerts y security updates |
| MongoDB sin autenticación | `infra/docker-compose.yml` | T-IAC-03* | Backlog: usuario de aplicación con rol `readWrite` sobre `nodegoat`, con credenciales por entorno |

\* Amenaza adicional al catálogo base ([`dfd.md` §8](dfd.md#8-amenazas-propuestas-fuera-del-catálogo-base)).
