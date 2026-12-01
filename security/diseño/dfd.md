# Diagrama de flujo de datos (DFD) de NodeGoat (Fase 1)

| Campo | Valor |
|---|---|
| Corte | `e1f1449`, cabeza de `ci/prueba-integracion` (PR #9, ensayo que no se fusiona): pipeline (#2) + PR #3 a #8 y #10 a #14, todos abiertos. Evidencia: corrida `46691199140`. Arquitectura en [`arquitectura.md`](arquitectura.md). |
| Fecha | 1-dic-2026 |
| Uso | Los IDs de este documento (VIS, P1, DS1.1, F09, TB3…) son los que usan el modelo de Threat Dragon (`../threat-model/`) y la matriz de trazabilidad. T-INY-03 ya está en el modelo; P8, P9, F16b, F17c, F19c, F19d y F20b todavía no están en `nodegoat.json`. T-UI-01 es solo una propuesta (§8.3): el modelo canónico tiene 30 amenazas y, mientras no se adopte, el requisito de clickjacking (R21, V3.4.6) se traza a T-CSRF-01. |
| Fuentes | Los bloques Mermaid de este documento son la versión vigente. Hay que regenerar desde ellos `diagramas/dfd-n0.mmd`, `diagramas/dfd-n1-app-a.mmd`, `diagramas/dfd-n1-app-b.mmd` y `diagramas/dfd-n1-ci.mmd` (cambiaron con el corte `e1f1449`), y renderizarlos con `-w 2400`. |

## 1. Notación

| Elemento DFD (clase 9) | Forma | En Mermaid | Letras STRIDE que se evalúan |
|---|---|---|---|
| Entidad externa | Rectángulo | `ID["..."]` | S, R |
| Proceso | Círculo | `ID(("..."))` | S, T, R, I, D, E |
| Almacén de datos | Cilindro | `ID[("...")]` | T, I, D, y R solo en almacenes de registro (DS3) |
| Flujo de datos | Flecha con ID, datos y protocolo | `A -- "F01 ... - HTTP" --> B` | T, I, D |
| Límite de confianza | Rectángulo rojo punteado | `subgraph TBn` + `stroke:#d00,stroke-dasharray` | Cada flujo que lo cruza se analiza con STRIDE por interacción |
| Grupo de procesos | Rectángulo gris sin borde rojo (`HND`) | `subgraph HND` | No es un límite. Una flecha que sale del grupo o llega a él vale para **todos** sus procesos (F12, F13, F14, F23). |

Reglas que cumple el DFD:
- Un almacén solo intercambia datos con procesos, nunca de forma directa con una entidad ni con otro almacén. Por eso los accesos del operador pasan por P8 (Docker Engine) y los del desarrollador y el revisor por P9 (GitHub).
- Las líneas punteadas (`-.->`) son flujos que ocurren fuera de la aplicación: el navegador sigue un 302, o el atacante envía un enlace a la víctima. Se dibujan porque explican T-RED-01, T-CSRF-01 y T-UI-01.

## 2. DFD nivel 0 (contexto)

![DFD nivel 0](img/dfd-n0.png)

```mermaid
flowchart LR
  subgraph TB1["TB1 Internet / navegador - no confiable"]
    VIS["VIS Visitante anónimo"]
    EMP["EMP Usuario empleado"]
    ADM["ADM Administrador de beneficios"]
    ATK["ATK Atacante"]
  end
  subgraph TB2["TB2 + TB3 Contenedores del equipo - Docker"]
    P0(("P0 NodeGoat<br/>Express :4000 + MongoDB"))
  end
  subgraph TB4["TB4 Servicios de terceros"]
    YHO["YHO finance.yahoo.com"]
    KHN["KHN khanacademy.org"]
  end
  subgraph TB5["TB5 GitHub"]
    P5(("P5 Pipeline DevSecOps<br/>GitHub Actions"))
  end
  subgraph TB6["TB6 Mac del equipo"]
    OPS["OPS Operador"]
    DS5[("DS5 Dependency-Track<br/>y DefectDojo")]
  end
  subgraph TB7["TB7 Registros externos"]
    REG["REG Docker Hub, GHCR,<br/>npm, acciones"]
  end
  DEV["DEV Desarrollador y REV revisor"]
  VIS -- "login y registro - HTTP" --> P0
  EMP <-- "páginas, PII, cookie sessionId - HTTP" --> P0
  ADM <-- "beneficios - HTTP" --> P0
  ATK -- "fuerza bruta, inyección, IDOR - HTTP" --> P0
  ATK -. "enlace o página maliciosa" .-> EMP
  P0 <-- "cotización - HTTPS" --> YHO
  EMP -. "redirección 302 - HTTPS" .-> KHN
  OPS -- "docker compose, SESSION_SECRET" --> P0
  DEV -- "push, PR y revisión - HTTPS" --> P5
  REG -- "imágenes, paquetes, acciones - HTTPS" --> P5
  P5 -- "imagen efímera + ZAP y curl" --> P0
  P5 -- "SBOM y hallazgos - API key" --> DS5
  style TB1 fill:#fff5f5,stroke:#d00,stroke-dasharray: 6 4
  style TB2 fill:#f5f8ff,stroke:#d00,stroke-dasharray: 6 4
  style TB4 fill:#fffbea,stroke:#d00,stroke-dasharray: 6 4
  style TB5 fill:#f7f7f7,stroke:#d00,stroke-dasharray: 6 4
  style TB6 fill:#f5fff5,stroke:#d00,stroke-dasharray: 6 4
  style TB7 fill:#fff0f8,stroke:#d00,stroke-dasharray: 6 4
```

En el nivel 0 hay dos procesos:
- **P0 NodeGoat:** la aplicación y su base de datos.
- **P5 Pipeline DevSecOps:** construye, escanea y levanta una copia efímera de P0 para el DAST.

El atacante (ATK) usa las mismas interfaces HTTP que el empleado. También puede atacar a la víctima de forma indirecta: un enlace de phishing que abusa de una redirección, una página que envía un formulario (CSRF) o una página que incrusta la app en un iframe (clickjacking).

## 3. DFD nivel 1-A: aplicación en ejecución

El nivel 1-A se divide en dos vistas para que se lea a ancho de página carta. Los procesos P1 a P4.2 son los mismos en las dos.

### 3.1 Vista 1-A1: entrada (TB1 → TB2, y TB1 → TB4 por el 302)

![DFD nivel 1-A1, entrada](img/dfd-n1-app-a.png)

```mermaid
flowchart LR
  subgraph TB1["TB1 Internet / navegador - no confiable"]
    VIS["VIS Visitante anónimo"]
    EMP["EMP Usuario empleado"]
    ADM["ADM Administrador"]
    ATK["ATK Atacante"]
  end
  subgraph TB2["TB2 Contenedor web - Node, 127.0.0.1:4000"]
    subgraph HND["HND Handlers P1 a P4.2"]
      P1(("P1 Login,<br/>registro y sesión"))
      P2_1(("P2.1 Perfil"))
      P2_2(("P2.2 Contribuciones"))
      P3_1(("P3.1 Asignaciones"))
      P3_2(("P3.2 Beneficios"))
      P3_3(("P3.3 Memos"))
      P4_1(("P4.1 Research"))
      P4_2(("P4.2 Learn"))
    end
  end
  subgraph TB4["TB4 Servicios de terceros - Internet"]
    KHN["KHN khanacademy.org"]
  end
  VIS -- "F01 usuario, contraseña - HTTP" --> P1
  EMP <-- "F02 cookie sessionId - HTTP" --> P1
  ATK -- "F23 fuerza bruta, payloads, IDs ajenos - HTTP" --> HND
  ATK -. "F24 phishing, formulario CSRF o iframe" .-> EMP
  EMP <-- "F03a SSN, DOB, cuenta - HTTP" --> P2_1
  EMP <-- "F03b porcentajes - HTTP" --> P2_2
  EMP <-- "F04a threshold; userId de la URL ignorado - HTTP" --> P3_1
  EMP <-- "F04b memo Markdown - HTTP" --> P3_3
  ADM <-- "F05a userId, benefitStartDate - HTTP" --> P3_2
  EMP -- "F05b /benefits sin rol admin: 403 - HTTP" --> P3_2
  EMP <-- "F06a symbol; cotización como text/plain - HTTP" --> P4_1
  EMP <-- "F06b recurso, 302 - HTTP" --> P4_2
  EMP -. "F22 sigue la redirección - HTTPS" .-> KHN
  style TB1 fill:#fff5f5,stroke:#d00,stroke-dasharray: 6 4
  style TB2 fill:#f5f8ff,stroke:#d00,stroke-dasharray: 6 4
  style TB4 fill:#fffbea,stroke:#d00,stroke-dasharray: 6 4
  style HND fill:#eef1f6,stroke:#999
```

### 3.2 Vista 1-A2: datos y operación (TB2 → TB3, TB4 y TB6)

![DFD nivel 1-A2, datos y operación](img/dfd-n1-app-b.png)

```mermaid
flowchart LR
  subgraph TB2["TB2 Contenedor web - Node"]
    subgraph HND["HND Handlers P1 a P4.2"]
      P1(("P1 Login,<br/>registro y sesión"))
      P2_1(("P2.1 Perfil"))
      P2_2(("P2.2 Contribuciones"))
      P3_1(("P3.1 Asignaciones"))
      P3_2(("P3.2 Beneficios"))
      P3_3(("P3.3 Memos"))
      P4_1(("P4.1 Research"))
      P4_2(("P4.2 Learn"))
    end
    DS2[("DS2 Sesiones<br/>MemoryStore")]
    DS3[("DS3 Logs stdout<br/>web y seed")]
    DS4[("DS4 Configuración<br/>y secretos de runtime")]
  end
  subgraph TB3["TB3 Red interna datos - internal"]
    DS1_1[("DS1.1 users")]
    DS1_2[("DS1.2 allocations")]
    DS1_3[("DS1.3 contributions")]
    DS1_4[("DS1.4 memos")]
    DS1_5[("DS1.5 counters")]
    P6(("P6 Siembra<br/>db-reset.js"))
  end
  subgraph TB4["TB4 Servicios de terceros - Internet"]
    YHO["YHO finance.yahoo.com"]
  end
  subgraph TB6["TB6 Host del equipo"]
    OPS["OPS Operador"]
    P8(("P8 Docker Engine<br/>y compose"))
  end
  P4_1 <-- "F07 GET quote, timeouts de 5 s - HTTPS" --> YHO
  P1 <-- "F08 userId - memoria" --> DS2
  P1 <-- "F09 usuario, contraseña en claro, isAdmin - Mongo 27017" --> DS1_1
  P1 -- "F09b alta: siguiente userId" --> DS1_5
  P1 -- "F09c alta: asignación inicial" --> DS1_2
  P2_1 <-- "F10a PII - Mongo" --> DS1_1
  P2_2 <-- "F10b contribuciones - Mongo" --> DS1_3
  P3_1 <-- "F11a find userId de la sesión y stocks gt - Mongo" --> DS1_2
  P3_2 <-- "F11b rol del usuario y usuarios no admin - Mongo" --> DS1_1
  P3_3 <-- "F11c memos - Mongo" --> DS1_4
  DS4 -- "F12 SESSION_SECRET, MONGODB_URI" --> HND
  HND -- "F13 eventos y errores - console" --> DS3
  HND -- "F14 error.js: mensaje y stack" --> DS3
  OPS -- "F15a docker compose up" --> P6
  P6 -- "F15 usuarios semilla en claro" --> DS1_1
  P6 -- "F15c usuarios con contraseña al log - cruza TB3 a TB2" --> DS3
  DS3 -- "F16 stdout de web y seed" --> P8
  P8 -- "F16b docker logs" --> OPS
  OPS -- "F20 SESSION_SECRET por entorno" --> P8
  P8 -- "F20b entorno del contenedor web" --> DS4
  style TB2 fill:#f5f8ff,stroke:#d00,stroke-dasharray: 6 4
  style TB3 fill:#f5fff5,stroke:#d00,stroke-dasharray: 6 4
  style TB4 fill:#fffbea,stroke:#d00,stroke-dasharray: 6 4
  style TB6 fill:#f7f7f7,stroke:#d00,stroke-dasharray: 6 4
  style HND fill:#eef1f6,stroke:#999
```

P4.2 Learn no tiene flujos propios con almacenes: solo recibe F12 y emite F13 y F14 como parte de HND.

## 4. DFD nivel 1-B: CI/CD y cadena de suministro

![DFD nivel 1, CI/CD](img/dfd-n1-ci.png)

```mermaid
flowchart LR
  DEV["DEV Desarrollador - PabloP150"]
  REV["REV Revisor - Sirk02<br/>invitación pendiente al 1-dic-2026"]
  subgraph TB7["TB7 Registros externos - cadena de suministro"]
    REG["REG Docker Hub, GHCR,<br/>registry.npmjs.org, acciones"]
  end
  subgraph TB5["TB5 GitHub - repositorio y runners hospedados"]
    P9(("P9 GitHub<br/>servidor git y PR"))
    DS8[("DS8 Repositorio Git<br/>fork público")]
    P5_1(("P5.1 Análisis<br/>secretos, sast, sca, pruebas"))
    P5_2(("P5.2 Build<br/>imagen + SBOM"))
    P5_3(("P5.3 IaC e imágenes<br/>Trivy, Grype, KEV"))
    P5_4(("P5.4 DAST<br/>app efímera, baseline y AF"))
    P5_5(("P5.5 Publicación<br/>y gate-final"))
    DS6[("DS6 Artefactos del run<br/>y Code scanning")]
    DS7[("DS7 GitHub Secrets<br/>vacío al 1-dic-2026")]
  end
  subgraph TB6["TB6 Mac del equipo - runner self-hosted"]
    P7(("P7 publicar-plataformas"))
    DS5[("DS5 Dependency-Track<br/>y DefectDojo, pendientes")]
  end
  DEV -- "F17 push y PR - HTTPS" --> P9
  REV -- "F17b revisión y aprobación - HTTPS" --> P9
  P9 -- "F17c commits, refs y estado del PR" --> DS8
  DS8 -- "F18 checkout sin credenciales persistidas" --> P5_1
  REG -- "F19 imágenes por digest, npm ci, acciones por SHA - HTTPS" --> P5_1
  REG -- "F19b imagen base por digest - HTTPS" --> P5_2
  REG -- "F19c escáneres y mongo por digest - HTTPS" --> P5_3
  REG -- "F19d ZAP y mongo por digest, action-baseline por SHA - HTTPS" --> P5_4
  P5_1 -- "F25 SARIF y reportes" --> DS6
  P5_2 -- "F26 imagen.tar, SBOM de imagen" --> DS6
  DS6 -- "F26b imagen.tar" --> P5_3
  DS6 -- "F26c imagen.tar" --> P5_4
  P5_3 -- "F25b SARIF y reportes" --> DS6
  P5_4 -- "F27 reportes ZAP redactados" --> DS6
  DS6 -- "F25c reportes rep-*" --> P5_5
  P5_5 -- "F25d devsecops-reportes-SHA, estado de checks" --> DS6
  P5_5 -. "F32 checks requeridos y resumen" .-> REV
  DS6 -- "F28 descarga de reportes - HTTPS" --> P7
  DS8 -- "F29 checkout de main - HTTPS" --> P7
  DS7 -- "F30 DT_URL, DT_API_KEY, DD_URL, DD_API_KEY" --> P7
  P7 -- "F31 SBOM y hallazgos - HTTP local + API key" --> DS5
  style TB5 fill:#f7f7f7,stroke:#d00,stroke-dasharray: 6 4
  style TB6 fill:#f5fff5,stroke:#d00,stroke-dasharray: 6 4
  style TB7 fill:#fff0f8,stroke:#d00,stroke-dasharray: 6 4
```

**Imagen de la app.** La imagen **no se sube a ningún registro**. `build` la guarda como artefacto `imagen.tar` en DS6 (1 día) y de ahí la toman `iac` y `dast`.

**Cruce "CI → registro de imágenes".** En este proyecto el cruce es de entrada: TB7 → TB5, por F19 a F19d. El riesgo es la integridad de lo que se descarga (T-SCA-01, T-CI-01), no la de lo que se publica. `mongo:8.0.38` entra dos veces: por F19c, para que P5.3 la escanee con Grype (gate KEV; sus 3 High con fix no bloquean), y por F19d, para el compose de P5.4.

**DAST.** P5.4 levanta dentro del runner una instancia efímera de P0 con el mismo compose y credenciales generadas por corrida. Sobre ella corren 34 regresiones curl, el ZAP baseline y el ZAP AF autenticado (PR #12, en la red `nodegoat_web`). Al final lee el stdout de `web` y `seed` (DS3 de esa instancia) y falla si aparece `SESSION_SECRET` o un `cookieSecret` sin redactar. F27 solo ocurre si la redacción de los reportes terminó bien.

**Estado de P7 al 1-dic-2026.** El job falla: en `46691199140` terminó en failure porque `ref: main` trae un `main` sin `scripts/publicar.sh` (#2 sin fusionar), y los 4 secretos de DS7 no se han creado. DT y DD (DS5) tampoco están levantados todavía. F28 a F31 son el diseño, no un flujo que hoy funcione.

## 5. Catálogo de elementos

### 5.1 Entidades externas

| ID | Nombre | Interfaz / artefacto | Zona | STRIDE | Amenazas |
|---|---|---|---|---|---|
| VIS | Visitante anónimo | `/`, `/login`, `/signup`, `/tutorial/*`, estáticos | TB1 | S, R | T-AUT-01, T-AUT-02, T-INY-03* |
| EMP | Usuario empleado (user1, user2 o registrado) | Rutas con `isLoggedIn` | TB1 | S, R | T-SES-01, T-CSRF-01, T-RED-01, T-LOG-01, T-TLS-01*, T-UI-01* |
| ADM | Administrador de beneficios (`users.isAdmin = true`, p. ej. `admin`) | `/benefits` (único rol con acceso desde PR #13) | TB1 | S, R | T-ACL-01, T-LOG-01 |
| ATK | Atacante: anónimo, con cuenta propia o dueño de un sitio que visita la víctima | Todas las interfaces de TB1 | TB1 | S, R | T-AUT-01, T-INY-01, T-INY-02, T-INY-03*, T-IDOR-01, T-ACL-01, T-CSRF-01, T-RED-01, T-SSRF-01, T-DOS-01, T-UI-01* |
| YHO | finance.yahoo.com | Destino fijo de needle en `/research` | TB4 | S, R | T-SSRF-01, T-XSS-01 (su HTML se reenvía como `text/plain` desde PR #6) |
| KHN | www.khanacademy.org | Único destino de `/learn?recurso=ira` | TB4 | S, R | T-RED-01 |
| OPS | Operador (el equipo en la Mac) | `docker compose`, `docker logs` y variables de entorno, siempre a través de P8 | TB6 | S, R | T-SEC-01, T-LOG-01, T-LOG-02* |
| DEV | Desarrollador (PabloP150) | `git push` y PR, a través de P9 | Internet | S, R | T-CI-01, T-SEC-01 |
| REV | Revisor y aprobador previsto (Sirk02; CODEOWNER en el PR #14) | Revisión de PR y checks requeridos, a través de P9. Al 1-dic-2026 su invitación como colaborador está pendiente y no hay reviews. | Internet | S, R | T-CI-01, T-CI-02* |
| REG | Registros: Docker Hub, GHCR, registry.npmjs.org, acciones de GitHub | Imágenes por digest, `package-lock.json`, `uses:` por SHA | TB7 | S, R | T-SCA-01, T-CI-01 |

### 5.2 Procesos

| ID | Nombre | Código | Zona | STRIDE | Amenazas |
|---|---|---|---|---|---|
| P0 | NodeGoat (nivel 0) | Todo el contenedor web + MongoDB | TB2 + TB3 | S, T, R, I, D, E | (todas las de P1 a P6) |
| P1 | Login, registro y sesión (incluye `/`, `/dashboard`, `/logout`, `isLoggedIn` e `isAdmin`) | `app/routes/session.js`, `user-dao.js`, express-session | TB2 | S, T, R, I, D, E | T-AUT-01, T-AUT-02, T-AUT-03, T-SES-01, T-SES-02*, T-INY-03*, T-LOG-01 |
| P2.1 | Perfil | `app/routes/profile.js`, `profile-dao.js` | TB2 | S, T, R, I, D, E | T-PII-01, T-CSRF-01, T-XSS-01, T-DOS-02*, T-UI-01*, T-LOG-01 |
| P2.2 | Contribuciones | `contributions.js`, `contributions-dao.js` | TB2 | S, T, R, I, D, E | T-INY-01, T-DOS-01, T-CSRF-01, T-LOG-01 |
| P3.1 | Asignaciones | `allocations.js` (usuario de la sesión), `allocations-dao.js` | TB2 | S, T, R, I, D, E | T-INY-02, T-IDOR-01, T-DOS-01 |
| P3.2 | Beneficios | `benefits.js`, `benefits-dao.js`; protegido por `isAdmin` | TB2 | S, T, R, I, D, E | T-ACL-01, T-CSRF-01, T-LOG-01 |
| P3.3 | Memos | `memos.js`, `memos-dao.js`, `memos.html` (marked) | TB2 | S, T, R, I, D, E | T-XSS-01, T-DOS-01, T-DOS-04, T-CSRF-01 |
| P4.1 | Research | `research.js` (needle): responde la cotización como `text/plain`, con timeouts de 5 s | TB2 | S, T, R, I, D, E | T-SSRF-01, T-XSS-01 |
| P4.2 | Learn | `app/routes/index.js` (`/learn`) | TB2 | S, T, R, I, D, E | T-RED-01 |
| P5 / P5.1–P5.5 | Pipeline DevSecOps: P5.1 secretos, sast, sca y pruebas; P5.2 build; P5.3 iac (incluye Grype y KEV sobre la imagen de la app y la de mongo); P5.4 dast (baseline, AF y secretos en logs); P5.5 publicacion y gate-final | `.github/workflows/devsecops.yml` | TB5 | S, T, R, I, D, E | T-CI-01, T-SCA-01, T-SEC-01, T-IAC-02 |
| P6 | Siembra de BD | Contenedor `seed`, `artifacts/db-reset.js` | TB3 | S, T, R, I, D, E | T-AUT-03, T-LOG-01, T-IAC-01 (seed sin límites) |
| P7 | publicar-plataformas | Runner self-hosted `devsecops-local` (online), `scripts/publicar.sh` | TB6 | S, T, R, I, D, E | T-SEC-01, T-CI-02* |
| P8 | Docker Engine y compose del host | Arranca los contenedores con el entorno de `infra/docker-compose.yml` y guarda su stdout (`docker logs`) | TB6 | S, T, R, I, D, E | T-SEC-01, T-LOG-01, T-LOG-02* |
| P9 | GitHub: servidor git y PR | Recibe push, PR, revisiones y checks requeridos; escribe en DS8 | TB5 | S, T, R, I, D, E | T-CI-01, T-CI-02*, T-SEC-01 |

### 5.3 Almacenes de datos

| ID | Nombre | Contenido / ubicación | Zona | STRIDE | Amenazas |
|---|---|---|---|---|---|
| DS1 | MongoDB `nodegoat` | Volumen `mongo-data`; sin autenticación; imagen `mongo:8.0.38` por digest (PR #8) | TB3 | T, I, D | T-PII-01, T-AUT-03, T-INY-02, T-IAC-01, T-IAC-02, T-IAC-03* |
| DS1.1 | `users` | `_id`, `userName`, `password` (en claro), `firstName`, `lastName`, `email`, `isAdmin`, `benefitStartDate`, `ssn`, `dob`, `address`, `bankAcc`, `bankRouting` | TB3 | T, I, D | T-AUT-03, T-PII-01, T-ACL-01, T-INY-03* |
| DS1.2 | `allocations` | `userId`, `stocks`, `funds`, `bonds` | TB3 | T, I, D | T-IDOR-01, T-INY-02 |
| DS1.3 | `contributions` | `userId`, `preTax`, `afterTax`, `roth` | TB3 | T, I, D | T-INY-01, T-CSRF-01 |
| DS1.4 | `memos` | `memo` (Markdown; no se valida que sea string), `timestamp` | TB3 | T, I, D | T-XSS-01, T-DOS-04 |
| DS1.5 | `counters` | `{_id: "userId", seq}`: IDs secuenciales (1, 2, 3…). Desde PR #13 la autorización ya no depende de que no se adivinen. | TB3 | T, I, D | T-IDOR-01 |
| DS2 | Sesiones (MemoryStore) | Memoria del proceso web: `userId` por ID de sesión. Cookie de 30 min (PR #10), pero MemoryStore no purga las sesiones vencidas y se pierde al reiniciar. | TB2 | T, I, D | T-SES-01, T-DOS-03* |
| DS3 | Logs (stdout de `web` y `seed`) | `console.log` y `console.error`; se leen con `docker logs` a través de P8 | TB2 (el stdout de `seed` llega por F15c, que cruza TB3 → TB2) | T, **R**, I, D | T-LOG-01, T-LOG-02*, T-SEC-01, T-AUT-03 |
| DS4 | Configuración y secretos de runtime | `config/env/*.js` + entorno: `SESSION_SECRET`, `MONGODB_URI`, `NODE_ENV`, `PORT`, `COOKIE_SECURE`; `CRYPTO_KEY` reservado para T-PII-01 | TB2 | T, I, D | T-SEC-01 |
| DS5 | Dependency-Track y DefectDojo | Contenedores locales previstos en la Mac; pendientes de levantar. No reciben nada del pipeline (P7 falla). | TB6 | T, I, D | T-CI-02* |
| DS6 | Artefactos del run y Code scanning | `imagen.tar` (1 día), `rep-*` (7 días, incluidos los reportes del AF), `devsecops-reportes-<sha>` (30 días), SARIF | TB5 | T, I, D | T-CI-01, T-SEC-01 |
| DS7 | GitHub Secrets | Previstos: `DT_URL`, `DT_API_KEY`, `DD_URL`, `DD_API_KEY`. **Al 1-dic-2026 no hay ninguno creado.** | TB5 | T, I, D | T-SEC-01, T-CI-02* |
| DS8 | Repositorio Git (fork público) | Código, workflows, historial (con secretos de upstream excepcionados: EXC-SEC-01..03, aprobación pendiente) | TB5 | T, I, D | T-SEC-01, T-CI-01 |

\* Amenaza adicional al catálogo base ([sección 8](#8-amenazas-propuestas-fuera-del-catálogo-base)). T-DOS-04 la agregó el modelo (`../threat-model/amenazas.md`). T-UI-01\* (aquí y en la sección 6) es solo una propuesta (§8.3), fuera de las 30 amenazas del modelo; su control se traza a T-CSRF-01.

## 6. Flujos de datos

### 6.1 Aplicación (nivel 1-A)

| ID | Origen → destino | Datos | Protocolo | Cifrado | Cruza límite | Amenazas |
|---|---|---|---|---|---|---|
| F01 | VIS → P1 | `userName`, `password`; en el registro también `email` y el nombre. Con `bodyParser.json()`, `userName` puede llegar como objeto (`{"$regex": ...}`). | HTTP POST `/login`, `/signup` (127.0.0.1:4000), urlencoded o JSON | No (solo loopback) | TB1 → TB2 | T-AUT-01, T-AUT-03, T-INY-03*, T-TLS-01* |
| F02 | EMP ↔ P1 | Cookie `sessionId` (`HttpOnly`, `SameSite=Lax`, 30 min; PR #10); HTML del dashboard | HTTP | No | TB1 ↔ TB2 | T-SES-01, T-SES-02*, T-TLS-01* |
| F03a | EMP ↔ P2.1 | `firstName`, `lastName`, `ssn`, `dob`, `address`, `bankAcc`, `bankRouting` | HTTP GET/POST `/profile` | No | TB1 ↔ TB2 | T-PII-01, T-CSRF-01, T-XSS-01, T-DOS-02*, T-TLS-01*, T-UI-01* |
| F03b | EMP ↔ P2.2 | `preTax`, `afterTax`, `roth` | HTTP GET/POST `/contributions` | No | TB1 ↔ TB2 | T-INY-01, T-CSRF-01 |
| F04a | EMP ↔ P3.1 | `threshold`; el `userId` de la ruta se ignora (PR #13); asignaciones del propio usuario | HTTP GET `/allocations/:userId` | No | TB1 ↔ TB2 | T-IDOR-01, T-INY-02, T-DOS-01 |
| F04b | EMP ↔ P3.3 | `memo` (Markdown); lista de todos los memos | HTTP GET/POST `/memos` | No | TB1 ↔ TB2 | T-XSS-01, T-CSRF-01, T-DOS-04 |
| F05a | ADM ↔ P3.2 | `userId`, `benefitStartDate`; lista de usuarios no administradores | HTTP GET/POST `/benefits` | No | TB1 ↔ TB2 | T-CSRF-01, T-LOG-01 |
| F05b | EMP → P3.2 | El mismo flujo, sin rol de administrador: 403 (PR #13) | HTTP | No | TB1 → TB2 | T-ACL-01 |
| F06a | EMP ↔ P4.1 | `symbol`; respuesta de Yahoo como `text/plain` (PR #6) con `nosniff` (PR #10) | HTTP GET `/research` | No | TB1 ↔ TB2 | T-SSRF-01, T-XSS-01 |
| F06b | EMP ↔ P4.2 | `recurso`; `302 Location` | HTTP GET `/learn` | No | TB1 ↔ TB2 | T-RED-01 |
| F07 | P4.1 ↔ YHO | `GET /quote/<símbolo codificado>`; HTML remoto que se reenvía como texto | HTTPS 443 (needle: no sigue redirecciones; `open_timeout`, `response_timeout` y `read_timeout` de 5 s) | Sí | TB2 ↔ TB4 | T-SSRF-01, T-XSS-01 |
| F08 | P1 ↔ DS2 | `userId` de la sesión | En memoria | — | No | T-SES-01, T-DOS-03* |
| F09 | P1 ↔ DS1.1 | `userName` (string, u objeto con operadores si llegó por JSON), `password` en claro, `isAdmin`, datos del dashboard | MongoDB wire 27017 | No | TB2 ↔ TB3 | T-AUT-03, T-INY-03* |
| F09b | P1 → DS1.5 | `findAndModify` del siguiente `userId` (alta) | 27017 | No | TB2 → TB3 | T-IDOR-01 |
| F09c | P1 → DS1.2 | Asignación inicial aleatoria (alta) | 27017 | No | TB2 → TB3 | — |
| F10a | P2.1 ↔ DS1.1 | PII (`$set`) | 27017 | No | TB2 ↔ TB3 | T-PII-01 |
| F10b | P2.2 ↔ DS1.3 | Contribuciones (enteros validados) | 27017 | No | TB2 ↔ TB3 | T-INY-01 |
| F11a | P3.1 ↔ DS1.2 (+ nombres de DS1.1) | `{userId de la sesión, stocks: {$gt: n}}` (antes, `$where` y el `userId` de la URL) | 27017 | No | TB2 ↔ TB3 | T-INY-02, T-IDOR-01, T-DOS-01 |
| F11b | P3.2 ↔ DS1.1 | Rol del usuario (`isAdmin`); usuarios no administradores; `benefitStartDate` | 27017 | No | TB2 ↔ TB3 | T-ACL-01 |
| F11c | P3.3 ↔ DS1.4 | Memos | 27017 | No | TB2 ↔ TB3 | T-XSS-01, T-DOS-04 |
| F12 | DS4 → HND (todo el proceso web) | `SESSION_SECRET`, `MONGODB_URI`, `NODE_ENV` | Lectura al arrancar | — | No | T-SEC-01 |
| F13 | HND (P1 y demás handlers) → DS3 | Configuración con secretos `[REDACTADO]` (PR #4); `userName` del login fallido, sin codificar; mensajes "Updated…" sin usuario ni hora | stdout | — | No | T-LOG-01, T-LOG-02*, T-SEC-01 |
| F14 | HND (`error.js`, todas las rutas) → DS3 | `err.message`, `err.stack`; además, `{{error}}` al usuario | stdout / HTTP 500 | — | No / TB2 → TB1 | T-ERR-01* |
| F15 | P6 → DS1.1, DS1.2, DS1.5 | Usuarios semilla (`admin`/`Admin_123`, `user1`, `user2`) con contraseña en claro, counters, allocations | 27017 | No | Dentro de TB3 | T-AUT-03 |
| F15a | OPS → P6 | `docker compose up` (seed corre una vez) | Docker local | — | TB6 → TB3 | — |
| F15c | P6 → DS3 | `JSON.stringify` de cada usuario semilla, **con su contraseña** | stdout | — | **TB3 → TB2** (DS3 se dibuja en TB2) | T-AUT-03, T-LOG-01 |
| F16 | DS3 → P8 | stdout de `web` y `seed` | Docker local | — | TB2 → TB6 | T-SEC-01, T-LOG-01, T-LOG-02* |
| F16b | P8 → OPS | `docker logs` | CLI de Docker | — | No (dentro de TB6) | T-SEC-01, T-LOG-01 |
| F20 | OPS → P8 | `SESSION_SECRET=$(openssl rand -hex 32)`, `NODEGOAT_IMAGE`, `NG_PORT` | Entorno de compose | — | No (dentro de TB6) | T-SEC-01 |
| F20b | P8 → DS4 | Entorno del contenedor `web`: `SESSION_SECRET`, `MONGODB_URI`, `NODE_ENV` | Docker local | — | TB6 → TB2 | T-SEC-01 |
| F22 | EMP → KHN | Navegación tras el 302 | HTTPS | Sí | TB1 → TB4 | T-RED-01 |
| F23 | ATK → HND (P1 a P4.2) | Credenciales adivinadas, payloads de inyección (incluido JSON con operadores), IDs ajenos | HTTP | No | TB1 → TB2 | T-AUT-01, T-INY-01, T-INY-02, T-INY-03*, T-IDOR-01, T-ACL-01, T-DOS-01 |
| F24 | ATK ⇢ EMP | Enlace de phishing, formulario que se envía solo (CSRF) o página que incrusta la app en un iframe | HTTPS del sitio del atacante | — | No: ATK y EMP están en TB1 (flujo fuera del sistema) | T-CSRF-01, T-RED-01, T-UI-01* |

### 6.2 CI/CD (nivel 1-B)

| ID | Origen → destino | Datos | Protocolo | Cifrado | Cruza límite | Amenazas |
|---|---|---|---|---|---|---|
| F17 | DEV → P9 | Commits, ramas, PR | git sobre HTTPS | Sí | Internet → TB5 | T-SEC-01, T-CI-01 |
| F17b | REV → P9 | Revisión y aprobación. Al 1-dic-2026 no hay ninguna: Sirk02 no es colaborador todavía. | HTTPS | Sí | Internet → TB5 | T-CI-01, T-CI-02* |
| F17c | P9 → DS8 | Commits, refs y estado del PR (reviews, checks requeridos) | Interno de GitHub | Sí | Dentro de TB5 | T-CI-01 |
| F18 | DS8 → P5.x | Código del commit (`checkout`, `persist-credentials: false`) | Interno de GitHub | Sí | Dentro de TB5 | T-CI-01 |
| F19 | REG → P5.1 | Imágenes de gitleaks, Semgrep, node, Syft y Grype por digest; paquetes del lockfile (`--ignore-scripts`); acciones por SHA (las usan todas las etapas) | HTTPS | Sí | TB7 → TB5 | T-SCA-01, T-CI-01 |
| F19b | REG → P5.2 | Imagen base `node:24.23.0-alpine3.24@sha256` (`docker build --pull`) | HTTPS | Sí | TB7 → TB5 | T-SCA-01, T-IAC-02 |
| F19c | REG → P5.3 | Imágenes de hadolint, Checkov, KICS, Trivy y Grype por digest; `mongo:8.0@sha256:479e…`, que Grype descarga para escanearla | HTTPS | Sí | TB7 → TB5 | T-SCA-01, T-CI-01, T-IAC-02 |
| F19d | REG → P5.4 | Imagen de ZAP por digest, `mongo:8.0@sha256:479e…` y `zaproxy/action-baseline` por SHA | HTTPS | Sí | TB7 → TB5 | T-SCA-01, T-CI-01, T-IAC-02 |
| F25, F25b | P5.1, P5.3 → DS6 | SARIF a Code scanning y reportes JSON (incluidos `grype-imagen.json` y `grype-mongo.json`) | API de GitHub | Sí | Dentro de TB5 | T-CI-01 |
| F26 | P5.2 → DS6 | `imagen.tar` (1 día) y SBOM de la imagen | API de GitHub | Sí | Dentro de TB5 | T-IAC-02 |
| F26b, F26c | DS6 → P5.3, P5.4 | `imagen.tar` | API de GitHub | Sí | Dentro de TB5 | T-IAC-02 |
| F27 | P5.4 → DS6 | Reportes del baseline y del AF con cookies y contraseñas redactadas (`scripts/redactar_zap.sh`); solo se suben si la redacción terminó bien | API de GitHub | Sí | Dentro de TB5 | T-SEC-01 |
| F25c, F25d | DS6 ↔ P5.5 | `rep-*` → `devsecops-reportes-<sha>` (30 días); resultado de las etapas | API de GitHub | Sí | Dentro de TB5 | — |
| F28 | DS6 → P7 | `devsecops-reportes-<sha>` | HTTPS | Sí | TB5 → TB6 | T-CI-02* |
| F29 | DS8 → P7 | Checkout de `main`: `scripts/publicar.sh` sale de `main`, pero los pasos `run:` del job los define el workflow del PR (T-CI-02). Hoy `main` no tiene el script (#2 sin fusionar) y el paso falla. | HTTPS | Sí | TB5 → TB6 | T-CI-02* |
| F30 | DS7 → P7 | `DT_URL`, `DT_API_KEY`, `DD_URL`, `DD_API_KEY` como variables del step. Al 1-dic-2026 no están creados. | Canal del runner | Sí | TB5 → TB6 | T-SEC-01, T-CI-02* |
| F31 | P7 → DS5 | SBOM CycloneDX 1.6 (DT `/api/v1/bom`); reportes por herramienta (DD `/api/v2/reimport-scan/`) | HTTP a localhost + `X-Api-Key` / `Token` | No (loopback) | Dentro de TB6 | T-CI-02* |
| F32 | P5.5 ⇢ REV | Estado de los checks requeridos y resumen | HTTPS | Sí | TB5 → Internet | — |

## 7. Límites de confianza

| ID | Zona (rectángulo rojo punteado) | Contiene | Confianza | Flujos que la cruzan | Controles en el borde (`e1f1449`) | Brechas |
|---|---|---|---|---|---|---|
| TB1 | Internet / navegador | VIS, EMP, ADM, ATK | Ninguna | F01–F06b, F14 (respuesta 500), F22, F23. F24 no cruza: ATK y EMP están los dos en TB1. | `isLoggedIn` en las rutas privadas e `isAdmin` en `/benefits` (PR #13); validación positiva (PR #5, #6); autoescape (PR #6); helmet: CSP, `X-Frame-Options: DENY`, `nosniff` y cookie `HttpOnly`/`SameSite=Lax` (PR #10); puerto solo en 127.0.0.1 (PR #8) | Sin TLS, sin token CSRF (SameSite solo mitiga), sin rate limit; el login no regenera la sesión (T-SES-02); JSON con operadores llega al login (T-INY-03) |
| TB2 | Contenedor web (proceso Node) | HND (P1–P4.2), DS2, DS3, DS4 | Media: código propio que procesa entrada no confiable | Entrada: F01–F06b, F23, F15c, F20b. Salida: F07, F09–F11c, F14 (al usuario), F16. | USER 1000, `read_only`, `cap_drop ALL`, `no-new-privileges`, 256m/0.5 CPU/100 pids, `NODE_ENV=production`, fail closed sin `SESSION_SECRET` | Salida a Internet sin lista blanca; MemoryStore sin purga (T-DOS-03) |
| TB3 | Red interna `datos` (`internal: true`) | DS1 (DS1.1–DS1.5), P6 | Alta: datos | F09–F11c, F15a, F15c | Sin puerto publicado ni salida a Internet; mongo 8.0.38 por digest como 999:999, `read_only`, límites | MongoDB sin autenticación ni TLS; contraseñas y PII en claro; `seed` sin límites de recursos; 3 High con fix en la imagen de mongo que no bloquean |
| TB4 | Servicios de terceros | YHO, KHN | Ninguna: no los controlamos | F07, F22 | Host fijo y símbolo validado; needle sin redirecciones y con timeouts de 5 s; respuesta `text/plain` (PR #6); mapa fijo en `/learn` | — (egress: ver TB2) |
| TB5 | GitHub: servidor git, runners hospedados, artefactos, secretos | P9, DS8, P5.1–P5.5, DS6, DS7 | Media-alta: plataforma de GitHub | F17, F17b, F19–F19d, F28–F30, F32 | `permissions: contents: read`; acciones por SHA; imágenes por digest; Semgrep `gha-*` y Checkov `github_actions` sobre los workflows; secret scanning y push protection activos | Al 1-dic-2026: protección de `main` sin activar; CODEOWNERS y `dependabot.yml` solo en el PR #14 (abierto); Sirk02 no es colaborador y no hay reviews; GitHub Secrets vacío; `sha_pinning_required: false`. Los artefactos de un repo público los descarga cualquier usuario de GitHub. |
| TB6 | Mac del equipo | OPS, P8, P7, DS5 y el host Docker local | Alta: equipo | F15a, F16, F20b, F28–F30 | **Control principal frente a forks:** `approval_policy = all_external_contributors` (verificado por API). Secundario: el `if:` del job (mismo repositorio, no Dependabot), que quien abre el PR puede editar. `publicar.sh` desde `main`; etiqueta `devsecops-local` del registro del runner; DT y DD previstos solo en localhost. | El runner ve la red local; los pasos del job los define el workflow del PR (T-CI-02); el job falla hoy (sin script en `main`, sin secretos y sin DT ni DD levantados) |
| TB7 | Registros externos | REG | Ninguna | F19–F19d | Fijación por digest, SHA o lockfile; `--ignore-scripts`; Grype y KEV en `sca`; Trivy, Grype y KEV sobre la imagen de la app; Grype y KEV sobre la de mongo. Dependabot: `dependabot.yml` en el PR #14; alertas y security updates desactivados. | El digest evita que cambie un tag, no que se elija una versión ya maliciosa; sobre mongo solo bloquea KEV |

### 7.1 Cruces pedidos por el enunciado

| Cruce | Zonas | Flujos | Control principal | Requisito ASVS |
|---|---|---|---|---|
| Internet → app | TB1 → TB2 | F01–F06b, F23 | `isLoggedIn` e `isAdmin`, usuario de la sesión, validación positiva, autoescape, cabeceras de helmet, solo loopback | V8.2.1, V8.2.2, V2.2.1, V1.2.1, V3.4.3 (parcial) |
| App → MongoDB | TB2 → TB3 | F09–F11c | Consultas con operadores, sin `$where` (PR #5); red `internal`. Falta convertir `userName` a string en login y registro (T-INY-03). | V1.2.4 (parcial); V13.2.1 (pendiente) |
| App → servicio externo | TB2 → TB4 (y TB1 → TB4 por el 302) | F07, F22 | Base fija, símbolo con lista blanca, timeouts y respuesta `text/plain` (PR #6); mapa fijo en `/learn` (PR #6) | V1.3.6, V3.7.2; V13.2.4 (pendiente) |
| CI ↔ registro de imágenes | TB7 → TB5. No hay push: la imagen viaja como artefacto dentro de TB5 (F26). | F19–F19d, F26 | Digest y SHA; Grype y KEV en `sca`; Trivy, Grype y KEV sobre la imagen de la app; KEV sobre la de mongo | V15.2.1 (parcial), V15.1.2 (parcial) |
| GitHub → runner local | TB5 → TB6 | F28–F30 | `approval_policy = all_external_contributors`; `ref: main` para el script; etiqueta del runner. El `if:` del job es secundario. | V13.3.2 (parcial, T-CI-02) |

## 8. Amenazas propuestas fuera del catálogo base

Siguen el esquema `T-<CAT>-NN`.
- **8.1:** las 6 que salieron de este DFD están **adoptadas en el modelo** (`../threat-model/amenazas.md` §4 y `nodegoat.json`).
- **8.2:** el modelo agrega 2 propias, T-LOG-02 y T-TLS-01, que este documento incorpora. (También agrega T-INY-03 y T-DOS-04, que vienen de `pentest-plan.md`: PT-16 y sección 5.4.)
- **8.3:** T-INY-03 (origen: `pentest-plan.md`, PT-16; ya está en el modelo) se describe aquí con sus elementos del DFD. La única propuesta de esta revisión es T-UI-01, que queda solo como propuesta, fuera de las 30 amenazas del modelo. Hasta que se adopte (en `amenazas.md`, `nodegoat.json` y `trazabilidad.md`, con lo que el modelo pasaría a 31), R21 (V3.4.6) se traza a T-CSRF-01, como en `../threat-model/trazabilidad.md`.

"Mitigada" significa: corregida en `e1f1449` por un PR abierto, pendiente de merge.

### 8.1 Adoptadas en el modelo

| ID | STRIDE | Elementos | Amenaza | Evidencia en el código | Estado |
|---|---|---|---|---|---|
| T-SES-02 | S | P1, F02, DS2 | Fijación de sesión: el login no regenera el ID. Con `saveUninitialized: true`, el ID ya existe antes de autenticarse y conserva el mismo valor después. | `session.js` `handleLoginRequest`: `req.session.userId = user._id`, sin `regenerate` (que sí está en `handleSignup`) | Pendiente |
| T-DOS-02 | D | P2.1, F03a | ReDoS: `/([0-9]+)+\#/` sobre `bankRouting`. Unos 30 dígitos sin `#` bloqueaban el event loop (body-parser admite hasta 100 kB). | `profile.js` `handleProfileUpdate`: ahora `/^[0-9]{1,17}#$/` | Mitigada con PR #5. Regresión "ReDoS: bankRouting malicioso responde en < 5 s". El comentario del código la etiqueta T-DOS-01; el modelo la mantiene como T-DOS-02. |
| T-DOS-03 | D | DS2, P1 | Agotamiento de memoria: cada petición sin cookie crea una sesión en MemoryStore, que no purga las vencidas. `mem_limit: 256m` + `restart` lo convierten en reinicio y en pérdida de todas las sesiones. | `server.js` (`saveUninitialized: true`, sin `store`); `express.static` va después de la sesión | Pendiente: PR #10 solo agregó `maxAge` (mitigado en parte por los límites del PR #8) |
| T-ERR-01 | I | F14, `error.js` | Divulgación de detalles internos: `error-template.html` muestra `{{error}}` y el stack va a los logs (ZAP 90022) | `app/routes/error.js` | Pendiente |
| T-IAC-03 | S/I | DS1, F09–F11c, TB3 | MongoDB sin autenticación: cualquier contenedor de la red `datos` lee y escribe todas las colecciones | `infra/docker-compose.yml` (sin `MONGO_INITDB_ROOT_*`), `MONGODB_URI` sin credenciales | Pendiente (mitigado por `internal: true`) |
| T-CI-02 | E | P7, P9, TB6, F17b, F28–F30 | En un `pull_request` del mismo repositorio, GitHub ejecuta el workflow **del PR**. Un colaborador con escritura, o una cuenta comprometida, podría cambiar los pasos de `publicar-plataformas` y ejecutar código en la Mac con las llaves de DT/DD. `ref: main` protege los scripts, no la definición del job. | `devsecops.yml` job `publicar-plataformas` | Abierta. Mitigación vigente: no corre en PR de forks (`approval_policy`, más el `if:` del job). Sin protección de rama ni revisor activo, hoy no hay revisión que compense. Recomendado: environment con revisores obligatorios, o ejecutar el job solo en `push` a `main` o vía `workflow_run`. |

### 8.2 Propias del modelo de amenazas

| ID | STRIDE | Elementos | Amenaza | Evidencia | Estado |
|---|---|---|---|---|---|
| T-LOG-02 | R | DS3, P8, OPS, F13, F16, F16b | Logs volátiles y sin protección: viven en el stdout de los contenedores y se pierden con `docker compose down -v` o al recrearlos. El operador puede negar haber ejecutado `db-reset.js` o haber cambiado la configuración. | Sin driver de logs hacia un colector; solo `docker logs` | Pendiente de aceptación: propuesta EXC-LOG-01 (sin fila en el issue #1), vence 2027-03-31 |
| T-TLS-01 | I | P1, P2.1, F01, F02, F03a | Credenciales, cookie de sesión y PII viajan por HTTP sin TLS. Quien esté en la ruta lee la contraseña, la cookie y el SSN. | `server.js`: `http.createServer(app)` en el puerto 4000; `Secure` solo con `COOKIE_SECURE=true` | Pendiente de aceptación: IGNORE 10011 en `.zap/rules.tsv` sin fila en el issue #1 (propuesta EXC-DAST-07) ni "Aprobado" |

### 8.3 T-INY-03 (de `pentest-plan.md`, en el modelo) y T-UI-01 (propuesta de esta revisión)

| ID | STRIDE | Elementos | Amenaza | Evidencia en el código | Estado |
|---|---|---|---|---|---|
| T-INY-03 | I | P1, DS1.1, F01, F09, F23 | Inyección de operadores NoSQL en login y registro (CWE-943). `bodyParser.json()` deja pasar objetos y `userName` llega sin convertir a `findOne({userName})`. Con `{"userName":{"$regex":"^adm"},"password":"x"}`, la diferencia entre "Invalid password" e "Invalid username" (o "User name already in use" en `/signup`) permite enumerar usuarios. No hay bypass del login porque `comparePassword` usa `===`. | `server.js` `bodyParser.json()`; `session.js` `handleLoginRequest` → `user-dao.js` `validateLogin`; `handleSignup` → `getUserByUserName` | Pendiente (ya en el modelo): `String(userName)` o rechazar valores que no sean string, y regresión curl con `Content-Type: application/json` |
| T-UI-01 | T | EMP, ATK, F24, páginas de P1–P4 (sobre todo `/profile`, F03a, y `/benefits`) | Clickjacking (redress de interfaz): sin `X-Frame-Options` ni CSP `frame-ancestors`, un sitio del atacante incrustaba la app en un iframe transparente y hacía que la víctima autenticada enviara formularios con sus clics. Es distinta de T-CSRF-01: la petición sale de la propia página de la app. | `server.js`: helmet con `frame-ancestors 'none'` y `frameguard: deny` | Propuesta, no adoptada en el modelo (R21 se traza a T-CSRF-01). El control ya está con PR #10: ZAP 10020 en FAIL y regresión "anti-clickjacking". Pentest WSTG-CLNT-09. |

## 9. Matriz amenaza → elementos del DFD

Sirve de puente con el modelo de Threat Dragon: cada amenaza con los elementos donde se aplica.

| Amenaza | STRIDE | Elementos | Flujos | Límite |
|---|---|---|---|---|
| T-AUT-01 | S | VIS, ATK, P1, DS1.1 | F01, F23 | TB1 → TB2 |
| T-AUT-02 | S/E | P1 (`isLoggedIn`), P2.1–P4.2 | F02–F06b | TB1 → TB2 |
| T-AUT-03 | I/S | DS1.1, P1, P6, DS3 | F09, F15, F15c | TB2 → TB3 |
| T-SES-01 | S | P1, DS2 | F02, F08 | TB1 ↔ TB2 |
| T-SEC-01 | S/I | DS4, DS3, DS7, DS8, OPS, P8 | F12, F13, F16, F16b, F20, F20b, F30 | TB6 → TB2, TB5 → TB6 |
| T-INY-01 | T/E | P2.2, DS1.3 | F03b, F10b | TB1 → TB2 |
| T-INY-02 | T/I/D | P3.1, DS1.2 | F04a, F11a | TB1 → TB2 → TB3 |
| T-XSS-01 | T/I | P3.3, P2.1, vistas swig de P1–P4; P4.1 con el contenido de YHO | F04b, F03a, F11c, F06a, F07 | TB2 → TB1; TB4 → TB2 → TB1 |
| T-RED-01 | S/T | P4.2, KHN, ATK | F06b, F22, F24 | TB1 → TB2 → TB4 |
| T-SSRF-01 | I/E | P4.1, YHO | F06a, F07 | TB2 → TB4 |
| T-CSRF-01 | T | ATK, EMP, P2.1, P2.2, P3.2, P3.3 | F24, F03a, F03b, F04b, F05a | TB1 → TB2 |
| T-IDOR-01 | I | P3.1, DS1.2, DS1.5 | F04a, F11a, F09b | TB1 → TB2 |
| T-ACL-01 | E | P3.2, DS1.1 | F05b, F11b | TB1 → TB2 |
| T-PII-01 | I | DS1.1, P2.1 | F03a, F10a | TB2 → TB3 |
| T-LOG-01 | R | DS3, P1, P2.1, P2.2, P3.2, P8 | F13, F15c, F16, F16b | — |
| T-DOS-01 | D | P3.1 (`$where`), P3.3 (marked) | F04a, F11a, F04b | TB1 → TB2 |
| T-SCA-01 | T/E | REG, P5.1 (sca), P5.3 (imágenes), toda la app. Residual: librerías vendorizadas fuera del SBOM (Bootstrap 3.4.1 EOL) y 3 High con fix en la imagen de mongo. | F19–F19d | TB7 → TB5 |
| T-CI-01 | T/E | P9, P5.x, DS8, DS6, REG | F17, F17c, F18, F19, F25 | Internet → TB5, TB7 → TB5 |
| T-IAC-01 | D | Contenedores `web`, `mongo` y `seed` (TB2, TB3), DS1. Residual: `seed` sin `mem_limit`, `cpus` ni `pids_limit`, oculto por el `kics-scan ignore-block`. | — | TB2, TB3 |
| T-IAC-02 | E | Imagen (P5.2) y compose (TB2, TB3), incluida la imagen de mongo (F19c, F19d) | F19b, F19c, F19d, F26 | TB7 → TB5 → TB2 |
| T-SES-02* | S | P1, DS2 | F02 | TB1 ↔ TB2 |
| T-DOS-02* | D | P2.1 | F03a | TB1 → TB2 |
| T-DOS-03* | D | DS2, P1 | F02, F08 | TB1 → TB2 |
| T-DOS-04 | D | P3.3, DS1.4 | F04b, F11c | TB1 → TB2 → TB3 |
| T-ERR-01* | I | HND (`error.js`), DS3 | F14 | TB2 → TB1 |
| T-IAC-03* | S/I | DS1 | F09–F11c | TB2 → TB3 |
| T-CI-02* | E | P7, P9, REV | F17b, F28–F30 | TB5 → TB6 |
| T-LOG-02* | R | DS3, P8, OPS | F13, F16, F16b | TB2 → TB6 |
| T-TLS-01* | I | P1, P2.1 | F01, F02, F03a | TB1 ↔ TB2 |
| T-INY-03* | I | P1, DS1.1 | F01, F09, F23 | TB1 → TB2 → TB3 |
| T-UI-01* (propuesta, fuera del modelo) | T | EMP, ATK, páginas de P1–P4 | F24, F03a | TB1 → TB2 |

## Anexo: equivalencias con versiones anteriores del DFD

Sirve para el que haya trabajado con el borrador (P1 a P5, F01 a F20, TB1 a TB5) o con la primera versión de este documento.

| Antes | Este documento |
|---|---|
| P2 Perfil y contribuciones | P2.1 Perfil, P2.2 Contribuciones |
| P3 Asignaciones, beneficios y memos | P3.1 Asignaciones, P3.2 Beneficios, P3.3 Memos |
| P4 Research y Learn | P4.1 Research, P4.2 Learn |
| P5 Pipeline CI | P5.1 a P5.5 (GitHub) y P7 publicar-plataformas (Mac) |
| DS1 MongoDB | DS1 con DS1.1 a DS1.5, una por colección |
| NPM | REG: npm, Docker Hub, GHCR y acciones |
| F15 OPS → DS1 | F15a OPS → P6 Siembra y F15 P6 → DS1 |
| F16 DS3 → OPS | F16 DS3 → P8 Docker Engine y F16b P8 → OPS |
| F20 OPS → DS4 | F20 OPS → P8 y F20b P8 → DS4 |
| F17 DEV → DS8 y F17b REV → DS8 | F17 DEV → P9 y F17b REV → P9; F17c P9 → DS8 |
| F18 NPM → P5 | F19 (P5.1), F19b (P5.2), F19c (P5.3), F19d (P5.4) |
| F19 P5 → DS5 | F31 P7 → DS5 |
| F20 P5 → DS4 | F30 DS7 → P7 (llaves de DT y DD). `SESSION_SECRET` de CI se genera por corrida, no sale de GitHub Secrets. |
| TB5 CI/CD (todo junto) | TB5 GitHub, TB6 Mac del equipo, TB7 registros externos |
| Nivel 1-A en una sola vista | Vistas 1-A1 (entrada) y 1-A2 (datos y operación) |
| Amenazas T01 a T18 | Catálogo canónico `T-<CAT>-NN` ([§9](#9-matriz-amenaza--elementos-del-dfd)) |
