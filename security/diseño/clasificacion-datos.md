# Clasificación de datos de NodeGoat (Fase 1)

| Campo | Valor |
|---|---|
| Corte | `e1f1449`, cabeza de `ci/prueba-integracion` (PR #9, ensayo que no se fusiona): pipeline (#2) + PR #3 a #8 y #10 a #14, todos abiertos. Evidencia: corrida `46691199140`. Los almacenes y flujos usan los IDs de [`dfd.md`](dfd.md). |
| Fecha | 1-dic-2026 |
| Requisitos que cubre | ASVS 5.0 V14.1.1 (datos sensibles identificados y clasificados) y V14.1.2 (requisitos de protección por nivel), ambos L2 |
| Datos reales | Ninguno. Solo hay usuarios semilla y usuarios sintéticos creados por corrida, y así debe seguir. |

## 1. Niveles de clasificación

| Nivel | Definición | Impacto si se divulga o altera | Ejemplos en NodeGoat |
|---|---|---|---|
| **Público** | Se puede publicar sin daño | Ninguno en confidencialidad; la integridad sí importa | Código del fork público, tutorial, estáticos |
| **Interno** | Uso del equipo o de la app; no se publica sin revisar | Bajo: facilita reconocimiento o abuso | Memos, rol `isAdmin`, logs operativos, reportes de seguridad redactados, SBOM |
| **Confidencial** | Datos personales o financieros de un usuario | Alto: daño a la persona (fraude, robo de identidad) e incumplimiento | SSN, fecha de nacimiento, cuenta bancaria, nombre y correo, contribuciones y asignaciones |
| **Secreto** | Credenciales y material criptográfico | Crítico: permite suplantar usuarios o tomar el sistema | Contraseñas, ID de sesión, `SESSION_SECRET`, API keys de DT y DD, `GITHUB_TOKEN` |

Escala CIA: **A** = alta, **M** = media, **B** = baja.

## 2. Inventario y clasificación

### 2.1 Datos de usuarios (aplicación)

| # | Dato | Campos y origen en el código | Dónde vive | Flujos | Clasificación | C | I | D | Estado en `e1f1449` | Controles requeridos (ASVS 5.0) | Amenazas |
|---|---|---|---|---|---|---|---|---|---|---|---|
| D01 | Contraseña de usuario | `users.password` (`user-dao.js addUser`, `/signup`) | DS1.1 | F01, F09 | **Secreto** | A | A | M | **En claro** en MongoDB. Se compara con `===`. Viaja por HTTP (solo loopback). `PASS_RE` acepta desde 1 carácter. | Hash con función costosa (V11.4.2), mínimo 8 caracteres (V6.2.1), TLS fuera de loopback (V12.2.1), no registrarla (V16.2.5) | T-AUT-03, T-AUT-01, T-TLS-01* |
| D02 | Contraseñas semilla (`admin`/`Admin_123`, `user1`, `user2`) | `artifacts/db-reset.js` | DS8 (repo), DS1.1, DS3, imagen de `web` | F15, F15c | **Secreto**, ya comprometido (público en upstream) | A | A | B | En el repo, en claro en la BD, **impresas en los logs** del contenedor `seed` (`db-reset.js:96-97`) y copiadas dentro de la imagen de producción. El gate de secretos en logs (PR #2) no las busca. La regresión `60-control-acceso.sh` usa `admin`/`Admin_123` como control positivo. | No existen cuentas por defecto fuera del laboratorio (V6.3.2). Sacar las contraseñas del log (V16.2.5) y `db-reset.js` de la imagen de `web` (V15.2.3). | T-AUT-03, T-AUT-01 |
| D03 | Nombre de usuario | `users.userName` | DS1.1, DS3 | F01, F09, F13 | Interno | M | A | M | Enumerable: el login da mensajes distintos para usuario y contraseña, y acepta JSON con operadores (`{"$regex": "^adm"}`). Se registra sin codificar en el login fallido. | Mensaje único (V6.3.8, L3, adoptado como referencia), `userName` tipado como string (V1.2.4), log codificado (V16.4.1) | T-AUT-01, T-INY-03*, T-LOG-01 |
| D04 | ID de sesión | Cookie `sessionId` + entrada en MemoryStore | Navegador, DS2 | F02, F08 | **Secreto** | A | A | M | PR #10: `HttpOnly`, `SameSite=Lax`, `maxAge` de 30 min y nombre genérico; `Secure` solo con `COOKIE_SECURE=true` (hoy HTTP). Firmado con `SESSION_SECRET` (PR #4). Falta: no se regenera en el login; MemoryStore no purga las vencidas. | V3.3.1, V3.3.2, V3.3.4, V7.2.4, V7.3.1 | T-SES-01 (mitigada, PR #10), T-SES-02*, T-TLS-01* |
| D05 | Número de seguro social | `users.ssn` (`/profile`) | DS1.1 | F03a, F10a | **Confidencial** (PII sensible) | A | A | B | **En claro**. El cifrado de upstream está comentado y mal diseñado (`aes256` en CBC con IV de 512 bytes). El POST no tiene token CSRF (`SameSite=Lax` mitiga en parte). | Cifrado de campo AES-256-GCM (V11.3.2, V14.2.4), mostrarlo enmascarado, no registrarlo (V16.2.5), CSRF (V3.5.1) | T-PII-01, T-CSRF-01, T-TLS-01* |
| D06 | Fecha de nacimiento | `users.dob` | DS1.1 | F03a, F10a | **Confidencial** (PII sensible) | A | M | B | En claro | Igual que D05 | T-PII-01, T-TLS-01* |
| D07 | Cuenta bancaria y número de ruta | `users.bankAcc`, `users.bankRouting` | DS1.1 | F03a, F10a | **Confidencial** (financiero) | A | **A** | M | En claro. Se puede cambiar por CSRF (desvío de pagos; `SameSite=Lax` mitiga en parte). `bankRouting` se valida con `/^[0-9]{1,17}#$/` (PR #5; antes ReDoS). | Cifrado de campo (V14.2.4), CSRF (V3.5.1), regex lineal (V1.3.12: cumple) | T-PII-01, T-CSRF-01, T-DOS-02* (mitigada), T-TLS-01* |
| D08 | PII básica | `firstName`, `lastName`, `email`, `address` | DS1.1 | F01, F03a, F04a, F11b | **Confidencial** | M | M | B | PR #13: `/allocations` solo muestra al usuario de la sesión y `/benefits` solo lo ve el administrador (403 para el resto) | Autorización por objeto y por función (V8.2.2, V8.2.1: cumplen); devolver solo los campos necesarios (V15.3.1) | T-IDOR-01, T-ACL-01 (mitigadas, PR #13) |
| D09 | Datos del plan de retiro | `contributions.{preTax, afterTax, roth}`, `allocations.{stocks, funds, bonds}`, `users.benefitStartDate` | DS1.1, DS1.2, DS1.3 | F03b, F04a, F05a/b, F10b, F11a, F11b | **Confidencial** (financiero) | M | **A** | M | Contribuciones validadas (PR #5). Asignaciones y `benefitStartDate` ya no son accesibles para otros usuarios (PR #13); el administrador sí cambia la fecha de cualquiera, por diseño. | V8.2.1, V8.2.2, V3.5.1, V2.2.1 | T-IDOR-01, T-ACL-01, T-CSRF-01, T-INY-01 |
| D10 | Rol | `users.isAdmin` | DS1.1 | F09, F11b, F15 | Interno | B | **A** | M | Solo lo asigna la semilla. `isAdmin` lo lee de la BD en cada petición a `/benefits` (PR #13). | V8.2.1, V8.3.1 | T-ACL-01 |
| D11 | Memos | `memos.{memo, timestamp}` | DS1.4 | F04b, F11c | Interno (por diseño, los ven todos los autenticados) | B | M | B | XSS mitigado: autoescape + marked con sanitize (PR #6, #7) y CSP (PR #10). `memo` no se valida como string: uno que no lo sea deja `/memos` en 500 (T-DOS-04). | V1.2.1, V1.3.5, V2.2.1 | T-XSS-01, T-DOS-04 |
| D12 | Secuencia de IDs | `counters.seq` | DS1.5 | F09b, F15 | Interno | B | A | M | IDs secuenciales (1, 2, 3…), fáciles de adivinar; desde PR #13 la autorización ya no depende de eso | V8.2.2 (la autorización no puede depender de que el ID sea secreto) | T-IDOR-01 |

### 2.2 Secretos y credenciales técnicas

| # | Dato | Dónde vive | Cómo llega | Clasificación | C | I | D | Estado en `e1f1449` | Controles | Amenazas |
|---|---|---|---|---|---|---|---|---|---|---|
| S01 | `SESSION_SECRET` (firma de cookies) | DS4 (entorno del contenedor `web`) | **Local:** el operador lo genera (`openssl rand -hex 32`) y lo pasa a compose (F20, F20b). **CI:** se genera por corrida en el job `dast` y se enmascara con `::add-mask::`. No se guarda en GitHub Secrets. | **Secreto** | A | A | A | Fuera del código. La app no arranca en producción sin él y compose tampoco (`${SESSION_SECRET:?}`). Se redacta en los logs (PR #4) y el job `dast` falla si aparece en los logs de `web` o `seed` (PR #2). | gitleaks y Semgrep `ng-secreto-en-config` en gate. V13.3.1 **parcial** (R22): variables de entorno y generación por corrida, sin una solución de gestión de secretos. Rotarlo invalida todas las sesiones. | T-SEC-01, T-SES-01 |
| S02 | `CRYPTO_KEY` | DS4 (entorno) | Reservado para cifrar PII; hoy no se usa | **Secreto** | A | A | A | Se lee de `process.env` y se redacta en logs (PR #4) | Gestión de llaves (V11.1.1, L2) cuando se implemente T-PII-01 | T-PII-01 |
| S03 | `MONGODB_URI` | DS4 | compose: `mongodb://mongo:27017/nodegoat` | Interno (hoy sin credenciales); pasa a **Secreto** si se agrega autenticación | B | A | A | Sin usuario ni contraseña | V13.2.1 cuando se cierre T-IAC-03 | T-IAC-03* |
| S04 | `DT_API_KEY`, `DD_API_KEY` | Previsto: DS7 (GitHub Secrets) → entorno del step de P7 | F30, solo en `publicar-plataformas` (runner de la Mac) | **Secreto** | A | A | B | **No creadas** al 1-dic-2026, y DT y DD todavía no están levantados. En la corrida `46691199140`, `publicar-plataformas` falló (además, `main` aún no tiene `scripts/publicar.sh`). El respaldo es `scripts/publicar.sh --dir` en la Mac, con las llaves en el entorno local; el script no las imprime. La key de DT debería tener solo BOM_UPLOAD, PROJECT_CREATION_UPLOAD y VIEW_PORTFOLIO. | Mínimo privilegio sobre secretos (V13.3.2, parcial por T-CI-02); fuera del repo (V13.3.1) | T-SEC-01, T-CI-02* |
| S05 | `DT_URL`, `DD_URL` | Previsto: DS7 | F30 | Interno (no revelan secretos, pero describen la red local) | M | A | B | **No creadas** al 1-dic-2026 | — | T-CI-02* |
| S06 | `GITHUB_TOKEN` | Runner, por job | GitHub | **Secreto** (efímero) | A | A | B | `contents: read` por defecto; `security-events: write` solo en secretos, sast, sca e iac; `persist-credentials: false` | V13.3.2; Checkov `CKV2_GHA_1` en gate | T-CI-01 |
| S07 | `ZAP_AUTH_USER` / `ZAP_AUTH_PASS` | Entorno del job `dast` | Se generan por corrida (`openssl rand`) | **Secreto** la contraseña; el usuario (`zap<hex>`) es Interno | M | M | B | Solo se enmascaran `ZAP_AUTH_PASS` y `SESSION_SECRET`. El usuario existe solo en la BD efímera, que se destruye con `down -v`. `scripts/redactar_zap.sh` quita de los reportes ZAP (baseline y AF) las cookies y los valores de `password`, `verify` y `ZAP_AUTH_PASS`; si falla, el artefacto no se sube. Sin ellas, las regresiones fallan cerrado. | V13.3.1 | T-SEC-01 |
| S08 | Credenciales del runner self-hosted | Directorio de instalación del runner en la Mac | Registro con `config.sh` | **Secreto** | A | A | M | Runner `mac-pablo-devsecops`, online, registrado solo con la etiqueta `devsecops-local` | Acceso restringido al usuario de la Mac; quitar el runner al terminar | T-CI-02* |
| S09 | Contraseñas de administrador de DT y DD | Mac (DS5) | Configuración inicial | **Secreto** | A | A | B | DT y DD pendientes de levantar; se definen al instalarlos, fuera del repo y solo en localhost | Cambiar las contraseñas por defecto (V6.3.2, V13.2.3) | T-CI-02* |
| S10 | Secretos históricos de upstream: llave TLS de demo, `zapApiKey` | Historial de DS8 | Upstream | **Secreto comprometido**, sin uso | — | — | — | Borrados del árbol (PR #4); en el historial quedan 5 fingerprints en 3 bloques (EXC-SEC-01..03, en la tabla del issue #1, vencen el 2027-03-31; aprobación pendiente). gitleaks: 0 hallazgos sin excepcionar en `46691199140`. | gitleaks en gate y en pre-commit (PR #14), con `.gitleaksignore` comentado y con vencimiento | T-SEC-01 |

### 2.3 Datos operativos y de seguridad

| # | Dato | Dónde vive | Clasificación | C | I | D | Estado y controles | Amenazas |
|---|---|---|---|---|---|---|---|---|
| O01 | Logs de la app y del seed | DS3 (stdout, `docker logs` vía P8) | Interno; **Confidencial** mientras incluyan las contraseñas semilla (F15c) | M | A | M | Configuración redactada (PR #4) y gate de `dast` contra `SESSION_SECRET`/`cookieSecret` en los logs (PR #2). Falta: quitar las contraseñas del log del seed; codificar `userName` (V16.4.1); agregar quién, qué y cuándo (V16.2.1); registrar la autenticación (V16.3.1). Se pierden al recrear los contenedores (T-LOG-02). | T-LOG-01, T-LOG-02*, T-SEC-01 |
| O02 | Reportes de seguridad (SARIF, JSON, ZAP baseline y AF) | DS6: artefactos del run (7 y 30 días) y Code scanning | Interno | M | A | B | En un repo público, cualquier usuario de GitHub descarga los artefactos. Por eso `scripts/redactar_zap.sh` quita cookies y contraseñas, y `rep-dast` solo se sube si la redacción terminó bien (PR #2). | T-SEC-01 |
| O03 | Hallazgos centralizados | DS5 (DefectDojo, localhost) | Interno | M | A | B | Pendiente: DefectDojo no está levantado y P7 falla. Previsto: carga con `reimport-scan` (F31), o publicación manual. | T-CI-02* |
| O04 | SBOM CycloneDX 1.6 (app e imagen) | DS6, DS5 (Dependency-Track) | Interno (publicable) | B | A | B | Se genera en cada corrida (sca y build). No incluye las librerías vendorizadas de `app/assets/vendor` (R26); `VERSIONES.md` (PR #11) registra a mano jQuery y Bootstrap con su SRI. | T-SCA-01 |
| O05 | Imagen de contenedor | DS6 (`imagen.tar`, 1 día); Docker local | Interno | B | **A** | M | No se publica en registros; se reconstruye por commit; la escanean hadolint, Trivy, Grype (segundo escáner) y el gate KEV. En `46691199140`: Trivy 0 HIGH/CRITICAL y Grype 0 Critical/High con fix. | T-IAC-02 |
| O06 | Código, workflows, IaC y documentos de seguridad | DS8 (fork público) | Público | B | **A** | M | La integridad depende de PR revisados y checks requeridos. Al 1-dic-2026 ninguno de los dos está activo: protección de `main` apagada, `CODEOWNERS` solo en el PR #14 y Sirk02 sin aceptar la invitación. | T-CI-01 |
| O07 | Tutorial y estáticos | Imagen (`app/views/tutorial`, `app/assets`) | Público | B | M | B | JS y CSS vendorizados fuera del SBOM: jQuery 3.7.1 y Bootstrap 3.4.1 (PR #11; antes 1.10.2, con CVE-2020-11023 en CISA KEV, y 3.0.0), bootstrap-tour 0.8.0, Morris 0.4.3, Raphaël 2.1.0, html5shiv 3.6.2 y Font Awesome 4.0.1. ZAP 10003 solo ve Bootstrap 3.4.1 (EOL, EXC-DAST-03). | T-SCA-01 |
| O08 | HTML de cotizaciones de terceros | En tránsito (F07, F06a) | Público en origen, no confiable | B | M | B | PR #6: se reenvía como `text/plain; charset=utf-8` y PR #10 agrega `nosniff`, así que el navegador no lo interpreta: sus scripts ya no corren en el origen de la app ni pueden leer `/profile`. needle con timeouts de 5 s. | T-SSRF-01, T-XSS-01 |

\* Amenaza adicional al catálogo base, descrita en [`dfd.md` §8](dfd.md#8-amenazas-propuestas-fuera-del-catálogo-base). T-DOS-04 la agregó el modelo (`../threat-model/amenazas.md`).

## 3. Requisitos de protección por nivel (V14.1.2)

| Requisito | Público | Interno | Confidencial | Secreto |
|---|---|---|---|---|
| Almacenamiento | Sin restricción | Solo en sistemas del equipo | Cifrado de campo AES-256-GCM para SSN, DOB y cuenta (**pendiente**, T-PII-01); el resto, protegido por autorización | Nunca en el repo ni en la imagen. Contraseñas de usuario solo como hash (**pendiente**, T-AUT-03). Secretos técnicos en el entorno; las llaves de DT y DD, en GitHub Secrets (**pendiente**: sin crear). |
| Tránsito | — | TLS cuando sale del host | TLS fuera de loopback (local: 127.0.0.1, pendiente de aceptación como T-TLS-01) | Igual; además, nunca en la URL ni en la query string (V14.2.1) |
| Logs | Permitido | Permitido | No se registra, o se enmascara (V16.2.5) | Nunca. Se redacta (`[REDACTADO]`, `::add-mask::`, `redactar_zap.sh`) y el gate de `dast` lo comprueba para `SESSION_SECRET`/`cookieSecret`. |
| Acceso | Libre | Equipo (Pablo, Sirk02) | Solo el dueño del dato, más el administrador para beneficios (V8.2.1, V8.2.2: cumplen con PR #13 en la integración) | Mínimo privilegio (V13.3.2): el job que lo usa y nadie más |
| Retención | — | Artefactos: 1, 7 o 30 días; reportes en DefectDojo durante el proyecto | Mientras exista la cuenta; la BD efímera de CI se destruye en cada corrida (`down -v`) | Los efímeros mueren con el job. Los fijos se rotan si hay sospecha y se revocan al terminar el proyecto. |
| Verificación en el pipeline | Revisión de PR | Redacción de ZAP, revisión | Regresiones de `60-control-acceso.sh` (403 y IDOR) y pentest (WSTG-ATHZ-04); revisión manual de los DAOs | gitleaks (gate y pre-commit), Semgrep `ng-secreto-en-config` y `p/secrets`, gate de secretos en logs, Checkov `CKV2_GHA_1`, `.dockerignore` |

## 4. Nivel ASVS objetivo

**L2.**
- **Por qué:** la app guarda SSN, fecha de nacimiento y cuentas bancarias. ASVS 4.0.3, en su sección de niveles de verificación ("Application Security Verification Levels"), describe el Nivel 2 como el de las aplicaciones que contienen datos sensibles que requieren protección, y lo recomienda para la mayoría. ASVS 5.0 mantiene los tres niveles en su sección de niveles. La clase 1 presenta ASVS 4.0 con sus tres niveles; la definición de L2 que se cita aquí sale del estándar, no de las diapositivas.
- **Requisitos L3:** se toman algunos como referencia cuando el código tiene la falla concreta, aunque no se exijan en L2: V6.3.8 (enumeración de usuarios) y V1.3.12 (ReDoS, ya corregido en PR #5).
- **Detalle:** [`requisitos-asvs.md`](requisitos-asvs.md).

## 5. Decisiones y brechas sobre los datos

Estado de la aceptación al 1-dic-2026: el issue #1 no tiene el comentario "Aprobado" de Sirk02 (que además no ha aceptado la invitación como colaborador), así que ninguna excepción está aprobada. Aquí se usa "Riesgo aceptado" solo cuando ese comentario exista.

| Brecha | Datos | Decisión | Dueño | Revisión |
|---|---|---|---|---|
| PII sensible sin cifrar | D05, D06, D07 | **Pendiente de aceptación** (propuesta EXC-PII-01, la misma que usa `../threat-model/amenazas.md`). El laboratorio solo maneja datos sintéticos. Plan: cifrado de campo AES-256-GCM con `CRYPTO_KEY` por entorno y llave fuera del repo (`fix/cifrado-pii`). Falta agregar la fila al issue #1 y obtener el "Aprobado" de Sirk02. | Pablo | Vence 2027-01-31 |
| Contraseñas en claro | D01, D02 | Pendiente: bcrypt o argon2 en `addUser` y `validateLogin`, y migración de la semilla | Pablo | Backlog |
| Contraseñas semilla en el log y en la imagen | D02, O01 | Pendiente: no imprimir `USERS_TO_INSERT` en `db-reset.js` y sacar el script de la imagen de `web` (target o imagen de seed aparte) | Pablo | Backlog |
| Enumeración de usuarios por JSON con operadores | D03 | Pendiente: convertir `userName` a string o rechazar valores que no lo sean (T-INY-03) | Pablo | Backlog |
| Datos de otros usuarios por IDOR y sin rol | D08, D09 | Mitigada en la integración con PR #13 (T-IDOR-01, T-ACL-01); rige en `main` al fusionarlo | Pablo | Merge del PR #13 |
| Cookie sin `Secure` y HTTP sin TLS | D04, D01 | **Pendiente de aceptación:** solo loopback y CI efímero (T-TLS-01). `Secure` se activa con `COOKIE_SECURE=true` detrás de TLS (PR #10). La IGNORE 10011 de `.zap/rules.tsv` dice "Aprobó: Sirk02, issue #1", pero la tabla del issue #1 no tiene esa fila (propuesta: EXC-DAST-07). | Pablo | Vence 2027-03-31 |
