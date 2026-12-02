# Fase 5 · IaC y contenedor: escaneo antes y después

**Alcance.** IaC de NodeGoat upstream (`c5cb68a`) frente a la integración `e1f1449` (PR #9), que suma al pipeline (#2) los 11 PR #3–#8 y #10–#14. `infra/Dockerfile`, `infra/docker-compose.yml` y `.dockerignore` endurecidos llegan con el #2 (`d6d1cb2`, `git show --stat d6d1cb2`). El #8 (`e343f8e`) borra los archivos de upstream de la raíz, que hacían fallar Checkov (`-d .`) y KICS (`-p /src`), fija libssl3/libcrypto3/zlib, sube Mongo a 8.0.38 y agrega Grype como 2.º gate (`git diff f955a5a e343f8e`). CKV2_GHA_1 lo cierra el #3.

| Marca | Fuente |
|---|---|
| Antes | `security/evidencia/antes/`: `hadolint.json`, `results_json.json` (Checkov 3.4.14) y `trivy-image.json` (Trivy 0.69.3 sobre `ngantes-web`, construida en local en arm64) |
| † | Medición local del 1-dic, **sin versionar** (archivos en el anexo C). Usa las imágenes por digest del CI y la misma DB de Grype que el run (06:28 UTC) |
| Después | Run [46691199140](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140) (`e1f1449`, merge `acf1b99`): `security/evidencia/despues/iac/`, `security/sbom/sbom-imagen.cdx.json` y el log del job `iac`. Run 46676793270 (`dc1eff9`): su `rep-iac` |
| NVD, EPSS, KEV | API NVD 2.0, FIRST (2026-12-01) y CISA `2026.11.30` (1810 entradas, el mismo catálogo que usó `kev_gate.sh` en el run) |

`security/evidencia/` está en el commit `3789148` (rama `docs/seguridad`). Ni `e1f1449` ni `main` lo tienen hasta que esa rama se fusione.

## 1. Resumen por gate (job `iac`, numeración de `politica-de-bloqueo.md` §2)

| # | Gate (bloquea si) | Antes (upstream; Mongo: 4.4.29, el pin del #2) | Después |
|---|---|---|---|
| 9 | hadolint (warning+) | 1 info DL3066: **no habría bloqueado** | 0 |
| 10 | Checkov `dockerfile` (cualquier fallo) | 1: CKV_DOCKER_2 | 0 (48 OK) |
| 11 | Checkov `github_actions` | 2: CKV2_GHA_1 | 0 (308 OK) |
| 13 | KICS (Medium+) | **9 M + 5 L** † | 0 M + 1 INFO (1 M suprimido por EXC-IAC-01) |
| 14 | Trivy config (H/C) | 0; 1 LOW (DS-0026) †: **no habría bloqueado** | 0; con todas las severidades, 27 OK / 0 FAIL † |
| 15 | Trivy imagen (H/C con corrección) | **14 C + 74 H**. Además, el escaneo local con secretos encontró `server.key` (el gate 15 no escanea secretos; lo controlan `.dockerignore` y los `COPY` explícitos del #2 y el borrado de la llave en el #4) | 0 |
| 16 | KEV de imágenes (KEV con corrección) | App: **2** (binario node 12) †. Mongo 4.4.29: 0 (1 KEV `wont-fix`) † | 0 y 0 |
| 17 | Grype imagen, desde el #8 (H/C con corrección) | **116** (16 C + 100 H) † | 0 |
| — | Grype Mongo (solo KEV) | 4.4.29: **104 C + 399 H** con corrección † | 3 H (js-yaml) |

Checkov "antes" es 3.4.14 local y "después" 3.4.12 del CI: los checks OK no son comparables. El guardián de Checkov (gate 12) pasa en el run.

## 2. Hallazgos de configuración

Fuentes: `hadolint.json`, `results_json.json`, `kics-antes.json` †, `trivy-config-antes.json` † → `hadolint.json`, `checkov-*.json`, `kics/results.json`. Los controles (línea y PR) están en §4: vienen del #2, y los hallazgos de los archivos de la raíz salen del escaneo cuando el #8 los borra.

| Regla (CWE) | Sev. | Antes | Después | Veredicto |
|---|---|---|---|---|
| hadolint DL3066 | info | `Dockerfile:17` `USER $USER` | 0 | TP: el UID depende del `/etc/passwd` |
| Checkov CKV_DOCKER_2 | — | `/Dockerfile` | 0: lo cerró el #8 al borrar `/Dockerfile`; el HEALTHCHECK viene del #2 | TP |
| Checkov CKV2_GHA_1 ×2 | — | `lint.yml`, `e2e-test.yml` | 0: el #3 borra esos workflows | TP: token con permisos por defecto |
| KICS Capabilities Unrestricted (400) | M | `web`, `mongo` | 0 | TP |
| KICS Traffic Not Bound To Host Interface (693) | M | `web` | 0 | TP |
| KICS Healthcheck Not Set (703) | M | `web`, `mongo` | 0 (+1 en `seed`: EXC-IAC-01, §5) | TP |
| KICS Memory Not Limited (770) | M | `web`, `mongo` | 0 | TP |
| KICS Security Opt Not Set (693) | M | `web`, `mongo` | 0 | TP |
| KICS Cpus Not Limited (400) | L | `web`, `mongo` | 0 | TP |
| KICS Healthcheck Instruction Missing (710) | L | Dockerfile:7 | 0 | TP |
| KICS Chown Flag Exists (282) | L | Dockerfile:13 | 0 | TP: el proceso podía reescribir su código |
| KICS Unnamed Build Stages (710) | L | Dockerfile:11 | 0 | TP (mantenibilidad) |
| KICS Shared Volumes Between Containers (693) | INFO | — | compose:11 | **FP**: `mongo-data` solo lo monta `mongo` |
| Trivy config DS-0026 | LOW | `Dockerfile` † | 0 † | TP |

Trivy config solo analiza el Dockerfile: su gate **habría pasado sobre upstream**. Los hallazgos de IaC los encuentran KICS y Checkov.

## 3. Imágenes antes y después

### 3.1 App (`trivy-image.json`, `grype-imagen-antes.json` † → `trivy-imagen.json`, `grype-imagen.json`)

| | Antes: `node:12-alpine`, Alpine 3.15.4 EOSL | Run 46676793270 (`dc1eff9`, 15:18 UTC): OpenSSL fijado, zlib no | Después | Qué lo cerró · veredicto |
|---|---|---|---|---|
| Trivy, SO | 23 con corrección: 1 C (zlib), 8 H (OpenSSL 1.1.1n), 14 M | 0 H/C | 0 | Base node 24 por digest (#2) · TP |
| Trivy, paquetes Node | 125; con corrección 13 C + 66 H: **app** (`/home/node/app`) 9 C + 38 H, **npm de la base** 4 C + 28 H (por `PkgPath`) | 0 | 0 | App: #7 `fix/sca` y `--omit=dev`. npm: base nueva sin npm (#2) · TP |
| Trivy, secretos | `artifacts/cert/server.key` **dentro de la imagen** | No se escanea | No se escanea | Desde el #2, `COPY` explícitos y `.dockerignore` (`artifacts/cert`, `*.key`, `*.pem`); el #4 borra la llave · TP |
| Grype, C/H con corrección | **116** de 289: 80 npm, 27 binario node, 9 apk † | **1 Critical**: zlib 1.3.2-r1 CVE-2026-4738, fix 1.4-r0. No bloqueó: aún no existía el gate 17 | 0 (18 matches sin corrección) | `zlib=1.4-r0` y gate 17 (#8) · TP |
| KEV con corrección | 2 en `node 12.22.12` † | 0 | 0 | Base node 24 (#2) · TP |
| Residual sin corrección | — | Igual que después | 10 H en OpenSSL 3.5.9-r2 (5 CVE ×2, por CPE, fix `unknown`), swig `not-fixed`, 3 M busybox (CVE-2025-60876), 4 M OpenSSL | CVE-2026-124709: **FP** (CPE `< 3.5.10`; no ve el backport de r2). CVE-2026-107493, -107494, -121482 y -84786: no determinable por CPE / no alcanzable (node no enlaza la libssl3 del sistema). swig: no afectado (VEX). busybox: no evaluado |
| Configuración | `User: node`, sin HEALTHCHECK. El Dockerfile no define CMD; la imagen hereda `CMD ["node"]` de `node:12-alpine` | — | `User: 1000:1000`, HEALTHCHECK, `CMD ["node", "server.js"]` | #2 |
| Gate 15 (Trivy imagen, `politica-de-bloqueo.md` §2) | **Rojo** | Verde | Verde | — |

### 3.2 Mongo (Grype)

| | Upstream hoy: `mongo:4.4` = 4.4.30 † | Antes (#2: `mongo:4.4.29`, arm64) † | Después: `mongo:8.0.38` | Veredicto |
|---|---|---|---|---|
| SO | Ubuntu 20.04, EOSL (`img-mongo_4.4.json`) | Ubuntu 20.04 | Ubuntu 24.04 | — |
| C/H con corrección | 96 C + 371 H (`grype-mongo44.json`) | **104 C + 399 H** (`grype-mongo-4.4.29.json`): 496 en las *database tools* (Go), 4 `gosu`, 3 js-yaml | **3 H**: js-yaml 3.13.1 (`grype-mongo.json`) | 4.4: TP. js-yaml: no afectado (EXC-IAC-02 propuesta: solo lo usa el entrypoint) |
| KEV | libbrotli1 CVE-2026-111497, `wont-fix` | El mismo | 0 | TP sin corrección: no bloquea (§8.2) |
| MongoBleed CVE-2025-14847 (KEV) | No afectada (NVD: 4.4 < 4.4.30) | **Afectada**; Grype no la reporta | No afectada (8.0 < 8.0.17) | TP no detectado |

**Fijar 4.4.29 en el #2 congeló MongoBleed (KEV), que el tag mutable ya habría corregido en 4.4.30.**

## 4. Controles endurecidos y trazabilidad

D = `infra/Dockerfile`, C = `infra/docker-compose.yml`. Traza: CWE · Top 10:2025 (listas de `OWASP/Top10`; CWE-250, 400, 710 y 770 no están en ellas) · ASVS 5.0.0 (`requisitos-asvs.md`; el V14 *Configuración* de la 4.0.3 que usa la clase corresponde a V13 y V15.2).

| Línea | Control | PR | Cierra | Traza |
|---|---|---|---|---|
| D:6, 12 | `FROM node:24.23.0-alpine3.24@sha256:da569d43…` (antes `node:12-alpine`) | #2 | Trivy SO 1 C + 8 H; 2 KEV | CWE-1104 · A03 · V15.2.1 |
| D:6, 23 | Etapa `AS deps` | #2 | KICS *Unnamed Stages* | CWE-710 |
| D:8-9, 13 | `npm ci --omit=dev --ignore-scripts`; `NODE_ENV=production` (antes `npm install --production`) | #2 | Build reproducible, sin scripts ni modo desarrollo | A03 · V15.2.3, V13.4.2 |
| D:18 | `apk add libssl3=3.5.9-r2 libcrypto3=3.5.9-r2 zlib=1.4-r0` | **#8** | CVE-2026-124709 (Trivy HIGH), CVE-2026-4738 (Grype Critical) y 4 CVE de OpenSSL ×2 (Grype High; Trivy MEDIUM/LOW, fix en r1) | CWE-1104 · A03 · V15.2.1 |
| D:19-21 | Sin npm, npx, corepack ni yarn | #2 | npm de la base: 4 C + 28 H | CWE-1104 · A03 · V15.2.3 |
| D:22-27 | `COPY` explícitos sin `--chown` | #2 | KICS *Chown*; llave TLS en la imagen | CWE-282 · A01 · V13.3.1 |
| D:29 · C:8 | `USER 1000:1000` · `user: "999:999"` | #2 | DL3066; `runAsNonRoot` | CWE-250 |
| D:31-32 · C:19-23, 58-63 | `HEALTHCHECK` y healthchecks del compose | #2 (C:20, `mongosh`: **#8**) | CKV_DOCKER_2, DS-0026 y KICS ×3 | CWE-703 · A10 · V15.2.2 |
| D:33 · C:27-39, 56-57 | `CMD` en forma exec; `seed` de una sola ejecución (antes `sh -c "… npm start"`) | #2 | Sin npm ni bucle de shell en el runtime | V15.2.3 |
| C:7 | `mongo:8.0@sha256:479e85ce…` (8.0.38; antes `mongo:4.4`, fijada en 4.4.29 por el #2) | **#8** | 503 → 3 C/H; KEV; MongoBleed | CWE-1104 · A03 · V15.2.1 |
| C:9-10, 47-48; 33 | `read_only` + `tmpfs`; en `seed` (33) solo `read_only` | #2 | T-IAC-02: sin escritura tras un RCE | CWE-250 · V13 |
| C:12-13, 34-35, 49-50 | `cap_drop: [ALL]` y `no-new-privileges` | #2 | KICS *Capabilities* y *Security Opt* ×2 | CWE-250 · A02 (CWE-16) · V13 |
| C:15-17, 52-54 | `mem_limit`, `cpus` y `pids_limit` | #2 | KICS *Memory* y *Cpus* ×2 (T-IAC-01) | CWE-770, 400 · V15.2.2 |
| C:45 | `SESSION_SECRET: ${SESSION_SECRET:?…}` | #2 | Secreto fuera del repo | CWE-798 · A07 · V13.3.1 |
| C:46 | `127.0.0.1:${NG_PORT:-4000}:4000` | #2 | KICS *Traffic Not Bound* | CWE-693 · A06 |
| C:64-66 | Red `datos` con `internal: true` | #2 | Mitiga T-IAC-03 | V13.2.1 pendiente (§8.6) |

**Requisitos del enunciado (Fase 5).** Imagen mínima, no root y versiones fijas: D:6-33 y `User: 1000:1000` en `trivy-imagen.json` (no es distroless, §8.4). IaC de despliegue: C, el mismo archivo en local y en el job `dast`. Escaneo de IaC: gates 9-14 (§2). Imagen con Trivy: gate 15, más KEV (16) y Grype (17) (§3). Antes y después: §1-§3. SAMM (clase de IaC): Environment Management (Configuration hardening, Patch & update) y Secure Deployment (Secret management).

## 5. Excepción EXC-IAC-01

| Campo | Valor |
|---|---|
| Hallazgo y mecanismo | KICS *Healthcheck Not Set* (MEDIUM, CWE-703) en `services.seed`, suprimido con `# kics-scan ignore-block` en compose:26. Registro: issue #1 (`excepciones.md`, fila 4) |
| Justificación | `seed` corre una vez (`restart: "no"`, 39); `web` comprueba su éxito con `service_completed_successfully` (56-57) |
| Aprobador previsto · vence | Sirk02. Estado: **SIN aprobar al 1-dic** (issue #1 con 0 comentarios; invitación pendiente). Vence el 2027-03-31 |
| Verificación | Gate 18 del run: `OK  kics ignore-block vigente hasta 2027-03-31 -> infra/docker-compose.yml:26` (`Excepciones vigentes: 15 (tope: 16)`). Solo comprueba el texto `Aprobó:` |
| Alcance y riesgo residual | Sin la línea 26, KICS da 1 MEDIUM (este) + 1 INFO (`kics-despues-sin-ignore-block.json` †). Riesgo bajo: `seed` corre con `read_only`, `cap_drop` y `no-new-privileges` (33-35), sin puertos, pero sin límites (§8.5) |

> **Bloqueo antes de la entrega.** El paso 2 del proceso de la clase 5 (aprobación) no ocurrió (`excepciones.md:6-7`, `politica-de-bloqueo.md` §11.5). Sirk02 debe aceptar la invitación y comentar "Aprobado" en el issue #1.

## 6. Lección: un solo escáner deja puntos ciegos

| Caso | Trivy | Grype | Qué lo cerró |
|---|---|---|---|
| Binario `node 12.22.12`: CVE-2026-111497 y CVE-2023-44487 (KEV) | 0: no cataloga el binario (`trivy-image.json`) | 2 KEV con corrección † | Base node 24 (#2) |
| zlib CVE-2026-4738 y OpenSSL CVE-2026-107496, -88823, -95691, -95692 (×2 paquetes) en la base sin pins | **Todos por debajo de HIGH**: zlib MEDIUM; OpenSSL 3 MEDIUM y 1 LOW, fix r1 (`img-node_24-alpine.json` †). Run 46676793270: 0 H/C | **9 C/H con corrección**: zlib Critical + 8 High (`grype-ngexp-deps_app_node24.json` †). Run 46676793270: zlib Critical | Pins y gate 17 (`e343f8e`, `devsecops.yml:307-311`). Al revés, CVE-2026-124709: Trivy lo da corregido en r2 y Grype sigue emparejándolo por CPE (FP); `--only-fixed` evita el bloqueo |
| Mongo 4.4: MongoBleed (4.4.29) y libbrotli1 CVE-2026-111497 (KEV) | 4.4.29 no se escaneó. Inferencia: Trivy no cubre paquetes deb de repos de terceros (`mongodb-org-server`). En 4.4.30 no lista libbrotli1 (`img-mongo_4.4.json` †) | No reporta MongoBleed. libbrotli1 sale `wont-fix` y `kev_gate.sh:18` lo deja pasar † | Comparar la versión con NVD → 8.0.38 (#8) |

**Conclusiones.** (1) Los 9 C/H que Grype bloqueaba en la base sin pins estaban todos por debajo de HIGH en Trivy: solo con el gate 15 habrían pasado. Grype además ve el binario de node; Trivy ve antes los backports de la distro. (2) "Con corrección" depende del feed de cada escáner. (3) Un KEV `wont-fix` pasa en silencio. (4) En imágenes de terceros hay que comparar la versión con el advisory del fabricante.

## 7. Priorización (CVSS + EPSS + KEV + alcanzabilidad)

| CVE | Componente | Severidad (fuente) | EPSS (percentil) | KEV | Alcanzable | Prioridad → estado |
|---|---|---|---|---|---|---|
| CVE-2026-111497 | node 12.22.12; libbrotli1 (Mongo 4.4) | Grype: Critical (node), High (libbrotli1); NVD: 9.8 | 0.99987 (0.99983) | 2026-10-27 | No evaluado: es KEV (árbol de la clase 4) | **Inmediata** → #2 y #8 |
| CVE-2023-44487 | node 12.22.12 | High (Grype) | 0.99999 (0.99998) | 2023-10-10 | No: `http`/`https.createServer`, sin HTTP/2 | **Inmediata** → #2 |
| CVE-2025-14847 | MongoDB 4.4.29 | 7.5 (3.1) y 8.7 (4.0), CVSS del CNA MongoDB (vía NVD) | 0.78501 (0.99589) | 2025-12-29 | Sí, por red: `web` y `seed` llegan sin credenciales (compose:32, 44) | **Inmediata** → 8.0.38 |
| CVE-2022-37434 | zlib 1.2.12 | Critical (Trivy) | 0.19243 (0.97398) | No | No evaluado | Alta → #2 |
| CVE-2026-4738 | zlib 1.3.2-r1 | 9.4 (CVSS 4.0 del CNA `tech.gov.sg`; NVD: Awaiting Analysis); Trivy MEDIUM | 0.00378 (0.33891) | No | No: NVD describe la copia de zlib en GDAL (`frmts/zlib/contrib/infback9`, `inftree9.c`); `infback9` es un módulo `contrib` que la libz de Alpine no incluye (0 `inflateBack9` en `/usr/lib/libz.so.1` †), y node no enlaza la zlib del sistema | Baja; se fija porque el gate 17 la bloquea → #8 |
| CVE-2026-124709 | libssl3 3.5.9-r0 | 7.5 (CVSS 3.1 de CISA-ADP; NVD: Awaiting Analysis) | 0.00649 (0.52417) | No | No: node no enlaza la libssl3 del sistema (`ldd`: musl, libstdc++, libgcc; `ng_deps.json`) y no usa QUIC | Baja → pin r2 (#8) |
| GHSA-2883-xcg3-v3hh (CVE-2026-84375), GHSA-52cp-r559-cp3m (CVE-2026-59869), GHSA-5p4m-2wfm-xmqj (sin CVE) | js-yaml 3.13.1 (Mongo 8.0.38) | High 7.5 (Grype) | 0.00552 (0.47515), 0.00517 (0.45483); el GHSA sin CVE no tiene EPSS | No | No: solo el entrypoint | Baja → residual (EXC-IAC-02) |

## 8. Riesgo residual y pendientes

1. **Mongo sin gate CVSS:** 3 H en js-yaml. Gate sobre `$MONGO_IMG` con EXC-IAC-02 (`politica-de-bloqueo.md` §11.2) o esperar una imagen corregida.
2. **KEV `wont-fix` invisible:** `kev_gate.sh:18` solo mira `fix.state=="fixed"`. Propuesta: `::warning::` y excepción obligatoria.
3. **OpenSSL r2 en Grype:** 10 H por CPE con fix `unknown`. Trivy no los lista: `appimg-node24u.json` † (Trivy 0.69.3, 13:30 UTC; la imagen tiene libssl3 3.5.9-r2 según `grype-app-node24u.json` †) da 0 de SO con todas las severidades. El `trivy-imagen.json` del run no lo prueba (usa `--severity HIGH,CRITICAL --ignore-unfixed`).
4. **Imagen no distroless:** quedan apk-tools, busybox y ssl_client (CVE-2025-60876). Sin apk-tools ni ssl_client, Grype da 3 matches y 0 C/H (`grype-app-node24min.json` †).
5. **`seed` sin límites** de memoria, CPU ni pids (compose:27-39).
6. **T-IAC-03:** Mongo sin `--auth` ni TLS; URI sin credenciales (compose:32, 44). Solo lo mitiga la red `internal`.
7. **Imagen sin firma ni atestación** (cosign, clase 8): no hay control de *Tampering* entre el build y el despliegue.
8. **Textos:** "publicado hoy" → "detectado hoy" en el cuerpo del PR #8 (el mensaje de `e343f8e` no se reescribe). "Trivy no lo reporta" (zlib) → "Trivy lo clasifica MEDIUM" en `infra/Dockerfile:17` y el cuerpo del PR #8 (pendientes), y en `politica-de-bloqueo.md:116`, `pentest-plan.md:385` y `madurez/samm.md:206` (ya corregidos en `security/`).
9. **Comparabilidad:** el "antes" original usó Checkov 3.4.14 y Trivy 0.69.3 en arm64; el "después", las versiones del CI en amd64.

## Anexo A. Deriva del día (CVE-2026-124709 y zlib)

| UTC, 1-dic | Evidencia | Resultado |
|---|---|---|
| 07:02 y 13:22 | Trivy 0.69.3 sobre `node@sha256:da569d43…` (`trivy-node24-alpine.json` † amd64, `img-node_24-alpine.json` † arm64) | OpenSSL 3.5.9-r0: 10 MEDIUM/LOW (fix r1), **sin** CVE-2026-124709; zlib MEDIUM; 0 H/C |
| 13:29 | Grype sobre la app en esa base, sin pins (`grype-ngexp-deps_app_node24.json` †) | 9 C/H con corrección |
| 13:22–14:14 | Validación del #8 con Trivy (cuerpo del #8, `infra/Dockerfile:16`; sin JSON) | **CVE-2026-124709 HIGH**, fix 3.5.9-r2, misma base por digest |
| 14:14 | Fecha de autor común de `fcc7241`, `7832b39` y `e343f8e` (rebases del mismo commit) | Pin de OpenSSL en los tres; zlib y gate 17 solo en `e343f8e` |
| 14:38 | Run 46668900261: PR #9 (integración) con el #8 en `fcc7241` (`a3afd8a`) | Trivy 0 H/C con `zlib 1.3.2-r1` en el SBOM; sin Grype de imagen |
| 15:18 | Run 46676793270 (`dc1eff9`, con `7832b39`) | Trivy 0 H/C; Grype 1 Critical con corrección (zlib), que no bloqueó porque aún no existía el gate 17 |
| 16:25 → 16:32 | `e343f8e` → run 46691199140 | Trivy 0, Grype 0 con corrección, KEV 0 y 0 |

**Precisión.** El cuerpo del PR #8 y el mensaje del commit `e343f8e` dicen que el CVE se publicó "hoy". NVD lo publicó el **2026-11-17** (CNA OpenSSL): DoS en servidores QUIC, CWE-401. El 1-dic cambió la DB de Trivy, no el CVE. Fijar por digest congela los bytes, no el riesgo; por eso el pipeline corre en cada PR y cada noche (`devsecops.yml:13`).

## Anexo B. Reproducción de las mediciones †

```bash
# Versión y digest completos de las herramientas (devsecops.yml:35-41)
eval "$(sed -n '35,41p' .github/workflows/devsecops.yml | sed -E 's/^ +(IMG_[A-Z]+): +(.+)$/export \1="\2"/')"
mkdir -p src out && git archive c5cb68a | tar -x -C src
# ngantes-web: proyecto compose "ngantes", servicio "web" (labels de trivy-image.json).
# Para igualar el CI: DOCKER_DEFAULT_PLATFORM=linux/amd64
docker compose -p ngantes -f src/docker-compose.yml build web
docker save ngantes-web:latest -o ngantes-web.tar
docker run --rm -v "$PWD/src:/src:ro" -v "$PWD/out:/out" "$IMG_KICS" scan -p /src \
  --type Dockerfile,DockerCompose,Ansible -o /out/kics --report-formats json --fail-on critical,high,medium --disable-secrets
docker run --rm -v "$PWD/src:/src:ro" -v "$PWD/out:/out" "$IMG_TRIVY" config --format json -o /out/trivy-config-antes.json /src
docker run --rm -v "$PWD:/w" "$IMG_GRYPE" docker-archive:/w/ngantes-web.tar -o json=/w/out/grype-imagen-antes.json
docker run --rm -v "$PWD:/w" "$IMG_GRYPE" --platform linux/amd64 \
  "registry:mongo:4.4.29@sha256:52c42cbab240b3c5b1748582cc13ef46d521ddacae002bbbda645cebed270ec0" \
  -o json=/w/out/grype-mongo-4.4.29.json
# Alcanzabilidad de CVE-2026-4738 y CVE-2026-124709 en la base
docker run --rm --entrypoint sh "$IMG_NODE" -c 'grep -c inflateBack9 /usr/lib/libz.so.1; ldd /usr/local/bin/node'
```

Las mediciones † se hicieron en arm64 y sin `--platform`. Repetir el Grype de Mongo con `--platform linux/amd64` iguala el CI.

## Anexo C. Evidencia † por versionar

| Destino | Archivos |
|---|---|
| `security/evidencia/antes/` | `kics-antes.json` (KICS v2.2.1), `trivy-config-antes.json` y `trivy-config-despues-todas.json` (Trivy 0.76.2, 16:51 y 16:55 UTC), `grype-imagen-antes.json` (Grype 0.122.1), `grype-mongo-4.4.29.json` (arm64) y `kics-despues-sin-ignore-block.json` |
| `security/evidencia/mediciones-pr8/` | `grype-ngexp-deps_app_node24.json`, `grype-app-node24u.json`, `grype-app-node24min.json`, `appimg-node24u.json`, `grype-mongo44.json`, `img-mongo_4.4.json`, `trivy-node24-alpine.json` e `img-node_24-alpine.json` |
