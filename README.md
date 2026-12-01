# Proyecto final DevSecOps

[![devsecops](https://github.com/PabloP150/nodegoat-devsecops/actions/workflows/devsecops.yml/badge.svg?branch=main)](https://github.com/PabloP150/nodegoat-devsecops/actions/workflows/devsecops.yml)

Fork de [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) (Node.js/Express, MongoDB y plantillas swig) para el proyecto final **"Desarrollo seguro de una aplicación"** del curso Seguridad en el Desarrollo (Universidad Galileo). El proyecto recorre el ciclo de desarrollo seguro completo sobre esta aplicación:

- diagnóstico de madurez con OWASP SAMM;
- diseño con DFD y requisitos OWASP ASVS 5.0;
- modelo de amenazas STRIDE en OWASP Threat Dragon;
- pipeline DevSecOps con gates reales (secretos, SAST, SCA/SBOM, build, IaC, DAST y publicación);
- corrección de hallazgos mediante pull requests;
- plan de pentest basado en OWASP WSTG v4.2.

> **Advertencia: aplicación intencionalmente vulnerable.** NodeGoat existe para enseñar el OWASP Top 10, y este fork **todavía conserva vulnerabilidades sin corregir** (ver [Estado de la remediación](#estado-de-la-remediación)). Ejecútala **solo en local o en el contenedor efímero del pipeline**. El compose publica el puerto únicamente en `127.0.0.1` y la base de datos va en una red `internal`. No la expongas a internet, no la despliegues en una nube compartida y no uses datos reales. Las cuentas semilla (`admin/Admin_123`, etc.) son públicas.

| Integrante | Usuario de GitHub | Rol |
|---|---|---|
| Pablo | [PabloP150](https://github.com/PabloP150) | Desarrollo: pipeline, scripts, IaC, correcciones y documentación |
| Sirk02 | [Sirk02](https://github.com/Sirk02) | Revisor y aprobador de los PR y de las excepciones ([issue #1](https://github.com/PabloP150/nodegoat-devsecops/issues/1)); co-defensor. Al 1-dic-2026 su invitación como colaborador (`write`) está **pendiente de aceptar**. Mientras no la acepte, GitHub no cuenta sus aprobaciones. |

**Entrega:** miércoles 2 de diciembre de 2026, 18:00. Se califica el último commit anterior a esa hora.

**Contenido**

1. [Estado y pendientes de la entrega](#estado-y-pendientes-de-la-entrega)
2. [Estructura del repositorio](#estructura-del-repositorio)
3. [Requisitos](#requisitos)
4. [Ejecutar la aplicación en local](#ejecutar-la-aplicación-en-local)
5. [Correr los escaneos en local](#correr-los-escaneos-en-local)
6. [Pipeline en CI](#pipeline-en-ci)
7. [Secretos en GitHub](#secretos-en-github)
8. [Dependency-Track, DefectDojo y runner self-hosted](#dependency-track-defectdojo-y-runner-self-hosted)
9. [Resultados: línea base y estado actual](#resultados-línea-base-y-estado-actual)
10. [Estado de la remediación](#estado-de-la-remediación)
11. [Ética y alcance](#ética-y-alcance)
12. [Uso de IA](#uso-de-ia)
13. [Documentos de seguridad](#documentos-de-seguridad)
14. [README original de OWASP NodeGoat](#readme-original-de-owasp-nodegoat)

---

## Estado y pendientes de la entrega

**Estado al 1 de diciembre de 2026**

- `main` sigue en `c5cb68a`, el código de upstream. Los PR #2 a #14 están publicados y **abiertos**: ninguno está fusionado y ninguno tiene revisiones.
- El ensayo de integración es el PR #9 (`ci/prueba-integracion@e1f1449`: el pipeline (#2) más los otros 11 PR, #3–#8 y #10–#14). En su run [`46691199140`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140), las 7 etapas y `gate-final` terminan en `success`. La corrida queda en `failure` solo por `publicar-plataformas`, que no es un check requerido ([ver abajo](#dependency-track-defectdojo-y-runner-self-hosted)).
- Las [demostraciones de gates](#demostración-de-los-gates) están preparadas en local y se suben cuando `main` esté en verde.
- Este README describe el código de `e1f1449`. Las cifras de CI son las del run `46691199140`.

**Pendientes, en este orden.** Hasta que se cierren, las secciones afectadas los marcan como *pendiente*.

| # | Pendiente | Sección |
|---|---|---|
| 1 | Sirk02 acepta la invitación de colaborador (`write`) | [Protección de `main`](#protección-de-main) |
| 2 | Fusionar en orden #2 → #3 … #8 → #14, sin protección (adopción por etapas). #9 se cierra sin fusionar | [Estado de la remediación](#estado-de-la-remediación) |
| 3 | Crear los secretos `DT_*` y `DD_*`. Con #2 fusionado, enlazar el run verde de `publicar-plataformas` en un push a `main` y las capturas de DT y DefectDojo | [Secretos](#secretos-en-github), [DT y DefectDojo](#dependency-track-defectdojo-y-runner-self-hosted) |
| 4 | Con `main` en verde, activar la protección de `main` (plan A o B; registrar la fecha y la salida de la API), fusionar bajo protección #10 → #11 → #12 → #13 (`strict: true`) y subir las demos de gates | [Protección de `main`](#protección-de-main), [Demos](#demostración-de-los-gates) |
| 5 | Registrar en el issue #1 los IDs que faltan. Sirk02 comenta "Aprobado" en el issue y aprueba los PR | [Excepciones](#excepciones) |
| 6 | Activar las alertas y las correcciones automáticas de Dependabot (el `dependabot.yml` llega con #14) y enlazar uno de sus PR | [Guardrails](#guardrails-del-propio-pipeline) |
| 7 | Hacer que el AF autenticado falle cerrado sin sesión (`failOnWarning: true` o test `stats.auth.success >= 1` con `onFail: error`; hoy un login fallido solo da warning) y comprobarlo con una contraseña errónea | [Correr los escaneos en local](#correr-los-escaneos-en-local) |
| 8 | Subir la rama `docs/seguridad`: `security/evidencia/antes/`, `security/evidencia/despues/` (una subcarpeta por artefacto) y `security/sbom/` ya están en su commit local `3789148`, sin push. Antes, aplicar los cambios que indica la sección de resultados | [Resultados](#resultados-línea-base-y-estado-actual) |
| 9 | Pasar un verificador de enlaces relativos sobre este README y `security/` | [Documentos de seguridad](#documentos-de-seguridad) |

---

## Estructura del repositorio

Además del código de NodeGoat (`app/`, `config/`, `server.js`, `artifacts/db-reset.js`), el repositorio contiene lo que sigue. De `security/`, hoy solo `vex/` está en las ramas remotas. `sbom/` y `evidencia/` están en el commit local `3789148` de `docs/seguridad`, sin subir. El resto se commitea antes de la entrega: lo marcado *(pendiente)* todavía no existe en ninguna rama.

```text
.github/
  workflows/devsecops.yml      # pipeline completo (único workflow: los de upstream se eliminaron en #3)
  actionlint.yaml              # etiqueta del runner self-hosted (devsecops-local)
  CODEOWNERS                   # PabloP150 y Sirk02 en todo el repo (#14)
  dependabot.yml               # npm en /, github-actions en / y docker en /infra, semanal (#14)
  pull_request_template.md     # plantilla de PR de remediación (#14)
  ISSUE_TEMPLATE/              # aceptacion-riesgo.md: solicitud de excepción (#14)
.pre-commit-config.yaml        # gitleaks-docker v8.30.1 y Semgrep v1.187.0 (reglas propias, ERROR) antes del commit (#14)
.semgrep/reglas/               # 8 reglas SAST propias con sus pruebas: 6 ng-* (app) y 2 gha-* (workflows)
.semgrepignore                 # exclusiones de Semgrep (vendor, tests, reportes)
.zap/
  rules.tsv                    # reglas pasivas del ZAP baseline: FAIL bloquea, WARN avisa, IGNORE con aprobación y vencimiento
  rules-full.tsv               # reglas activas en FAIL (40012, 40014, 20019, 90019) para el full scan local y el AF
  plan.yaml                    # ZAP Automation Framework: escaneo autenticado (spider + escaneo activo)
app/assets/vendor/VERSIONES.md # jQuery 3.7.1 y Bootstrap 3.4.1 vendorizados, con su hash SRI (#11)
infra/
  Dockerfile                   # node 24 alpine por digest, OpenSSL 3.5.9-r2 y zlib 1.4-r0, usuario 1000, sin npm, HEALTHCHECK
  docker-compose.yml           # mongo 8.0 por digest + seed + web; es el mismo archivo en local y en el job dast
scripts/
  crear_usuario_zap.sh         # usuario efímero de la corrida (signup y verificación de login)
  regresiones_dast.sh          # gate de regresiones con curl: 9 base + regresiones.d/ (un archivo por PR, 6 hoy)
  kev_gate.sh                  # gate CISA KEV sobre un reporte de Grype (dependencias, imagen de la app e imagen de mongo)
  licencias.sh                 # gate de licencias sobre el SBOM (autoprueba con tests/sbom-agpl.cdx.json)
  verificar_excepciones.sh     # gate de excepciones: aprobación, vencimiento y tope (ver "Excepciones")
  redactar_zap.sh              # borra cookies y contraseñas de los reportes de ZAP antes de subir rep-dast
  publicar.sh                  # SBOM a Dependency-Track y hallazgos a DefectDojo
security/
  madurez/samm.md              # SAMM inicial (Fase 0) y final (Fase 8)
  diseño/                      # arquitectura.md, dfd.md, clasificacion-datos.md, requisitos-asvs.md; diagramas/ (Mermaid) e img/ (PNG)
  threat-model/                # nodegoat.json (Threat Dragon), amenazas.md (tabla STRIDE), trazabilidad.md
  sbom/                        # (commit local 3789148, sin subir) sbom-app.cdx.json y sbom-imagen.cdx.json del run 46691199140 (el de la línea base es evidencia/antes/sbom-antes.cdx.json)
  vex/                         # nodegoat-2026-001.openvex.json (swig 1.4.2: not_affected)
  evidencia/antes/             # (commit local 3789148, sin subir) reportes de la línea base (upstream sin corregir)
  evidencia/despues/           # (commit local 3789148, sin subir) artefactos rep-* del run 46691199140: secretos/, sast/, sca/, iac/ y dast/
  politica-de-bloqueo.md       # qué bloquea y qué solo avisa, por herramienta
  excepciones.md               # registro de excepciones y riesgos aceptados
  remediacion.md               # PR de corrección, evidencia antes/después y próximos pasos
  pentest-plan.md              # plan de pentest (OWASP WSTG v4.2)
.gitleaksignore  .trivyignore  # excepciones; cada una con "Aprobó:" y "Vence:"
README.md                      # este archivo
```

## Requisitos

- Docker Desktop o Docker Engine con Compose v2 (`docker compose`).
- `bash`, `curl`, `jq`, `openssl` y `git`. Opcional: [`gh`](https://cli.github.com/) para secretos, runs y artefactos.
- Memoria: app + Mongo ≈ 0,5 GB y ZAP ≈ 2 GB. Para levantar además Dependency-Track (≈ 4,5 GB) y DefectDojo (≈ 3 GB), asigna 12-14 GB a Docker Desktop.

No hace falta instalar Node.js ni ninguna herramienta de seguridad: todo corre en contenedores fijados por versión y digest.

## Ejecutar la aplicación en local

Desde la raíz del repositorio:

```bash
docker build -f infra/Dockerfile -t nodegoat:local .
SESSION_SECRET=$(openssl rand -hex 32) NODEGOAT_IMAGE=nodegoat:local \
  docker compose -f infra/docker-compose.yml up -d --wait
```

- La aplicación queda en <http://localhost:4000> (solo `127.0.0.1`). Si el puerto está ocupado, agrega `NG_PORT=4001` a la línea de `docker compose`.
- `--wait` espera a que Mongo esté sano, a que `seed` cargue los datos (`artifacts/db-reset.js`) y a que el HEALTHCHECK de `web` responda.
- `SESSION_SECRET` se genera en cada arranque y nunca se guarda en el repositorio. Con `NODE_ENV=production` la app **no arranca** sin él (fail closed, PR #4).

| Usuario | Contraseña | Rol |
|---|---|---|
| `admin` | `Admin_123` | Administrador |
| `user1` | `User1_123` | Usuario |
| `user2` | `User2_123` | Usuario |

Para detener la aplicación y borrar los datos (el `seed` los recrea en el siguiente arranque):

```bash
docker compose -f infra/docker-compose.yml down -v --remove-orphans
```

## Correr los escaneos en local

Son los mismos `docker run`, con las mismas imágenes y los mismos flags que `.github/workflows/devsecops.yml`. Si el comando de un gate termina con código distinto de 0, ese gate falla también en CI.

**Preparación.** Abre `bash` en la raíz del repo (en zsh, `$SEMGREP_CONFIGS` no se separa en palabras) y carga las imágenes fijadas directamente desde el workflow, para que local y CI no se desalineen:

```bash
eval "$(sed -n 's/^  \(IMG_[A-Z]*\): \(.*\)$/export \1=\2/p' .github/workflows/devsecops.yml)"
export SEMGREP_CONFIGS="--config .semgrep/reglas --config p/javascript --config p/nodejs --config p/expressjs --config p/secrets"
export VEX=security/vex/nodegoat-2026-001.openvex.json
mkdir -p reportes imagen && chmod 777 reportes   # reportes/ e imagen/ están en .gitignore; ZAP escribe como uid 1000
```

**1. Secretos (gitleaks)**

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" "$IMG_GITLEAKS" \
  git --log-opts="--full-history HEAD" --redact --no-banner --exit-code 1 \
  --report-format json --report-path /repo/reportes/gitleaks.json /repo
# Solo los commits de tu rama, como en un PR: --log-opts="origin/main..HEAD"
```

**2. SAST (Semgrep)**

```bash
docker run --rm -v "$PWD:/src" -w /src "$IMG_SEMGREP" semgrep --test .semgrep/reglas
docker run --rm -v "$PWD:/src" -w /src "$IMG_SEMGREP" semgrep scan $SEMGREP_CONFIGS \
  --metrics=off --sarif-output=reportes/semgrep.sarif --json-output=reportes/semgrep.json
docker run --rm -v "$PWD:/src" -w /src "$IMG_SEMGREP" semgrep scan $SEMGREP_CONFIGS \
  --metrics=off --severity ERROR --error                                     # GATE
```

En el IDE, se usa la extensión de Semgrep para VS Code con las reglas de `.semgrep/reglas`. La captura de cada integrante está en el documento técnico (sección 6).

**3. SCA (SBOM, vulnerabilidades, KEV y licencias)**

```bash
docker run --rm -v "$PWD:/app" -w /app "$IMG_NODE" npm ci --omit=dev --ignore-scripts --no-audit --no-fund
docker run --rm -v "$PWD:/src:ro" -v "$PWD/reportes:/out" "$IMG_SYFT" scan dir:/src \
  --select-catalogers javascript --source-name nodegoat --source-version local \
  -o cyclonedx-json@1.6=/out/sbom-app.cdx.json
docker run --rm -v "$PWD:/src:ro" -v "$PWD/reportes:/out" "$IMG_GRYPE" \
  sbom:/out/sbom-app.cdx.json --vex "/src/$VEX" -o json=/out/grype.json -o sarif=/out/grype.sarif
bash scripts/kev_gate.sh reportes/grype.json                                 # GATE KEV
docker run --rm -v "$PWD:/src:ro" "$IMG_GRYPE" \
  sbom:/src/reportes/sbom-app.cdx.json --vex "/src/$VEX" --fail-on high --only-fixed   # GATE
bash scripts/licencias.sh scripts/tests/sbom-agpl.cdx.json; echo "autoprueba: exit $? (debe ser 1)"
bash scripts/licencias.sh reportes/sbom-app.cdx.json                         # GATE licencias
```

**4. Pruebas (jshint)**

```bash
docker run --rm -v "$PWD:/app" -w /app "$IMG_NODE" \
  sh -c 'npm ci --ignore-scripts --no-audit --no-fund && npx --no-install jshint .'
# Borrar node_modules antes de la etapa 6: KICS (sin skip-path) y Trivy config lo escanearían.
# Se borra desde el contenedor porque npm ci corrió como root; en Linux, un rm del host falla.
docker run --rm -v "$PWD:/app" -w /app "$IMG_NODE" rm -rf node_modules   # en CI, iac parte de un checkout limpio
```

**5. Build (imagen + SBOM de la imagen)**

```bash
docker build --pull -f infra/Dockerfile -t nodegoat:local .
docker save nodegoat:local -o imagen/nodegoat.tar
docker run --rm -v "$PWD:/w" "$IMG_SYFT" scan docker-archive:/w/imagen/nodegoat.tar \
  -o cyclonedx-json@1.6=/w/reportes/sbom-imagen.cdx.json
```

**6. IaC y contenedor**

```bash
docker run --rm -i "$IMG_HADOLINT" hadolint --failure-threshold warning -f json - \
  < infra/Dockerfile > reportes/hadolint.json                                # GATE
# Checkov IaC: dockerfile; ansible solo si hubiera playbooks (hoy no hay, así que solo evalúa el Dockerfile)
docker run --rm -v "$PWD:/src" -w /src "$IMG_CHECKOV" -d . --framework dockerfile ansible \
  --skip-path node_modules --compact --quiet \
  -o cli -o sarif -o json --output-file-path console,reportes/checkov-iac.sarif,reportes/checkov-iac.json
docker run --rm -v "$PWD:/src" -w /src "$IMG_CHECKOV" -d .github/workflows \
  --framework github_actions --compact --quiet \
  -o cli -o sarif -o json --output-file-path console,reportes/checkov-gha.sarif,reportes/checkov-gha.json
for f in reportes/checkov-iac.json reportes/checkov-gha.json; do            # GATE: Checkov evaluó algo
  jq -e '(if type=="array" then . else [.] end) | map(.summary // .) | map(.passed + .failed) | add > 0' "$f"
done
docker run --rm -v "$PWD:/src" "$IMG_KICS" scan -p /src --type Dockerfile,DockerCompose,Ansible \
  -o /src/reportes/kics --report-formats json,sarif --fail-on critical,high,medium \
  --disable-secrets --no-progress                                            # GATE
docker run --rm -v "$PWD:/src" "$IMG_TRIVY" config --severity HIGH,CRITICAL --exit-code 1 \
  --format sarif -o /src/reportes/trivy-config.sarif /src                    # GATE
docker run --rm -v "$PWD:/src" -w /src "$IMG_TRIVY" image --input /src/imagen/nodegoat.tar \
  --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
  --vex "/src/$VEX" --ignorefile /src/.trivyignore \
  --format json -o /src/reportes/trivy-imagen.json                           # GATE
# KEV sobre las imágenes (Grype ve el binario de node, que Trivy no analiza)
docker run --rm -v "$PWD:/w" "$IMG_GRYPE" docker-archive:/w/imagen/nodegoat.tar -o json=/w/reportes/grype-imagen.json
MONGO_IMG=$(awk '/^  mongo:/{f=1} f&&/image:/{print $2; exit}' infra/docker-compose.yml)
docker run --rm -v "$PWD:/w" "$IMG_GRYPE" "registry:$MONGO_IMG" -o json=/w/reportes/grype-mongo.json
bash scripts/kev_gate.sh reportes/grype-imagen.json                          # GATE KEV imagen app
bash scripts/kev_gate.sh reportes/grype-mongo.json                           # GATE KEV imagen mongo
# Segundo escáner de la imagen (#8): Grype califica Critical el CVE-2026-4738 de zlib; Trivy lo clasifica MEDIUM y no lo bloquea
docker run --rm -v "$PWD:/w" "$IMG_GRYPE" docker-archive:/w/imagen/nodegoat.tar \
  --vex "/w/$VEX" --fail-on high --only-fixed                                # GATE
bash scripts/verificar_excepciones.sh                                        # GATE excepciones
```

**7. DAST (app efímera, regresiones y ZAP)**

```bash
export SESSION_SECRET="$(openssl rand -hex 32)" NODEGOAT_IMAGE=nodegoat:local
export ZAP_AUTH_USER="zap$(openssl rand -hex 4)" ZAP_AUTH_PASS="Zz9$(openssl rand -hex 7)"
docker compose -f infra/docker-compose.yml up -d --wait --wait-timeout 180
bash scripts/crear_usuario_zap.sh http://localhost:4000                      # usuario de la corrida
bash scripts/regresiones_dast.sh http://localhost:4000                       # GATE: 34 regresiones (9 base + 25 de regresiones.d/)
cp .zap/rules.tsv reportes/
cat .zap/rules.tsv .zap/rules-full.tsv > reportes/rules-full.tsv            # pasivas + activas, para el full scan

# ZAP baseline (lo mismo que corre en cada PR): pasivo, falla solo con reglas FAIL (-I)
docker run --rm --network nodegoat_web -v "$PWD/reportes:/zap/wrk:rw" "$IMG_ZAP" \
  zap-baseline.py -t http://web:4000 -c rules.tsv -I -x report_xml.xml -r report_html.html

# ZAP full scan (solo local, sin autenticación): suma las reglas activas en FAIL de rules-full.tsv
docker run --rm --network nodegoat_web -v "$PWD/reportes:/zap/wrk:rw" "$IMG_ZAP" \
  zap-full-scan.py -t http://web:4000 -c rules-full.tsv -I -x report_full.xml -r report_full.html

# ZAP Automation Framework autenticado (.zap/plan.yaml): login por formulario con el usuario de la
# corrida. Deja reportes/zap-af-autenticado.{xml,json,html} y falla con alertas Medium o más (fallo sin sesión: ver abajo).
docker run --rm --network nodegoat_web --user root --shm-size=2g -v "$PWD:/zap/wrk:rw" \
  -e ZAP_AUTH_USER -e ZAP_AUTH_PASS "$IMG_ZAP" zap.sh -cmd -autorun /zap/wrk/.zap/plan.yaml

# GATE secretos fuera de los logs de la app (CWE-532), igual que en CI
docker compose -f infra/docker-compose.yml logs --no-color web seed > "${TMPDIR:-/tmp}/app.log"
! grep -qF "$SESSION_SECRET" "${TMPDIR:-/tmp}/app.log" && ! grep -qE "cookieSecret: '[^[]" "${TMPDIR:-/tmp}/app.log"
echo "secretos en logs: exit $?"; rm -f "${TMPDIR:-/tmp}/app.log"

bash scripts/redactar_zap.sh reportes && bash scripts/redactar_zap.sh .     # sin cookies ni contraseñas
docker compose -f infra/docker-compose.yml down -v --remove-orphans
```

- Los contenedores de ZAP se conectan a la red `nodegoat_web` del compose y llegan a la app como `http://web:4000`, igual que el plan AF. Así el comando funciona igual en macOS y en Linux.
- En CI, `zaproxy/action-baseline` apunta a `http://localhost:4000`. El AF (#12) corre con `docker run` en la red `nodegoat_web`.
- El plan AF excluye `/logout`, `/signup` y `/research`. Este último se excluye para que el escaneo no dispare peticiones salientes (SSRF).
- **El AF no falla cerrado sin sesión (pendiente de corregir).** El plan tiene un `requestor` que espera `200` en `/dashboard` y un test del spider (`automation.spider.urls.added >= 15`; en el run `46691199140` llegó a 42). Ninguno lo garantiza: con `failOnWarning: false`, en una corrida local sin sesión el `requestor` solo emitió una advertencia y el spider pasó con 102 URLs. La corrección es poner `failOnWarning: true`, o agregar al `spider` un test `type: stats` sobre `stats.auth.success >= 1` con `onFail: error`, y comprobar con una contraseña errónea que el plan termina con un código distinto de 0. También falta corregir el comentario de cabecera del plan, que menciona `--network host` y `ZAP_TARGET` aunque el plan usa `http://web:4000`.

## Pipeline en CI

`devsecops.yml` corre en cada **pull request hacia `main`**, en cada **push a `main`**, todas las noches a las **01:00 hora de Guatemala** (`cron: "0 7 * * *"`) y a mano con `workflow_dispatch`.

```mermaid
flowchart LR
  E[PR / push / nightly] --> SEC[secretos] & SAST[sast] & SCA[sca] & PRU[pruebas]
  SEC & SAST & SCA --> B[build]
  B --> IAC[iac] & DAST[dast]
  SEC & SAST & SCA & PRU & B & IAC & DAST --> G{gate-final}
  SEC & SAST & SCA & PRU & B & IAC & DAST --> P[publicacion]
  P --> PP[publicar-plataformas<br/>runner devsecops-local]
```

| Etapa | Check (job) | Herramientas | Bloquea (gate) | Solo avisa / mide | Reportes |
|---|---|---|---|---|---|
| 1 | `secretos` | gitleaks 8.30.1: en un PR, solo sus commits; en push o nightly, el historial alcanzable | Cualquier secreto no excepcionado | — | `gitleaks.sarif`, `gitleaks.json` |
| 1 | `sast` | Semgrep 1.187.0: 8 reglas propias (con `semgrep --test`) + `p/javascript`, `p/nodejs`, `p/expressjs`, `p/secrets` | Severidad ERROR; una regla propia que no pasa su prueba | WARNING, INFO | `semgrep.sarif`, `semgrep.json` |
| 2 | `sca` | Syft 1.57.2 (SBOM CycloneDX 1.6), Grype 0.122.1 con VEX, `kev_gate.sh`, `licencias.sh` | High/Critical con fix; cualquier CVE con fix en CISA KEV; licencias AGPL/SSPL/BUSL | High sin fix, Medium, Low; GPL/LGPL/MPL/EPL/CDDL; % de licencias desconocidas | `sbom-app.cdx.json`, `grype.json`, `grype.sarif`, `licencias.txt` |
| — | `pruebas` | jshint (versión del lockfile) | Cualquier error de lint | — | — |
| 3 | `build` (necesita secretos, sast y sca) | `docker build -f infra/Dockerfile`; Syft sobre la imagen | Build roto | — | `imagen` (tar, 1 día), `sbom-imagen.cdx.json` |
| 4 | `iac` (necesita build) | hadolint 2.14.0; Checkov 3.4.12 (dockerfile y github_actions; ansible solo si hubiera playbooks, y hoy no hay); KICS 2.2.1; Trivy 0.76.2 (config e imagen); Grype como segundo escáner de la imagen, con VEX²; Grype + `kev_gate.sh` sobre la imagen de la app y la de mongo¹; `verificar_excepciones.sh` | hadolint warning o más; cualquier check fallido de Checkov, o que no evalúe ningún recurso; KICS MEDIUM o más; Trivy config HIGH/CRITICAL; Trivy o Grype² en la imagen: HIGH/CRITICAL con fix; un CVE de CISA KEV con fix en cualquiera de las dos imágenes¹; una excepción vencida, sin aprobación o por encima del tope | KICS LOW/INFO; Trivy MEDIUM/LOW o sin fix; en mongo, todo lo que no esté en KEV | `hadolint.json`, `checkov-*`, `kics/`, `trivy-*`, `grype-imagen.json`, `grype-mongo.json` |
| 5 | `dast` (necesita build) | Compose de `infra/` efímero, `crear_usuario_zap.sh`, `regresiones_dast.sh`, ZAP 2.17.1 baseline (`zaproxy/action-baseline`) con `.zap/rules.tsv`, ZAP AF autenticado (`.zap/plan.yaml`)³, gate de secretos fuera de los logs¹ | Fallo de login del usuario de prueba; cualquier regresión; reglas en FAIL del baseline; alerta Medium o más en el AF³ (sin sesión no falla: un login fallido solo da warning; corrección pendiente); `SESSION_SECRET` o `cookieSecret` en los logs de `web`/`seed`¹ | Reglas en WARN (`-I`) | `rep-dast`: `report_*` y `zap-af-*`, redactados. `zap-baseline`: lo sube la propia acción, sin redactar (escaneo sin sesión) |
| 6 | `publicacion` | Junta todos los reportes y escribe el resumen de la corrida | No es gate | — | `devsecops-reportes-<sha>` (30 días) |
| 6 | `publicar-plataformas` | `publicar.sh` en el runner self-hosted `devsecops-local`: SBOM a Dependency-Track y hallazgos a DefectDojo | No es gate ni check requerido | Hoy falla en todos los PR (ver [Dependency-Track, DefectDojo y runner](#dependency-track-defectdojo-y-runner-self-hosted)) | — |
| — | `gate-final` | `jq` sobre `needs` | Cualquier etapa distinta de `success` (una etapa saltada no cuenta como verde) | — | — |

¹ #2 (`ci/devsecops@f955a5a`). ² #8 (`fix/iac`). ³ #12 (`feat/dast-autenticado`). Todos corren en el run `46691199140`.

La política completa, con la justificación de cada umbral, está en [`security/politica-de-bloqueo.md`](security/politica-de-bloqueo.md).

### Guardrails del propio pipeline

- `permissions: contents: read` a nivel global. `security-events: write` solo en los jobs que suben SARIF.
- Acciones de terceros fijadas por **SHA** e imágenes de las herramientas por **digest**. El pinning por SHA lo vigila la regla propia `gha-accion-sin-sha`. Checkov (`github_actions`) cubre otra parte: los permisos (`CKV2_GHA_1`) y los patrones peligrosos en `run`. La versión 3.4.12 no tiene un check de pinning por SHA.
- Cero `|| true` y cero `continue-on-error` en los gates (lo vigila la regla propia `gha-gate-silenciado`). Las subidas de reportes llevan `if: always()` y los gates `if: !cancelled()`. Así, un gate que falla no impide subir los reportes ni correr los demás gates. En `secretos`, `sast` y `sca`, el orden es reporte → subida → gate. En `iac`, los gates van primero y las subidas SARIF después.
- Cada SARIF se sube con su propia `category` a *Security → Code scanning*: `secretos-gitleaks`, `sast-semgrep`, `sca-grype`, `iac-checkov`, `iac-checkov-gha`, `iac-kics`, `iac-trivy-config`, `imagen-trivy`.
- Credenciales del DAST: se generan en cada corrida. `SESSION_SECRET` y `ZAP_AUTH_PASS` se enmascaran con `::add-mask::`. `ZAP_AUTH_USER` también es aleatorio, pero no es un secreto. El ambiente se destruye siempre, aunque el escaneo falle.
- **Dependabot: configurado en #14, sin activar en el repo (pendiente).** `.github/dependabot.yml` cubre `npm` en `/` (agrupa las security updates e ignora las versiones major), `github-actions` en `/` y `docker` en `/infra`, todos semanales, y solo rige desde `main`. Hoy las alertas están desactivadas (`GET /vulnerability-alerts` responde 404) y `automated-security-fixes` da `enabled: false`. La Fase 4 exige Dependabot o Renovate. Después del merge:
  1. `gh api -X PUT repos/PabloP150/nodegoat-devsecops/vulnerability-alerts`
  2. `gh api -X PUT repos/PabloP150/nodegoat-devsecops/automated-security-fixes`
  3. Enlazar aquí el primer PR de Dependabot como evidencia.

  El workflow ya está preparado para esos PR: corren todos los gates, pero no suben SARIF ni publican en plataformas. Los PR de forks tampoco publican en plataformas.
- **Otros guardrails de #14:** `CODEOWNERS` (PabloP150 y Sirk02, para `require_code_owner_reviews`), plantilla de PR de remediación, plantilla de issue de aceptación de riesgo y `.pre-commit-config.yaml` (gitleaks y las reglas Semgrep propias en ERROR antes de cada commit).

### Demostración de los gates

Tres ramas preparadas en local (sin publicar) muestran un PR bloqueado por un gate distinto. Se suben como PR que no se fusionan cuando `main` esté en verde, para que el único check en rojo sea el de la demo. *(Pendiente: enlazar cada run en rojo.)*

| Rama | Cambio | Gate que bloquea |
|---|---|---|
| `demo/gate-sca` | `jquery` 3.4.1 en `package.json` | `sca`: Grype `--fail-on high` pasa, porque CVE-2020-11023 es Medium, pero `kev_gate.sh` bloquea porque está en CISA KEV |
| `demo/gate-sast` | `$where` armado con `req.query` en `allocations-dao.js` | `sast`: regla propia `ng-mongo-where` (ERROR) |
| `demo/gate-secretos` | Token falso de alta entropía en `scripts/demo-despliegue.conf`, commiteado con `--no-verify` para saltar el pre-commit | `secretos`: gitleaks |

### Protección de `main`

**Estado: pendiente.** Al 1-dic-2026:

- `gh api repos/PabloP150/nodegoat-devsecops/branches/main/protection` responde `404 Branch not protected`, y el repositorio no tiene rulesets.
- Ningún PR (#2 a #14) tiene revisiones.
- Sirk02 todavía no es colaborador: su invitación `write` está pendiente, y la aprobación de alguien sin permiso de escritura no cuenta.

**Adopción por etapas.** El orden es el de [`politica-de-bloqueo.md`, secciones 5 y 10](security/politica-de-bloqueo.md#5-protección-de-la-rama-main): #2 → #3 … #8 → #14 → protección de `main` (plan A o B) → #10 → #11 → #12 → #13. La protección se activa después de #14, no antes: cada uno de #2 a #8, por separado, deja `sast` o `sca` en rojo, porque le faltan las correcciones de los demás, y por eso `build`, `iac` y `dast` se saltan. Con checks requeridos y `enforce_admins`, ninguno podría fusionarse. Es la estrategia que describe el cuerpo del PR #2 ("se fusiona antes de activar la protección de rama"). #10 a #13 entran ya con la protección activa y `strict: true`: cada uno se actualiza con `main` justo antes de fusionarlo (4 corridas de unos 7,5 min).

1. Sirk02 acepta la invitación.
2. Se fusionan en orden #2, #3 a #8 y #14, sin protección.
3. Con `main` en verde, se aplica la protección con el JSON de [`politica-de-bloqueo.md`, sección 5](security/politica-de-bloqueo.md#5-protección-de-la-rama-main) (plan A; si Sirk02 no aceptó a las 12:00 del 2-dic, plan B con EXC-REV-01), y se guarda la salida como evidencia:
   ```bash
   gh api -X PUT repos/PabloP150/nodegoat-devsecops/branches/main/protection --input proteccion.json
   gh api repos/PabloP150/nodegoat-devsecops/branches/main/protection
   ```
4. Con la protección activa se fusionan #10, #11, #12 y #13, en ese orden (#12 necesita #10 y #11).
5. Sirk02 comenta "Aprobado" en el issue #1 y aprueba los PR.
6. Se anota abajo la fecha de activación y se enlaza la salida de la API (o una captura).

| Regla (a aplicar) | Valor |
|---|---|
| Checks requeridos | `required_status_checks.checks` (con `app_id: 15368`, GitHub Actions) y `strict: true`: `secretos`, `sast`, `sca`, `pruebas`, `build`, `iac`, `dast`, `gate-final` (`publicar-plataformas` no es requerido) |
| Revisión | `required_approving_review_count: 1` (Sirk02); `require_code_owner_reviews: true` (`CODEOWNERS` de #14); `dismiss_stale_reviews: true` |
| Otras | `enforce_admins: true`, `required_conversation_resolution: true`, `allow_force_pushes: false`, `allow_deletions: false` |

**Activada el:** *(pendiente)*. **Evidencia:** *(pendiente: salida de la API o captura)*.

### Excepciones

Siguen el proceso de la clase 5: solicitud en el [issue #1](https://github.com/PabloP150/nodegoat-devsecops/issues/1), aprobación de Sirk02, vencimiento (2027-03-31) y revisión. El registro completo está en [`security/excepciones.md`](security/excepciones.md). Cada excepción vive junto a la herramienta que suprime, con `Aprobó:` y `Vence:`. `verificar_excepciones.sh` falla si a alguna le falta la aprobación, si ya venció o si el total pasa del tope.

**Vigentes: 15, con tope 16** (`MAXIMO=16`; log del job `iac`, run `46691199140`):

| Mecanismo | Cuenta | IDs |
|---|---|---|
| `.gitleaksignore` (bloques) | 3 | EXC-SEC-01..03 |
| `kics-scan ignore-block` en el compose | 1 | EXC-IAC-01 |
| Filas `IGNORE` de `.zap/rules.tsv` | 4 | 10099 (el mismo FP de EXC-DAST-01, sin citar el ID); 10011, 10110 y 10109, sin ID (ver abajo) |
| `alertFilter` de `.zap/plan.yaml` | 5 | EXC-DAST-01, -02, -03, -05 y -06 |
| `impact_statement` del VEX (statements) | 2 | EXC-VEX-01 (swig: GHSA-2rq5-699j-x7p6 y CVE-2023-25345) |
| `.trivyignore` | 0 | — |

EXC-DAST-04 (CSRF) es una fila `WARN` de `rules.tsv` y el gate no la cuenta.

**Inconsistencias abiertas (pendiente)**

- **IDs que faltan en el issue #1.** El issue ya lista 11 IDs: EXC-SEC-01..03, EXC-IAC-01, EXC-DAST-01..06 y EXC-VEX-01. Las filas `IGNORE` 10011, 10110 y 10109 dicen "Aprobó: Sirk02, issue #1", pero no tienen ID ni aparecen en el issue. Se registran como EXC-DAST-07, -08 y -09.
- **Falta la aprobación.** El issue #1 tiene 0 comentarios, así que no existe el "Aprobado" de Sirk02 que el propio issue exige.
- **Filas WARN sin control de vencimiento.** El paso 5 de `verificar_excepciones.sh` solo revisa las filas `IGNORE`. EXC-DAST-04 (10202, el riesgo aceptado de T-CSRF-01) vive solo en una fila `WARN`, así que nada controla su vencimiento. EXC-DAST-02 sí queda controlada por su `alertFilter`.
  - Pendiente: que el paso 5 revise también toda fila que contenga `EXC-`. Al hacerlo entran 10003, 10055 y 10202, y el total pasa a 18 con tope 16. Además, la fila 10003 todavía habla de jQuery 1.10.2 y Bootstrap 3.0.0 y no tiene `Aprobó`/`Vence`. Hay que actualizarla y subir el tope o contar por ID.
- **T-PII-01 sin excepción registrada.** Ver [Riesgos que siguen abiertos](#riesgos-que-siguen-abiertos).

## Secretos en GitHub

El repositorio no contiene ningún token, contraseña ni llave real. gitleaks lo verifica en cada PR y en cada push. Solo el job `publicar-plataformas` usa secretos.

**Estado: pendiente.** Al 1-dic-2026 no existe ninguno: `gh api repos/PabloP150/nodegoat-devsecops/actions/secrets` devuelve `total_count: 0`. Se crean con los comandos de abajo.

| Secreto | Valor (runner local) | Para qué |
|---|---|---|
| `DT_URL` | `http://127.0.0.1:8081` | URL base de Dependency-Track (API en `/api/v1`) |
| `DT_API_KEY` | API key del equipo *Automation* de DT | Subir el SBOM (`BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD`, `VIEW_PORTFOLIO`) |
| `DD_URL` | `http://127.0.0.1:8083` | URL base de DefectDojo |
| `DD_API_KEY` | API v2 key de DefectDojo | `reimport-scan` de cada herramienta |

```bash
gh secret set DT_URL --body "http://127.0.0.1:8081"
gh secret set DD_URL --body "http://127.0.0.1:8083"
gh secret set DT_API_KEY      # sin --body: gh pide el valor y no queda en el historial del shell
gh secret set DD_API_KEY
```

Ningún otro job necesita secretos. Como `publicar-plataformas` no es un check requerido, un PR puede pasar todos los checks requeridos aunque estos cuatro secretos no existan.

## Dependency-Track, DefectDojo y runner self-hosted

Ambas plataformas corren en la Mac del equipo. Los runners de GitHub no pueden alcanzarlas, así que la publicación la hace un **runner self-hosted** con la etiqueta `devsecops-local`.

**Dependency-Track 4.14 (puerto 8081)**

```bash
docker run -d --name dtrack -p 127.0.0.1:8081:8080 -v dtrack:/data --memory 5g \
  dependencytrack/bundled:4.14.7@sha256:dc3d9a87c74271663d65deafe83fbd7bc83062f0d5cded4ccb7d281d8245c781
```

1. Entrar a <http://127.0.0.1:8081> y cambiar la contraseña de `admin/admin`.
2. Activar las fuentes OSV y GitHub Advisories en *Administration → Vulnerability Sources*. GitHub Advisories requiere un token personal (PAT) de GitHub sin scopes.
3. En el equipo *Automation*, dejar los permisos `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD` (lo exige `autoCreate=true`) y `VIEW_PORTFOLIO`, y copiar su API key.
4. Crear las políticas **antes** de subir la línea base:
   - `nodegoat-severidad-alta` (seguridad): `Severity IS CRITICAL` o `IS HIGH` (severidad ≥ High), con violación FAIL.
   - `nodegoat-licencias-prohibidas` (licencia): AGPL-3.0-only, AGPL-3.0-or-later, SSPL-1.0 y BUSL-1.1 (las mismas que bloquea el gate 6), con violación FAIL.
   - `nodegoat-copyleft` (licencia): grupo de licencias Copyleft, con violación WARN.

   Son las mismas tres políticas de [`politica-de-bloqueo.md`](security/politica-de-bloqueo.md), sección 2. Ninguna es gate: DT hace monitoreo continuo.

`publicar.sh` crea solo los proyectos `nodegoat` (SBOM de la app) y `nodegoat-imagen` (SBOM de la imagen). Sus versiones son `main` o `pr-<n>`. DT 4.x importa VEX en CycloneDX, no en OpenVEX, así que el análisis de swig se registra a mano en *Audit* como *Not Affected*, con la misma justificación del VEX.

**DefectDojo 3.4.304 (puerto 8083)**

```bash
git clone --depth 1 --branch 3.4.304 https://github.com/DefectDojo/django-DefectDojo dd && cd dd
DJANGO_VERSION=3.4.304 NGINX_VERSION=3.4.304 DD_PORT=8083 docker compose up -d
docker compose logs initializer | grep "Admin password:"
```

- Fija `DJANGO_VERSION` y `NGINX_VERSION`: si no, el compose de DefectDojo usa `latest`.
- Ese compose publica 8083 (y 8443) en todas las interfaces, así que úsalo solo en una red de confianza.
- Crea la API v2 key desde el menú del usuario.
- `publicar.sh` hace `reimport-scan` con `auto_create_context=true` y crea solo:
  - el product type "Proyecto final" y el product `nodegoat`;
  - el engagement "CI main" (push y nightly, `close_old_findings=true`: lo corregido pasa a *Mitigated*);
  - un engagement "PR-<n>" por cada PR.
- Cada herramienta tiene un `test_title` fijo, así que el antes y el después se comparan en el mismo test.

**Runner self-hosted**

1. En GitHub: *Settings → Actions → Runners → New self-hosted runner* (macOS). Registrarlo con la etiqueta del job:
   ```bash
   ./config.sh --url https://github.com/PabloP150/nodegoat-devsecops --token <token-de-registro> --labels devsecops-local
   ./run.sh
   ```
2. En *Settings → Actions → General*, exigir aprobación para los workflows de forks de colaboradores externos.

**Riesgo aceptado: el runner no es efímero.** El runner es persistente y el repositorio es público. Estas medidas lo limitan:

- solo lo usa `publicar-plataformas`;
- el job no corre en PR de forks ni de Dependabot;
- hace checkout de los scripts **siempre desde `main`**, nunca del head del PR;
- solo recibe las cuatro variables de DT y DefectDojo.

**Comportamiento real al 1-dic-2026.** El runner `mac-pablo-devsecops` está en línea y el job sí arranca, pero falla en todos los PR (#2 a #14):

- El error es `bash: scripts/publicar.sh: No such file or directory`, con exit 127 (por ejemplo, en el run `46691199140`).
- La causa: el job hace checkout de `ref: main`, y `main` sigue siendo upstream, sin `scripts/publicar.sh`, hasta que se fusione #2. Además, los cuatro secretos no existen.
- Como no es un check requerido, no bloquea el merge. Pero la corrida completa aparece como `failure` en la lista de Actions.
- Si el runner estuviera apagado, el job esperaría en cola sin bloquear el merge, y GitHub lo daría por fallido tras 24 h.

Mientras #2 no esté fusionado, la evidencia de DT y DefectDojo se carga con el respaldo manual de abajo (`publicar.sh --dir`).

**Pendiente:** con #2 fusionado y los secretos creados, enlazar aquí:

- el run verde de `publicar-plataformas` en un push a `main`;
- la captura de DT: proyecto `nodegoat@main`, con la política violada;
- la captura de DefectDojo: engagement "CI main".

**Respaldo manual** (antes de fusionar #2, con el runner caído o para importar reportes locales):

```bash
gh run download <run-id> -n devsecops-reportes-<sha> -D reportes-ci
export DT_URL=http://127.0.0.1:8081 DD_URL=http://127.0.0.1:8083
read -rs DT_API_KEY && read -rs DD_API_KEY && export DT_API_KEY DD_API_KEY
bash scripts/publicar.sh --dir reportes-ci                                     # como un push a main
bash scripts/publicar.sh --dir reportes --version local --sufijo " local"     # reportes de "Correr los escaneos en local"
```

`--version local` evita que el SBOM local pise el de CI en DT (`nodegoat@main`). `--sufijo` solo cambia el `test_title` en DefectDojo.

## Resultados: línea base y estado actual

- **Línea base ("antes"):** NodeGoat de upstream sin corregir (`c5cb68a`). Sus reportes están en `security/evidencia/antes/` *(en el commit local `3789148` de la rama `docs/seguridad`, sin subir)*.
- **Después:** run de CI [`46691199140`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140) del PR #9 (`ci/prueba-integracion@e1f1449`: pipeline (#2) + 11 PR, #3–#8 y #10–#14), del 1-dic-2026. Sus artefactos vencen: los `rep-*` el 2026-12-08, `devsecops-reportes-*` el 2026-12-31 y `zap-baseline` el 2027-03-01. Por eso se copiaron a `security/evidencia/despues/`, una subcarpeta por artefacto (`rep-secretos` → `secretos/`, `rep-sast` → `sast/`, `rep-sca` → `sca/`, `rep-iac` → `iac/`, `rep-dast` → `dast/`; el SBOM de `rep-build` va a `security/sbom/`), en el mismo commit local `3789148` de la rama `docs/seguridad`, sin subir.

En la tabla, `antes/` es `security/evidencia/antes/`, y los `rep-*` son artefactos del run `46691199140` (copiados en `security/evidencia/despues/<subcarpeta>/`).

| Herramienta | Línea base | Fuente (antes) | Después (`e1f1449`) | Fuente (después) |
|---|---|---|---|---|
| gitleaks | 5 hallazgos en el historial (llave TLS de demo y `zapApiKey`; EXC-SEC-01..03) | `antes/gitleaks.json` | 0 nuevos (rango del PR) | `rep-secretos/gitleaks.json` |
| Semgrep | 23 ERROR / 7 WARNING | Run [`46676164505`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676164505) del PR #2 (cabeza `f955a5a`), job `sast` (→ `antes/semgrep.json`) | 0 ERROR / 4 WARNING (`express-cookie-session-no-{domain,expires,path,secure}` en `server.js:121`) | `rep-sast/semgrep.json` |
| Grype (dependencias de la app) | 14 Critical / 59 High / 23 Medium / 10 Low | `antes/grype.json` | 0 (swig 1.4.2 queda suprimido por el VEX) | `rep-sca/grype.json` |
| CISA KEV | 0 en npm. Pero el jQuery 1.10.2 vendorizado tiene CVE-2020-11023 (en KEV desde 2025-01-23), que el SCA no ve: solo lo señala ZAP 10003. Imagen de la app: Trivy 0 KEV; Grype 2 KEV con corrección en el binario `node` 12.22.12 (CVE-2023-44487 y CVE-2026-111497), que Trivy no cataloga. `mongo:4.4.29`: 1 KEV `wont-fix` (libbrotli1, CVE-2026-111497) y MongoBleed (CVE-2025-14847), que ningún escáner detecta | `antes/grype.json` contra el catálogo KEV 2026.11.30; `antes/zap-baseline.json`; `antes/grype-imagen-antes.json` y `antes/grype-mongo-4.4.29.json` (medidos el 1-dic; [`iac-antes-despues.md`](security/resultados/iac-antes-despues.md), secciones 2.6, 2.7 y 5) | 0 con fix en npm, en la imagen de la app y en la de mongo. jQuery pasa a 3.7.1 (#11) | Log de los jobs `sca` e `iac` |
| Licencias | 0 prohibidas | `antes/sbom-antes.cdx.json` | 0 prohibidas; 7 de 124 componentes sin SPDX (5 %, métrica) | `rep-sca/licencias.txt` |
| Trivy imagen | 14 Critical / 76 High. Es la imagen de upstream `node:12-alpine`: Alpine 3.15.4 EOSL. Trivy: 0 KEV; Grype: 2 KEV en node 12 (Trivy no analiza el binario de node; fila CISA KEV) | `antes/trivy-image.json` | 0 HIGH/CRITICAL con fix (Alpine 3.24.4) | `rep-iac/trivy-imagen.json` |
| Grype imagen app (segundo escáner) | — | — | 0 High/Critical con fix. Quedan 11 High sin fix: swig (cubierto por el VEX) y OpenSSL 3.5.9-r2 | `rep-iac/grype-imagen.json`; log del job `iac` |
| Grype imagen mongo (solo bloquea KEV) | `mongo:4.4` (4.4.29 en #2): 104 Critical + 399 High con fix | Grype local, anotado en `infra/docker-compose.yml` | `mongo:8.0` por digest: 3 High con fix (`js-yaml` 3.13.1), 0 KEV | `rep-iac/grype-mongo.json` |
| Checkov | `CKV_DOCKER_2` + `CKV2_GHA_1` ×2 | `antes/checkov-antes.json` (generado con Checkov 3.4.14; el pipeline usa 3.4.12) | 0 fallas (dockerfile: 48 pasan; github_actions: 308 pasan) | `rep-iac/checkov-iac.json`, `rep-iac/checkov-gha.json` |
| KICS | 9 MEDIUM / 5 LOW | `antes/kics-antes.json` | 0 bloqueantes. 1 INFO (*Shared Volumes Between Containers*) que solo avisa. El *Healthcheck Not Set* del `seed` está suprimido por EXC-IAC-01 | `rep-iac/kics/results.json` |
| hadolint | DL3066 (info) | `antes/hadolint.json` | 0 | `rep-iac/hadolint.json` |
| ZAP baseline | 1 High (10028, open redirect) + 5 Medium | `antes/zap-baseline.json` | 0 FAIL / 8 WARN / 3 IGNORE / 57 PASS | `rep-dast/report_json.json` y log del job `dast` |
| ZAP AF autenticado | — | — | Spider: 42 URLs (el test pide 15). Nada Medium o más: 3 Low (10055 ×2 y 10003 de Bootstrap) y 4 Info. 40012 y 40014 quedan como FP (EXC-DAST-05 y -06) | `rep-dast/reportes/zap-af-autenticado.json` y log del job `dast` |
| Regresiones DAST | — | — | 34 de 34 pasan (9 base + 6 archivos de `regresiones.d/`) | Log del job `dast` |
| Secretos en logs (CWE-532) | `config/config.js` imprimía toda la configuración, con `cookieSecret` | Código de `c5cb68a` | 0 | Log del job `dast` |
| Excepciones | — | — | 15 vigentes (tope 16) | Log del job `iac` |

- **En local**, los 23 gates de [Correr los escaneos en local](#correr-los-escaneos-en-local) pasan sobre `e1f1449`.
- **OpenSSL y zlib (#8).** El Dockerfile fija `libssl3`/`libcrypto3` 3.5.9-r2 por CVE-2026-124709 (HIGH, detectado por Trivy) y `zlib` 1.4-r0 por CVE-2026-4738 (Critical en Grype; Trivy lo clasifica MEDIUM y, por `--severity HIGH,CRITICAL`, no lo bloquea: solo Grype lo bloquea). Por ese CVE, Grype quedó como segundo escáner bloqueante de la imagen.

**Cambios pendientes en `security/evidencia/antes/` antes de subirla.** gitleaks v8.30.1 en modo `dir` no encuentra fugas en la carpeta.

1. Reemplazar `semgrep.json` y `semgrep.sarif`. Los actuales tienen 7 ERROR / 7 WARNING, porque solo usan las reglas del registry y `detected-private-key`. Hay dos opciones: usar los del run `46676164505` (cabeza `f955a5a` del PR #2) o regenerarlos sobre upstream con `$SEMGREP_CONFIGS`, que incluye las 8 reglas propias.
2. Agregar `kics-antes.json` (KICS v2.2.1 sobre `c5cb68a`: 9 MEDIUM / 5 LOW), ya medido el 1-dic, junto con `trivy-config-antes.json`, `grype-imagen-antes.json` y `grype-mongo-4.4.29.json` ([`iac-antes-despues.md`](security/resultados/iac-antes-despues.md)). Hoy están fuera del repo.
3. Renombrar `results_json.json` a `checkov-antes.json`, y regenerarlo con `bridgecrew/checkov:3.4.12` o dejar anotada la versión 3.4.14.
4. Quitar `security/sbom/sbom-app-antes.cdx.json`: es una copia idéntica (mismo hash) de `antes/sbom-antes.cdx.json`, que es el nombre y la ruta que citan los documentos para el SBOM de la línea base.

**Contenido de `security/evidencia/despues/` (commit local `3789148`):** los `rep-*` del run `46691199140`, una subcarpeta por artefacto: `secretos/`, `sast/`, `sca/`, `iac/` (incluidos `grype-imagen.json`, `grype-mongo.json` y `kics/`) y `dast/` (`report_json.json`, `report_md.md` y `report_xml.xml` del baseline). Falta agregar a `dast/` los `zap-af-autenticado.*` redactados de `rep-dast/reportes/` y, de una corrida local, el full scan redactado con `redactar_zap.sh`.

## Estado de la remediación

Los IDs de amenaza son los de [`security/threat-model/amenazas.md`](security/threat-model/amenazas.md). El detalle por PR está en [`security/remediacion.md`](security/remediacion.md). Al fusionar cada PR, la columna "Estado" pasa a "Fusionado el AAAA-MM-DD" y "Run" pasa a enlazar el run del push a `main`.

| # | Rama | Qué corrige | Amenazas | Evidencia (antes → después) | Estado (1-dic-2026) | Run |
|---|---|---|---|---|---|---|
| [#1](https://github.com/PabloP150/nodegoat-devsecops/issues/1) | (issue) | Registro y aprobación de excepciones | T-CSRF-01 (EXC-DAST-04, riesgo aceptado) | — | Abierto, sin comentarios (falta el "Aprobado") | — |
| [#2](https://github.com/PabloP150/nodegoat-devsecops/pull/2) | `ci/devsecops` | Pipeline DevSecOps, con gate KEV sobre las imágenes de la app y de mongo, gate de secretos fuera de los logs, regresiones que fallan cerradas sin credenciales, reglas activas de ZAP en `rules-full.tsv` y `rep-dast` solo si la redacción terminó bien | — | Línea base: `sast` y `sca` en rojo; `build`, `iac` y `dast` saltados | Abierto | [`46676164505`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676164505) |
| [#3](https://github.com/PabloP150/nodegoat-devsecops/pull/3) | `fix/ci` | Workflows de upstream con acciones por tag y token sin `permissions` | T-CI-01 | `gha-accion-sin-sha` 6 → 0; `CKV2_GHA_1` 2 → 0\* | Abierto | [`46676175790`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676175790) |
| [#4](https://github.com/PabloP150/nodegoat-devsecops/pull/4) | `fix/secretos` | `cookieSecret` literal, configuración con secretos en los logs (CWE-532), llave TLS y `zapApiKey` | T-SEC-01 | `ng-secreto-en-config` 4 → 0; `detected-bcrypt-hash` 3 → 0; secretos en logs → 0\* | Abierto | [`46676177069`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676177069) |
| [#5](https://github.com/PabloP150/nodegoat-devsecops/pull/5) | `fix/inyeccion` | `eval()` en `/contributions`; `$where` en `/allocations`; ReDoS de `bankRouting` en `/profile` (`/([0-9]+)+\#/` → `/^[0-9]{1,17}#$/`) | T-INY-01, T-INY-02, T-DOS-01 (`$where`), T-DOS-02 (ReDoS de `/profile`) | Semgrep 7 → 0; +3 regresiones (`10-inyeccion.sh`)\* | Abierto | [`46676181401`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676181401) |
| [#6](https://github.com/PabloP150/nodegoat-devsecops/pull/6) | `fix/web` | Open redirect en `/learn` (mapa de destinos), SSRF en `/research` (base fija, `encodeURIComponent`, timeout de 5 s y respuesta `text/plain`), autoescape de swig | T-RED-01, T-SSRF-01, T-XSS-01 | Semgrep 4 → 0; ZAP 10028 (High) → 0\*; +6 regresiones (`20-web.sh`)\* | Abierto | [`46676186575`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676186575) |
| [#7](https://github.com/PabloP150/nodegoat-devsecops/pull/7) | `fix/sca` | Dependencias vulnerables (incluye ReDoS de `marked` 0.3.5); swig cubierto por VEX | T-SCA-01, T-DOS-01 | Grype 14 C / 59 H → 0 | Abierto | [`46676190769`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676190769) |
| [#8](https://github.com/PabloP150/nodegoat-devsecops/pull/8) | `fix/iac` | Dockerfile y compose endurecidos en `infra/` (antes: base EOSL Alpine 3.15.4 y Node 12, sin healthcheck y con puertos expuestos); `mongo` 4.4 → 8.0; OpenSSL 3.5.9-r2 y zlib 1.4-r0; Grype como segundo escáner de la imagen | T-IAC-01, T-IAC-02 | KICS 9 MEDIUM → 0\*; Trivy imagen 14 C / 76 H → 0\*; mongo 104 C + 399 H → 3 H\*; Checkov y hadolint → 0\* | Abierto | [`46691194687`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691194687) |
| [#9](https://github.com/PabloP150/nodegoat-devsecops/pull/9) | `ci/prueba-integracion` | Ensayo de integración: pipeline (#2) + 11 PR (#3–#8 y #10–#14); no se fusiona | — | 7 etapas y `gate-final` en `success` | Abierto (no se fusiona) | [`46691199140`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140) |
| [#10](https://github.com/PabloP150/nodegoat-devsecops/pull/10) | `fix/cabeceras` | `helmet` 8: CSP (`script-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy` y sin `X-Powered-By`. Cookie `sessionId` con `HttpOnly`, `SameSite=Lax`, 30 min y `Secure` configurable (`COOKIE_SECURE`) | T-SES-01 (y defensa en profundidad para T-XSS-01 y T-CSRF-01) | ZAP 10038, 10020, 10021, 10037, 10063 y 10054 → 0; pasan de WARN a FAIL junto con 10028\*; +6 regresiones (`30-cabeceras.sh`)\* | Abierto | [`46676301781`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676301781) |
| [#11](https://github.com/PabloP150/nodegoat-devsecops/pull/11) | `fix/librerias-js` | jQuery 1.10.2 → 3.7.1 (corrige CVE-2020-11023, en CISA KEV) y Bootstrap 3.0.0 → 3.4.1, vendorizados con SRI. Solo el DAST los veía: es un punto ciego del SCA | T-SCA-01 | ZAP 10003: 2 → 1 instancia (Bootstrap 3 EOL, EXC-DAST-03)\*; +2 regresiones (`40-librerias.sh`)\* | Abierto | [`46676312572`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676312572) |
| [#12](https://github.com/PabloP150/nodegoat-devsecops/pull/12) | `feat/dast-autenticado` | ZAP AF autenticado como gate (punto extra): login por formulario con el usuario efímero, spider ≥ 15 URLs, escaneo activo acotado (90019, 40012, 40014, 20019) y `exitStatus` Medium. Agrega EXC-DAST-03, -05 y -06 y sube el tope a 16 | Verifica con sesión T-AUT-02, T-XSS-01, T-INY-01 y T-RED-01 (y T-SCA-01 por la regla 10003) | Spider: 42 URLs; solo Low/Info y 2 FP\*; +4 regresiones (`50-xss-memos.sh`)\* | Abierto | [`46676316883`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676316883) |
| [#13](https://github.com/PabloP150/nodegoat-devsecops/pull/13) | `fix/control-acceso` | `/benefits` con `isAdmin` (403 para quien no es admin); `/allocations` toma el `userId` de la sesión | T-ACL-01, T-IDOR-01 | +4 regresiones (`60-control-acceso.sh`)\* | Abierto | [`46676935728`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46676935728) |
| [#14](https://github.com/PabloP150/nodegoat-devsecops/pull/14) | `chore/guardrails` | `CODEOWNERS`, `dependabot.yml`, plantillas de PR y de aceptación de riesgo, `.pre-commit-config.yaml` | T-SCA-01 (Dependabot) | — (configuración) | Abierto | [`46678545468`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46678545468) |

\* Esta evidencia está en el run `46691199140` del PR #9, no en el run del PR aislado. En cada PR aislado, `sast`, `sca` o ambos siguen en rojo sin las correcciones de los demás PR, y por eso `build`, `iac` y `dast` se saltan.

En `e1f1449` quedan mitigadas T-DOS-01 (#5 y #7), T-DOS-02 (#5), T-SES-01 (#10), T-ACL-01 y T-IDOR-01 (#13), y el CVE de jQuery en KEV (#11). En `main` siguen abiertas hasta el merge.

### Riesgos que siguen abiertos

El modelo tiene 30 amenazas: 16 mitigadas en `e1f1449`, 10 abiertas y 4 aceptadas ([`amenazas.md`](security/threat-model/amenazas.md), secciones 5 a 7). Estas son las 14 que no están mitigadas:

| Amenaza | Estado | Qué se hace |
|---|---|---|
| T-AUT-01 | Abierta (Crítico): `fix/autenticacion`, sin PR todavía, objetivo 2026-12-08 | Enumeración y fuerza bruta en `/login` |
| T-INY-03 | Abierta (Alto): `fix/autenticacion`, objetivo 2026-12-08 | Inyección de operadores NoSQL en `/login` y `/signup` (`{"$regex": ...}`); retest PT-16 |
| T-AUT-03 | Abierta (Alto): `fix/autenticacion`, objetivo 2026-12-31 | Contraseñas en texto plano |
| T-LOG-01 | Abierta (Alto): `fix/auditoria`, objetivo 2026-12-31 | Sin auditoría |
| T-DOS-03 | Abierta (Alto): backlog después del #10, objetivo 2026-12-31 | Agotamiento de memoria por sesiones en MemoryStore; plan: `saveUninitialized: false` |
| T-DOS-04 | Abierta (Alto): `fix/validacion-tipos`, objetivo 2026-12-31 | Un memo que no es string deja `/memos` en 500 para todos |
| T-IAC-03 | Abierta (Medio): `fix/cifrado-pii`, objetivo 2027-01-31 | MongoDB sin autenticación ni TLS en la red interna |
| T-SES-02 | Abierta (Medio): `fix/autenticacion`, objetivo 2027-03-01 | Fijación de sesión: el login no regenera la sesión |
| T-ERR-01 | Abierta (Medio): `fix/errores`, objetivo 2027-03-01 | Divulgación de errores: `error.js` muestra el detalle del error con HTTP 500 |
| T-CI-02 | Abierta (Medio): `fix/ci-runner`, objetivo 2027-03-01 | El workflow del PR se ejecuta en el runner self-hosted de la Mac (`publicar-plataformas`) |
| T-CSRF-01 | Aceptada (EXC-DAST-04, aprobación pendiente, vence 2027-03-31). Está en una fila `WARN` de `rules.tsv`, así que hoy `verificar_excepciones.sh` no controla su vencimiento (ver [Excepciones](#excepciones)) | Caso del plan de pentest; `SameSite=Lax` de #10 como mitigación parcial |
| T-PII-01 | Aceptada temporalmente (EXC-PII-01 propuesta: falta agregarla al issue #1 y el "Aprobado" de Sirk02; vence 2027-01-31) | SSN, fecha de nacimiento y cuenta bancaria siguen sin cifrar; plan `fix/cifrado-pii` (cifrado de campo con `CRYPTO_KEY` fuera del repo) |
| T-TLS-01 | Aceptada (EXC-DAST-07 propuesta, ZAP 10011 en IGNORE; aprobación pendiente; vence 2027-03-31) | Sin TLS: el puerto solo escucha en 127.0.0.1 o en el runner efímero |
| T-LOG-02 | Aceptada (EXC-LOG-01 propuesta: falta agregarla al issue #1; vence 2027-03-31) | Logs volátiles en el stdout de los contenedores |

T-AUT-02 (acceso sin sesión) está mitigado por `isLoggedIn` y lo verifican 7 regresiones.

## Ética y alcance

- **Solo nuestra instancia.** Los escaneos y pruebas se ejecutan contra `http://localhost:4000` (o `web:4000` en la red del compose) y contra el contenedor efímero del job `dast`. Está prohibido escanear la demo pública `nodegoat.herokuapp.com` o cualquier sistema de terceros.
- **Sin exposición.** El puerto queda solo en `127.0.0.1`, Mongo va en una red `internal` y no hay despliegue en la nube. Si alguna vez lo hubiera, sería en una cuenta propia, con acceso restringido y destruida al terminar.
- **Reportes públicos sin datos sensibles.** En un repo público, cualquier cuenta de GitHub puede descargar los artefactos.
  - `redactar_zap.sh` borra cookies y contraseñas antes de subir `rep-dast` (baseline y AF autenticado), y `rep-dast` solo se sube si la redacción terminó bien.
  - El artefacto `zap-baseline` lo sube la propia acción, antes del paso de redacción y con retención de 90 días. Es de un escaneo sin autenticación y no contiene credenciales.
- **Pentest.** Se planifica, no se ejecuta ([`security/pentest-plan.md`](security/pentest-plan.md)). Ejecutarlo requeriría autorización escrita del equipo, alcance cerrado a la instancia propia y una ventana acordada.
- **Datos.** Solo se usan las cuentas semilla y usuarios efímeros de prueba. Nunca datos reales.

## Uso de IA

Usamos **Claude Code** (Anthropic) como asistente. Lo declaramos como permite el enunciado:

- **Qué hizo la IA:** redactó, junto con el equipo, el workflow, los scripts de `scripts/`, las reglas de `.semgrep/`, los archivos de `.zap/` e `infra/`, las correcciones de los PR #3–#8 y #10–#14 y los borradores de los documentos de `security/`, incluido este README. Los commits hechos con su ayuda llevan el trailer `Co-Authored-By`.
- **Qué hizo el equipo:**
  - Pablo ejecutó todo en local y en CI y revisó cada cambio.
  - Sirk02 revisa y aprueba los PR y las excepciones. Esas aprobaciones quedan registradas en GitHub cuando acepte la invitación de colaborador (pendiente; ver [Protección de `main`](#protección-de-main)).
  - Los IDs (ASVS 5.0, WSTG v4.2, CWE, reglas de ZAP, `scan_type` de DefectDojo) se verificaron contra las fuentes oficiales. Lo que no se pudo verificar se marca "(verificar)".
- **Responsabilidad:** ambos integrantes pueden explicar y defender todo lo entregado.

## Documentos de seguridad

Los documentos de `security/` (salvo `vex/`) se commitean antes de la entrega *(pendiente)*. Las carpetas `sbom/` y `evidencia/` ya están en el commit local `3789148` de `docs/seguridad` y falta subirlas. Antes de entregar hay que pasar un verificador de enlaces relativos sobre este README y `security/`, por ejemplo `lychee --offline`. "PDF" es el documento técnico.

| Fase | Entregable | Dónde |
|---|---|---|
| 0 y 8 | Madurez SAMM antes y después | [`security/madurez/samm.md`](security/madurez/samm.md); PDF, secciones 2 y 9 |
| 1 | Arquitectura, DFD, clasificación de datos y requisitos ASVS | [`arquitectura.md`](security/diseño/arquitectura.md), [`dfd.md`](security/diseño/dfd.md), [`clasificacion-datos.md`](security/diseño/clasificacion-datos.md) y [`requisitos-asvs.md`](security/diseño/requisitos-asvs.md) en `security/diseño/`; PDF, sección 3 |
| 2 | Modelo de Threat Dragon, tabla de amenazas y trazabilidad | [`nodegoat.json`](security/threat-model/nodegoat.json), [`amenazas.md`](security/threat-model/amenazas.md) y [`trazabilidad.md`](security/threat-model/trazabilidad.md) en `security/threat-model/`; PDF, sección 4 |
| 3 | Configuración de secretos y SAST | [`.semgrep/reglas/`](.semgrep/reglas/), `.semgrepignore`, `.gitleaksignore`, `.pre-commit-config.yaml` (#14) |
| 3 | Análisis de los 5 hallazgos SAST y captura de VS Code | PDF, sección 6. Reportes: `security/evidencia/antes/semgrep.json` y `security/evidencia/despues/sast/semgrep.json` |
| 4 | SBOM y VEX | `security/sbom/` *(commit local `3789148`, sin subir)*: `sbom-app.cdx.json` y `sbom-imagen.cdx.json`; el de la línea base es `security/evidencia/antes/sbom-antes.cdx.json`. [`security/vex/nodegoat-2026-001.openvex.json`](security/vex/nodegoat-2026-001.openvex.json) |
| 4 | Tabla de priorización (CVSS, EPSS, CISA KEV y alcanzabilidad) y captura de Dependency-Track | PDF, secciones 6 y 7 |
| 4 | Dependabot activado | `.github/dependabot.yml` (#14). Activación en el repo y enlace a uno de sus PR *(pendiente)* |
| 5 | Archivos de IaC | [`infra/`](infra/) |
| 5 | Reportes de IaC antes y después | `security/evidencia/antes/` (`checkov-antes.json`, `kics-antes.json`, `hadolint.json`, `trivy-image.json`) y `security/evidencia/despues/iac/` (`checkov-*.json`, `kics/results.json`, `hadolint.json`, `trivy-imagen.json`, `grype-imagen.json`, `grype-mongo.json`) |
| 6 | Reportes de ZAP | Baseline: `security/evidencia/antes/zap-baseline.*` y `security/evidencia/despues/dast/report_json.json`. AF autenticado (run `46691199140`) y full scan local: `security/evidencia/despues/dast/` (redactados; *pendiente* de agregar) |
| 6 | Análisis de los 5 hallazgos DAST | PDF, sección 6 |
| 6 | API scan | No aplica: NodeGoat no publica OpenAPI |
| 7 | Política de bloqueo | [`security/politica-de-bloqueo.md`](security/politica-de-bloqueo.md) |
| 7 | Excepciones | [`security/excepciones.md`](security/excepciones.md) e [issue #1](https://github.com/PabloP150/nodegoat-devsecops/issues/1) |
| 7 | PR de corrección (antes y después) | [Estado de la remediación](#estado-de-la-remediación) y [`security/remediacion.md`](security/remediacion.md) |
| 7 | PR bloqueados por los gates | [Demostración de los gates](#demostración-de-los-gates) *(pendiente: subir las ramas `demo/*`)* |
| 7 | Capturas de DefectDojo y protección de rama | PDF, sección 7. Salida de la API de protección *(pendiente)* |
| 8 | Plan de pentest | [`security/pentest-plan.md`](security/pentest-plan.md); PDF, sección 8 |
| — | Pipeline | [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml), [`.semgrep/reglas/`](.semgrep/reglas/), [`.zap/`](.zap/), [`infra/`](infra/) |

El modelo de amenazas se actualiza cuando cambia la arquitectura o entra una ruta nueva, y se revisa cada trimestre o al vencer una excepción.

---

# README original de OWASP NodeGoat

> Lo que sigue es el README de upstream. Las instrucciones que ya no aplican a este fork están ajustadas y marcadas con **Fork:**. Los cambios principales son estos:
>
> - el Dockerfile y el compose de la raíz se reemplazaron por los de `infra/` (#8);
> - los scripts de npm basados en Grunt y nodemon se eliminaron junto con las devDependencies vulnerables (#7);
> - la opción de Heroku no se usa (ver [Ética y alcance](#ética-y-alcance)).

## NodeGoat

Being lightweight, fast, and scalable, Node.js is becoming a widely adopted platform for developing web applications. This project provides an environment to learn how OWASP Top 10 security risks apply to web applications developed using Node.js and how to effectively address them.

### Getting Started

OWASP Top 10 for Node.js web applications:

#### Know it!

This application bundled a tutorial page that explains the OWASP Top 10 vulnerabilities and how to fix them.

Once the application is running, you can access the tutorial page at [http://localhost:4000/tutorial](http://localhost:4000/tutorial) (or the port you have configured).

#### Do it!

[A Vulnerable Node.js App for Ninjas](http://nodegoat.herokuapp.com/) to exploit, toast, and fix. You may like to [set up your own copy](#how-to-set-up-your-copy-of-nodegoat) of the app to fix and test vulnerabilities. Hint: Look for comments in the source code.

> **Fork:** la demo pública es de terceros. En este proyecto **no se escanea ni se prueba**; todo se hace contra la copia propia en local.

###### Default user accounts

The database comes pre-populated with these user accounts created as part of the seed data -
* Admin Account - u:`admin` p:`Admin_123`
* User Accounts (u:`user1` p:`User1_123`), (u:`user2` p:`User2_123`)
* New users can also be added using the sign-up page.

### How to Set Up Your Copy of NodeGoat

#### OPTION 1 - Run NodeGoat on your machine

1) Install [Node.js](http://nodejs.org/) - this fork requires Node 22 or above (the container image uses Node 24.23.0)

2) Clone the github repository:
   ```
   git clone https://github.com/PabloP150/nodegoat-devsecops.git
   ```

3) Go to the directory:
   ```
   cd nodegoat-devsecops
   ```

4) Install node packages (exact versions from the lockfile):
   ```
   npm ci
   ```

5) Set up MongoDB. You can either install MongoDB locally or create a remote instance:

   > **Fork:** en este proyecto solo se usa MongoDB local, ya sea instalado o en contenedor.

   * Using local MongoDB:
     1) Install [MongoDB Community Server](https://docs.mongodb.com/manual/administration/install-community/)
     2) Start [mongod](http://docs.mongodb.org/manual/reference/program/mongod/#bin.mongod)

   * Using remote MongoDB instance:
     1) [Deploy a MongoDB Atlas free tier cluster](https://docs.atlas.mongodb.com/tutorial/deploy-free-tier-cluster/) (M0 Sandbox)
     2) [Enable network access](https://docs.atlas.mongodb.com/security/add-ip-address-to-list/) to the cluster from your current IP address
     3) [Add a database user](https://docs.atlas.mongodb.com/tutorial/create-mongodb-user-for-cluster/) to the cluster
     4) Set the `MONGODB_URI` environment variable to the connection string of your cluster, which can be viewed in the cluster's
        [connect dialog](https://docs.atlas.mongodb.com/tutorial/connect-to-your-cluster/#connect-to-your-atlas-cluster). Select "Connect your application",
        set the driver to "Node.js" and the version to "2.2.12 or later". This will give a connection string in the form:
        ```
        mongodb://<username>:<password>@<cluster>/<dbname>?ssl=true&replicaSet=<rsname>&authSource=admin&retryWrites=true&w=majority
        ```
        The `<username>` and `<password>` fields need filling in with the details of the database user added earlier. The `<dbname>` field sets the name of the
        database nodegoat will use in the cluster (eg "nodegoat"). The other fields will already be filled in with the correct details for your cluster.

6) Populate MongoDB with the seed data required for the app:
   ```
   node artifacts/db-reset.js
   ```
   By default this will use the "development" configuration; set `NODE_ENV` to use another one (eg `NODE_ENV=production node artifacts/db-reset.js`).

   > **Fork:** `npm run db:seed` dependía de Grunt, que se eliminó en #7. Ahora el seed se corre directamente con `artifacts/db-reset.js`, que es lo mismo que hace el servicio `seed` del compose.

7) Start the server. This starts the NodeGoat application at [http://localhost:4000/](http://localhost:4000/):
   ```
   npm start
   ```

   > **Fork:** `npm run dev` (nodemon en el puerto 5000) se eliminó en #7.

##### Customizing the Default Application Configuration

By default the application will be hosted on port 4000 and will connect to a MongoDB instance at localhost:27017. To change this set the environment variables `PORT` and `MONGODB_URI`.

Other settings can be changed by updating the [config file](https://github.com/OWASP/NodeGoat/blob/master/config/env/all.js).

> **Fork:**
>
> - El secreto de sesión viene de la variable `SESSION_SECRET` (`openssl rand -hex 32`) y nunca del código.
> - Con `NODE_ENV=production` la app no arranca sin esa variable.
> - En desarrollo, si falta, se genera uno aleatorio en cada arranque.

#### OPTION 2 - Run NodeGoat on Docker

> **Fork:** el Dockerfile y el `docker-compose.yml` de la raíz se reemplazaron por las versiones endurecidas de `infra/` (#8). Los pasos 4 y 5 de upstream (`docker-compose build` y `docker-compose up`) quedan así:

The repo includes `infra/Dockerfile` and `infra/docker-compose.yml`, necessary to set up the app and db instance, then connect them together.

1) Install [docker](https://docs.docker.com/installation/) and [docker compose](https://docs.docker.com/compose/install/) (Compose v2: `docker compose`)

2) Clone the github repository:
   ```
   git clone https://github.com/PabloP150/nodegoat-devsecops.git
   ```

3) Go to the directory:
   ```
   cd nodegoat-devsecops
   ```

4) Build the image:
   ```
   docker build -f infra/Dockerfile -t nodegoat:local .
   ```

5) Run the app. This seeds the database and starts the NodeGoat application at http://localhost:4000/, bound to 127.0.0.1 only:
   ```
   SESSION_SECRET=$(openssl rand -hex 32) NODEGOAT_IMAGE=nodegoat:local docker compose -f infra/docker-compose.yml up -d --wait
   ```

6) Stop it and remove the data volume:
   ```
   docker compose -f infra/docker-compose.yml down -v
   ```

#### OPTION 3 - Deploy to Heroku

> **Fork:** esta opción **no se usa en este proyecto** y el botón de despliegue se retiró. Publicar una app intencionalmente vulnerable en una URL pública contradice las reglas del proyecto (ver [Ética y alcance](#ética-y-alcance)). Además, `forever`, que era el arranque que usaba Heroku, se eliminó en #7. Se conserva el texto de upstream como referencia.

This option uses a free ($0/month) Heroku node server.

Though not essential, it is recommended that you fork this repository and deploy the forked repo.
This will allow you to fix vulnerabilities in your own forked version, then deploy and test it on Heroku.

1) Set up a publicly accessible MongoDB instance:
   1) [Deploy a MongoDB Atlas free tier cluster](https://docs.atlas.mongodb.com/tutorial/deploy-free-tier-cluster/) (M0 Sandbox)
   2) [Enable network access](https://docs.atlas.mongodb.com/security/ip-access-list/#add-ip-access-list-entries) to the cluster from anywhere (CIDR range 0.0.0.0/0)
   3) [Add a database user](https://docs.atlas.mongodb.com/tutorial/create-mongodb-user-for-cluster/) to the cluster

2) Deploy NodeGoat to Heroku by clicking the "Deploy to Heroku" button of the upstream repository (removed in this fork).

   In the Create New App dialog, set the `MONGODB_URI` config var to the connection string of your MongoDB Atlas cluster.
   This can be viewed in the cluster's [connect dialog](https://docs.atlas.mongodb.com/tutorial/connect-to-your-cluster/#connect-to-your-atlas-cluster).
   Select "Connect your application", set the driver to "Node.js" and the version to "2.2.12 or later".
   This will give a connection string in the form:
   ```
   mongodb://<username>:<password>@<cluster>/<dbname>?ssl=true&replicaSet=<rsname>&authSource=admin&retryWrites=true&w=majority
   ```
   The `<username>` and `<password>` fields need filling in with the details of the database user added earlier. The `<dbname>` field sets the name of the
   database nodegoat will use in the cluster (eg "nodegoat"). The other fields will already be filled in with the correct details for your cluster.

### Report bugs, Feedback, Comments

*  Open a new [issue](https://github.com/OWASP/NodeGoat/issues) or contact team by joining chat at [Slack](https://owasp.slack.com/messages/project-nodegoat/) or [![Join the chat at https://gitter.im/OWASP/NodeGoat](https://badges.gitter.im/Join%20Chat.svg)](https://gitter.im/OWASP/NodeGoat?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge&utm_content=badge)

### Contributing

Please Follow [the contributing guide](CONTRIBUTING.md)

### Code Of Conduct (CoC)

This project is bound by a [Code of Conduct](CODE_OF_CONDUCT.md).

### Contributors

Here are the amazing [contributors](https://github.com/OWASP/NodeGoat/graphs/contributors) to the NodeGoat project.

### Supports

- Thanks to JetBrains for providing licenses to fantastic [WebStorm IDE](https://www.jetbrains.com/webstorm/) to build this project.

### License

Code licensed under the [Apache License v2.0.](http://www.apache.org/licenses/LICENSE-2.0)
