# Política de bloqueo del pipeline DevSecOps (NodeGoat)

| Campo | Valor |
|---|---|
| Repositorio | `PabloP150/nodegoat-devsecops`, fork público de OWASP NodeGoat |
| Fuente de verdad | `.github/workflows/devsecops.yml`. Los comandos de la sección 2 se copiaron del YAML de `ci/devsecops` (`f955a5a`, PR #2) y de la integración (`e1f1449`, PR #9). Entre los dos cambian 2 gates: el 17 (Grype de imagen), que llega con el PR #8, y el 21 (ZAP AF), que llega con el PR #12. Si esta página y el YAML no coinciden, vale el YAML y la página se corrige en un PR. |
| Dueño / aprobador | PabloP150 (dueño) · Sirk02 (revisor, aprobador de riesgos y **CODEOWNER previsto**). `.github/CODEOWNERS` solo existe en el PR #14, que está abierto, y la invitación de Sirk02 como colaborador está pendiente desde el 1-dic a las 13:55 UTC. |
| Versión | 1.2 del 1-dic-2026. Corte: integración `e1f1449`, corrida `46691199140`. Se revisa en cada PR que toque `.github/`, `.semgrep/`, `.zap/`, `scripts/`, `infra/` o `security/`. |
| Evidencia de que los gates bloquean | En la última corrida de los PR #2 a #8 y #10 a #14, `gate-final` está en rojo por `sast` y/o `sca`. El PR #9 (cabeza `e1f1449`) integra #3 a #8 y #10 a #14 sobre #2. En su corrida [`46691199140`](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140), las 7 etapas y `gate-final` terminan en `success` (de 16:26:35 a 16:34:08 UTC). |

## 1. Principios

1. **Muchos guardrails y pocos gates (clase 5).** Un guardrail guía y un gate frena el merge según una política medible. Estado verificado con `gh api` el 1-dic:
   - **Guardrails vigentes:**
     - push protection de secretos, pero solo para patrones de proveedores (`secret_scanning_non_provider_patterns: disabled`);
     - aprobación obligatoria de workflows para todo contribuidor externo (`approval_policy: all_external_contributors`);
     - token de workflow de solo lectura, que no puede aprobar PR.
   - **En el PR #14, abierto (no rigen hasta que se fusione):**
     - `.github/CODEOWNERS`;
     - `.github/dependabot.yml`: npm `/`, github-actions `/` y docker `/infra`, con frecuencia semanal;
     - `.pre-commit-config.yaml`: `gitleaks-docker` v8.30.1 y Semgrep v1.187.0 con las reglas propias;
     - plantillas de PR y de aceptación de riesgo.
   - **Apagados, hay que activarlos hoy:**
     - alertas de Dependabot (`gh api repos/PabloP150/nodegoat-devsecops/vulnerability-alerts` → 404);
     - security updates (`dependabot_security_updates: disabled`);
     - protección de `main` (sección 5);
     - fijación por SHA obligatoria (sección 8).
   - **Gates:** la integración tiene **23**: 22 repartidos en las 7 etapas (`secretos`, `sast`, `sca`, `pruebas`, `build`, `iac` y `dast`) más el agregador `gate-final`. En #2 son 21: el gate 17 (Grype de imagen) llega con #8 y el 21 (ZAP AF autenticado) con #12. El resto de los controles avisa o mide.
2. **Un gate existe solo si termina con código distinto de 0** (clase 5: "si no, el gate no existe"). `devsecops.yml` no tiene ningún `|| true` ni `continue-on-error`. La regla propia `gha-gate-silenciado` (Semgrep, ERROR) detecta `continue-on-error: true`, `|| true` y `|| exit 0` dentro de un `run:`. **No detecta**:
   - `|| :`: el `\b` que va después de `:` exige un carácter de palabra a continuación, así que nunca coincide (probado con Python);
   - `|| echo`;
   - `set +e`;
   - `continue-on-error: ${{ true }}`.

   El cambio está en la sección 11.
3. **Los reportes se suben siempre con `if: always()`, aunque el gate falle.**
   - En `secretos`, `sast` y `sca`, la subida del SARIF va antes del gate.
   - En `iac`, los gates (líneas 256 a 319 de `e1f1449`) van antes de las subidas SARIF (320 a 339). El efecto es el mismo.
   - Los gates que siguen a otro paso llevan `if: ${{ !cancelled() }}`, para que un gate en rojo no oculte a los demás.
   - Sin ese `if` quedan `semgrep --test .semgrep/reglas` (gate 2, líneas 111-112), hadolint (256), jshint (202), build (215) y las regresiones (376). Los cuatro primeros son el primer paso que puede fallar en su job. Las regresiones dependen de sus precondiciones: si estas fallan, el job ya está en rojo.
4. **Bloquear solo lo nuevo (clases 3 y 5).** En lugar de `--baseline-commit`, la línea base se llevó a cero con los PR #3 a #8, #10, #11 y #13. Por eso hoy todo ERROR de Semgrep, todo High con corrección y todo Medium de IaC es nuevo por definición. Lo que no se corrige queda como excepción con vencimiento (`security/excepciones.md`).
5. **Fallar cerrado.** Si una herramienta no puede decidir, el gate falla. Pasa en estos casos:
   - un catálogo KEV que no se descarga o que trae 1000 entradas o menos;
   - Checkov evaluando 0 recursos;
   - una app que no queda `healthy`;
   - un usuario de prueba que no inicia sesión;
   - regresiones sin `ZAP_AUTH_USER`/`ZAP_AUTH_PASS`: desde `f955a5a`, `: "${ZAP_AUTH_USER:?}"` corta la ejecución;
   - un archivo de excepciones que falta;
   - reportes DAST que no se redactaron: no se suben (`steps.redactar.outcome == 'success'`).

   Hay dos excepciones conocidas: el AF no falla si el login falla, y las regresiones no tienen un total mínimo (sección 11).

## 2. Qué bloquea y qué solo avisa, por etapa y herramienta

Variables del YAML que aparecen en los comandos:
- `LOG_OPTS`: vale `${BASE_SHA}..${HEAD_SHA}` en un PR y `--full-history HEAD` en push, schedule y dispatch.
- `SEMGREP_CONFIGS`: `--config .semgrep/reglas --config p/javascript --config p/nodejs --config p/expressjs --config p/secrets`.
- `VEX`: `security/vex/nodegoat-2026-001.openvex.json`.
- `IMG_*`: imágenes fijadas por versión y digest (sección 8).
- `ZAP_TARGET`: `http://localhost:4000`.
- `MONGO_IMG`: la imagen del servicio `mongo` de `infra/docker-compose.yml`.

El shell de los pasos es `bash -eo pipefail`, así que un `| tee` no oculta el código de salida.

| # | Check (job) | Gate | BLOQUEA (exit ≠ 0) | Solo AVISA / mide | Comando exacto (`devsecops.yml`) |
|---|---|---|---|---|---|
| 1 | `secretos` | gitleaks | Cualquier secreto no listado en `.gitleaksignore`. En un PR se revisan solo sus commits; en push y en el escaneo nocturno, todo el historial alcanzable. | Nada. El paso SARIF anterior corre con `--exit-code 0` solo para publicar. | `docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" "$IMG_GITLEAKS" git --log-opts="$LOG_OPTS" --redact --no-banner --exit-code 1 --report-format json --report-path /repo/reportes/gitleaks.json /repo` |
| 2 | `sast` | Pruebas de las reglas propias | Una regla de `.semgrep/reglas/` que deja de detectar su caso `ruleid:` o que marca un caso `ok:` | — | `docker run --rm -v "$PWD:/src" -w /src "$IMG_SEMGREP" semgrep --test .semgrep/reglas` |
| 3 | `sast` | Semgrep | Severidad ERROR: las 8 reglas propias (6 `ng-*` y 2 `gha-*`) y las ERROR de los packs del registro | WARNING e INFO, en el SARIF y el JSON del reporte completo. En #2 a #8 son 6 WARNING `express-cookie-session-*` (T-SES-01). Con #10, en `46691199140`, quedan 4: `-no-domain`, `-no-expires`, `-no-path` y `-no-secure`. | `docker run --rm -v "$PWD:/src" -w /src "$IMG_SEMGREP" semgrep scan $SEMGREP_CONFIGS --metrics=off --severity ERROR --error` |
| 4 | `sca` | CISA KEV (dependencias) | Una dependencia con corrección disponible cuyo GHSA o CVE esté en KEV, **sea cual sea su severidad**. También bloquea si no hay catálogo. | — | `bash scripts/kev_gate.sh reportes/grype.json` |
| 5 | `sca` | Grype | High o Critical con corrección disponible | High/Critical sin corrección, Medium y Low. Quedan en `grype.json`, en el SARIF y en Dependency-Track. | `docker run --rm -v "$PWD:/src:ro" "$IMG_GRYPE" sbom:/src/reportes/sbom-app.cdx.json --vex "/src/$VEX" --fail-on high --only-fixed` |
| 6 | `sca` | Licencias | AGPL, SSPL o BUSL. También bloquea si el SBOM está vacío o no es CycloneDX, y si la autoprueba con un SBOM AGPL no falla. | Las licencias restricted (GPL, LGPL, MPL, EPL y CDDL) salen como `::warning::`. El % de licencias unknown/no SPDX se mide: 7 de 124 (5 %) en `46691199140`. | `if bash scripts/licencias.sh scripts/tests/sbom-agpl.cdx.json; then echo "::error::La autoprueba debia fallar con el SBOM AGPL"; exit 1; fi` y luego `bash scripts/licencias.sh reportes/sbom-app.cdx.json \| tee reportes/licencias.txt` |
| 7 | `pruebas` | jshint | Cualquier error de lint | — | `docker run --rm -v "$PWD:/app" -w /app "$IMG_NODE" sh -c 'npm ci --ignore-scripts --no-audit --no-fund && npx --no-install jshint .'` |
| 8 | `build` | docker build | Una imagen que no compila. El job ni siquiera corre si fallan `secretos`, `sast` o `sca` (`needs`). | El SBOM de la imagen (Syft) va a DT a través de `publicar-plataformas`, que hoy falla (sección 6). | `docker build --pull -f infra/Dockerfile --label "org.opencontainers.image.revision=$GITHUB_SHA" -t "nodegoat:$GITHUB_SHA" .` |
| 9 | `iac` | hadolint | Nivel warning o error en `infra/Dockerfile` | info y style | `docker run --rm -i "$IMG_HADOLINT" hadolint --failure-threshold warning -f json - < infra/Dockerfile > reportes/hadolint.json` |
| 10 | `iac` | Checkov (IaC) | Cualquier check fallido en los Dockerfile y Ansible del repo que no tenga `checkov:skip` justificado | — | `docker run --rm -v "$PWD:/src" -w /src "$IMG_CHECKOV" -d . --framework dockerfile ansible --skip-path node_modules --compact --quiet -o cli -o sarif -o json --output-file-path console,reportes/checkov-iac.sarif,reportes/checkov-iac.json` |
| 11 | `iac` | Checkov (workflows) | Cualquier check fallido en `.github/workflows`, por ejemplo CKV2_GHA_1 | — | `docker run --rm -v "$PWD:/src" -w /src "$IMG_CHECKOV" -d .github/workflows --framework github_actions --compact --quiet -o cli -o sarif -o json --output-file-path console,reportes/checkov-gha.sarif,reportes/checkov-gha.json` |
| 12 | `iac` | Guardián de Checkov | Que alguno de los dos reportes de Checkov tenga 0 recursos evaluados (`passed + failed = 0`) | — | `jq -e '(if type=="array" then . else [.] end) \| map(.summary // .) \| map(.passed + .failed) \| add > 0' "$f"` (en un bucle sobre `checkov-iac.json` y `checkov-gha.json`) |
| 13 | `iac` | KICS | Critical, High o **Medium** en Dockerfile, docker-compose y Ansible | Low e Info. Hoy hay 1 INFO: *Shared Volumes Between Containers*. | `docker run --rm -v "$PWD:/src" "$IMG_KICS" scan -p /src --type Dockerfile,DockerCompose,Ansible -o /src/reportes/kics --report-formats json,sarif --fail-on critical,high,medium --disable-secrets --no-progress` |
| 14 | `iac` | Trivy config | HIGH o CRITICAL en la configuración de todo el repo | MEDIUM y LOW no se reportan en este paso; los cubren Checkov y KICS. | `docker run --rm -v "$PWD:/src" "$IMG_TRIVY" config --severity HIGH,CRITICAL --exit-code 1 --format sarif -o /src/reportes/trivy-config.sarif /src` |
| 15 | `iac` | Trivy imagen | HIGH o CRITICAL con corrección, en el SO y en los paquetes de la imagen construida, después del VEX y de `.trivyignore` | Lo que no tiene corrección, MEDIUM y LOW no bloquean. DT los monitorea en `sbom-imagen.cdx.json`. | `docker run --rm -v "$PWD:/src" -w /src "$IMG_TRIVY" image --input /src/imagen/nodegoat.tar --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --vex "/src/$VEX" --ignorefile /src/.trivyignore --format json -o /src/reportes/trivy-imagen.json` |
| 16 | `iac` | KEV de imágenes | Un KEV con corrección en la imagen de la app (Grype sobre el tar) o en la imagen de Mongo del compose (`registry:$MONGO_IMG`), sea cual sea su severidad. También bloquea si no hay catálogo. | Todo lo que no es KEV. `grype-imagen.json` y `grype-mongo.json` se generan sin VEX ni filtro; Mongo no tiene gate CVSS (sección 11). | `MONGO_IMG=$(awk '/^  mongo:/{f=1} f&&/image:/{print $2; exit}' infra/docker-compose.yml)` · `docker run --rm -v "$PWD:/w" "$IMG_GRYPE" docker-archive:/w/imagen/nodegoat.tar -o json=/w/reportes/grype-imagen.json` · `docker run --rm -v "$PWD:/w" "$IMG_GRYPE" "registry:$MONGO_IMG" -o json=/w/reportes/grype-mongo.json` · `bash scripts/kev_gate.sh reportes/grype-imagen.json` · `bash scripts/kev_gate.sh reportes/grype-mongo.json` |
| 17 | `iac` (desde #8) | Grype imagen (segundo escáner) | High o Critical con corrección en la imagen de la app (SO y paquetes), después del VEX | Lo que no tiene corrección, Medium y Low | `docker run --rm -v "$PWD:/w" "$IMG_GRYPE" docker-archive:/w/imagen/nodegoat.tar --vex "/w/$VEX" --fail-on high --only-fixed` |
| 18 | `iac` | Excepciones | Una excepción sin `Aprobó:`, sin `Vence: AAAA-MM-DD` o vencida, un archivo de excepciones esperado que falta, o más excepciones vigentes que el tope: `MAXIMO=12` en #2 y `MAXIMO=16` desde #12 | Imprime `OK <excepción> vigente hasta <fecha>` por cada una. En `46691199140` dice `Excepciones vigentes: 15 (tope: 16)`. | `bash scripts/verificar_excepciones.sh` |
| 19 | `dast` | Regresiones con curl | Cualquiera de las pruebas: 9 en #2 y **34** en la integración. Las 9 de #2 son 7 rutas privadas sin sesión → 302 a /login (T-AUT-02), un login inválido y el login del usuario de la corrida. Cada PR suma su archivo en `scripts/regresiones.d/`: `10-inyeccion` 3, `20-web` 6, `30-cabeceras` 6, `40-librerias` 2, `50-xss-memos` 4 y `60-control-acceso` 4. Antes corren dos precondiciones que también fallan cerrado: `docker compose -f infra/docker-compose.yml up -d --wait --wait-timeout 180` y `bash scripts/crear_usuario_zap.sh "$ZAP_TARGET"`. | — | `bash scripts/regresiones_dast.sh "$ZAP_TARGET"` |
| 20 | `dast` | ZAP baseline | Las reglas pasivas en `FAIL` de `.zap/rules.tsv`. En #2 son 2: 10010 y 10035. Con #10 son 9: se suman 10038, 10020, 10021, 10037, 10063, 10054 y 10028. | Las reglas en `WARN` (13 en #2; 6 con #10: 90022, 10003, 10055, 10202, 90004 y 10017) y las que no están listadas. Con `-I` no cambian el código de salida. Además hay 4 `IGNORE` con aprobación y vencimiento (EXC-DAST-07, -01, -08 y -09). Resultado en `46691199140`: `FAIL-NEW: 0`, `WARN-NEW: 8`, `IGNORE: 3` y `PASS: 57`. | `zaproxy/action-baseline@de8ad967d3548d44ef623df22cf95c3b0baf8b25 # v0.15.0` con `target: ${{ env.ZAP_TARGET }}`, `rules_file_name: .zap/rules.tsv`, `cmd_options: -I -x report_xml.xml`, `docker_name: ${{ env.IMG_ZAP }}`, `fail_action: true`, `allow_issue_writing: false` y `artifact_name: zap-baseline` |
| 21 | `dast` (desde #12) | ZAP AF autenticado | Una alerta Medium o superior después de los `alertFilter` (`exitStatus`: `errorLevel: Medium`, `errorExitValue: 1`), un error del plan (`failOnError: true`) o un spider autenticado que agrega menos de 15 URL (`onFail: error`). En `46691199140`: el spider llega a 42 URL (`[42 >= 15]`) y la alerta más alta es Low. | Low e Info (`warnLevel: Low`, `warnExitValue: 0`). Un login fallido solo genera un *warn* (sección 11). | `docker run --rm --network nodegoat_web --user root --shm-size=2g -v "$GITHUB_WORKSPACE:/zap/wrk:rw" -e ZAP_AUTH_USER -e ZAP_AUTH_PASS "$IMG_ZAP" zap.sh -cmd -autorun /zap/wrk/.zap/plan.yaml` |
| 22 | `dast` | Secretos fuera de los logs | Que los logs de `web` y `seed` contengan el `SESSION_SECRET` de la corrida o un `cookieSecret: '<valor>'` sin redactar (CWE-532, T-SEC-01) | — | `docker compose -f infra/docker-compose.yml logs --no-color web seed > "$RUNNER_TEMP/app.log"`, y luego `if grep -qF "$SESSION_SECRET" "$RUNNER_TEMP/app.log" \|\| grep -qE "cookieSecret: '[^[]" "$RUNNER_TEMP/app.log"; then ... exit 1; fi` |
| 23 | `gate-final` | Agregador | Cualquier etapa (`secretos, sast, sca, pruebas, build, iac, dast`) cuyo resultado no sea `success`, incluido `skipped` | — | `echo "$NEEDS" \| jq -e 'to_entries \| all(.value.result == "success")'` |
| — | `publicacion` | No es gate | — | Junta los `rep-*` en `devsecops-reportes-<sha>` (30 días) y escribe el resumen. Corre con `if: ${{ always() }}`. | — |
| — | `publicar-plataformas` | No es gate (sección 6) | — | Publica el SBOM en Dependency-Track y los hallazgos en DefectDojo | `bash scripts/publicar.sh --dir "$RUNNER_TEMP/reportes"` |
| — | Dependency-Track | No es gate | — | Las políticas están **por configurar**, y la Fase 4 pide "configurar al menos una política". Propuesta (la misma del README): `nodegoat-severidad-alta`, de tipo seguridad, con severidad ≥ High (`Severity IS CRITICAL` o `IS HIGH`) → violación FAIL; `nodegoat-licencias-prohibidas`, de licencia, con AGPL-3.0-only, AGPL-3.0-or-later, SSPL-1.0 y BUSL-1.1 → FAIL (las del gate 6); y `nodegoat-copyleft`, con el grupo Copyleft → WARN. **Solo avisan**: es monitoreo continuo de los proyectos `nodegoat` y `nodegoat-imagen`. | `scripts/publicar.sh` → `POST $DT_URL/api/v1/bom` |
| — | DefectDojo | No es gate | — | Centraliza y deduplica. Hace un reimport por herramienta con un `test_title` fijo, y en `main` usa `close_old_findings=true`, que pasa lo corregido a *Mitigated*. No bloquea. Las excepciones se cargan como *Risk Acceptance*. | `scripts/publicar.sh` → `POST $DD_URL/api/v2/reimport-scan/` |

**Qué lee cada escaneo de ZAP.** `.zap/rules.tsv` solo lo usan `zap-baseline.py` y `zap-full-scan.py` (opción `-c`). Las reglas activas en FAIL (40012, 40014, 20019 y 90019) se movieron a `.zap/rules-full.tsv` y se aplican al full scan local. El AF no lee ningún `.tsv`: activa esas 4 reglas en su `policyDefinition` y el umbral lo fija `exitStatus`.

## 3. Justificación de cada umbral

| # | Umbral | Por qué | Comparado con la clase |
|---|---|---|---|
| 1 | gitleaks: cualquier secreto | Clase 5: "Secretos: cualquier secreto detectado". Clase 3: después del commit, el secreto queda en el historial. En un PR se escanea solo `BASE..HEAD` para que los 5 fingerprints históricos de upstream (EXC-SEC-01..03) no bloqueen todos los PR. En push y en el escaneo nocturno se escanea todo el historial. `--redact` evita que el valor quede en logs y artefactos. | Igual |
| 2 | `semgrep --test` | Clase 5, policy as code: las reglas se versionan **y se prueban**. Si una regla propia deja de detectar su caso, el gate falla abierto sin que nadie se entere. En `46691199140`: `8/8: ✓ All tests passed`. | Más estricto (la clase lo pide para Rego) |
| 3 | Semgrep ERROR | Clases 3 y 5: bloquear los hallazgos críticos o altos y solo avisar los medios y bajos. En Semgrep eso es `--severity ERROR --error`. Sin `--severity`, `--error` bloquearía también los WARNING. No se usa `--baseline-commit` porque los 23 ERROR de la línea base (corrida `46676164505` del PR #2, job `sast`) bajaron a 0 con los PR #3 a #6: cualquier ERROR que aparezca es nuevo. | Igual, con la línea base en 0 |
| 4 | KEV con corrección, cualquier severidad | Clase 5: "SCA bloquea críticos o en CISA KEV con corrección disponible". Clase 4, árbol de decisión: "¿KEV? sí → corregir de inmediato". Va en un paso propio por dos razones: Grype no tiene un flag para KEV, y una vulnerabilidad KEV puede ser Medium. Ejemplo: jquery 3.4.1 (CVE-2020-11023, en KEV desde el 2025-01-23) es Medium para Grype y pasa `--fail-on high` (demo `demo/gate-sca`). El script revisa `relatedVulnerabilities` porque en npm Grype reporta el GHSA y deja el CVE aparte. Catálogo 2026.11.30: 1810 entradas. | Igual |
| 5 | Grype: High/Critical con corrección | Clase 2: umbral CVSS ≥ 7 (`<failBuildOnCVSS>7`, `npm audit --audit-level=high`). Clase 4: `grype --fail-on high`. Coincide con el YAML literal de la clase 5. `--only-fixed` cumple "con corrección disponible": no se bloquea lo que el equipo no puede corregir. Por eso swig 1.4.2 (GHSA-2rq5-699j-x7p6, `fix.state: not-fixed`) ya queda fuera del gate. El VEX (EXC-VEX-01) no cambia el resultado: documenta el análisis `not_affected` y mueve el hallazgo a `ignoredMatches`. | Más estricto que la tabla de la clase 5, que bloquea solo críticos; igual que las clases 2 y 4 |
| 6 | Licencias: AGPL, SSPL, BUSL | La clase 5 bloquea AGPL/GPL "en software propietario distribuido". NodeGoat es Apache-2.0 y no se distribuye como software propietario, así que GPL, LGPL y MPL solo avisan. AGPL, SSPL y BUSL sí bloquean: las obligaciones de AGPL y SSPL se activan con el uso en red, que es justo el caso de una app web desplegada, y BUSL no es una licencia OSI. La autoprueba con un SBOM AGPL asegura que este gate no falle abierto. Las licencias unknown se miden (clase 4: un componente sin licencia es un riesgo). | Más estricto en copyleft de red; más laxo en GPL, por la licencia del proyecto |
| 7 | jshint | Es el lint de upstream y reemplaza al `lint.yml` que se borró en #3. La clase 5 (guardrail 3) pide que el merge espere a SAST, SCA **y pruebas**. | Igual |
| 8 | build | Sin imagen, `iac` y `dast` no pueden verificar nada. `needs: [secretos, sast, sca]` es el esqueleto del enunciado. | Igual |
| 9 | hadolint: warning o más | Clase 8: hadolint para Dockerfile. El nivel warning cubre versiones sin fijar, `ADD` remoto y usuario root. info y style son buenas prácticas menores, que según la clase 5 solo avisan. Upstream daba DL3066 (info); hoy da 0. | Igual |
| 10–11 | Checkov: cualquier check | Sin la API de Prisma, Checkov OSS no asigna severidad (clase 5), así que no se puede cortar por "alto". La clase sugiere `--check` con una lista de IDs. Se eligió bloquear todo porque la línea base medida era corta: 1 fallo en Dockerfile (CKV_DOCKER_2) y 2 en workflows (CKV2_GHA_1). En `46691199140` hay 0 fallos, con 48 y 308 checks que pasan, así que cualquier fallo nuevo es una regresión. Lo que no se pueda corregir va con `checkov:skip=<ID>` y `Aprobó:`/`Vence:` en la misma línea, y lo revisa el gate 18. | Más estricto |
| 12 | Guardián de Checkov | Verificado: con `cancel-in-progress: ${{ expr }}`, Checkov 3.4.12 descartó el workflow, evaluó 0 recursos y salió con 0. Era un gate falso verde. | No está en la clase (fallar cerrado) |
| 13 | KICS: Medium o más | La clase 8 pide bloquear altos y críticos. Pero, medido sobre el compose y el Dockerfile de upstream, KICS da **0 HIGH, 9 MEDIUM y 5 LOW**: con `--fail-on high,critical` saldría con 0 y el gate sería decorativo. Con `critical,high,medium` sale con 40 (rojo). Esos 9 MEDIUM son justo lo que la clase 5 dice bloquear en IaC: capabilities sin restringir, puerto en todas las interfaces, sin límites de memoria y sin `no-new-privileges`. Se usa `--disable-secrets` porque los secretos son trabajo de gitleaks, y así no se cuentan dos veces. La medición está en `kics-antes.json` (KICS v2.2.1 sobre `c5cb68a`, 1-dic); falta versionarla en `security/evidencia/antes/` (`remediacion.md`, sección 7). | **Más estricto que la clase 8**, con justificación medida |
| 14 | Trivy config: HIGH/CRITICAL | Literal de la clase 8: `--exit-code 1 --severity HIGH,CRITICAL`. Es una tercera opinión sobre los mismos archivos. | Igual |
| 15 | Trivy imagen: HIGH/CRITICAL con corrección | El mismo criterio que SCA (CVSS ≥ 7 con corrección, clases 2 y 4), aplicado también al SO de la imagen. `--ignore-unfixed` ya excluye swig. Atrapó una deriva real: CVE-2026-124709 en el OpenSSL de la base, que se corrigió fijando `libssl3`/`libcrypto3=3.5.9-r2` en el PR #8. | Más estricto que el ejemplo de la clase 5 (`--severity CRITICAL`) |
| 16 | KEV de imágenes | El criterio del gate 4 aplicado a lo que se despliega: el binario de Node y los paquetes de Alpine de la imagen de la app, y la imagen de Mongo, que ningún otro gate escanea. Catálogo y script iguales a los del gate 4. En `46691199140`: 0 KEV con corrección en las dos imágenes. | Más estricto (la clase no lo pide para imágenes) |
| 17 | Grype imagen: High/Critical con corrección | Un solo escáner deja puntos ciegos: Trivy y Grype usan bases distintas. En la misma imagen, Grype vio zlib 1.3.2-r1 con CVE-2026-4738 (Critical, corregido en 1.4-r0). Trivy lo clasifica MEDIUM y, como queda fuera de `--severity HIGH,CRITICAL`, no lo bloquea: solo Grype lo bloquea. El #8 fija `zlib=1.4-r0` y agrega este gate con el umbral de los gates 5 y 15. En `46691199140`: `No vulnerabilities found`. | Más estricto (dos escáneres sobre la misma imagen) |
| 18 | Excepciones | Clase 5: "un guardrail sin proceso de excepciones termina desactivado". Clase 3: "aceptar un riesgo requiere justificación, aprobación y fecha de vencimiento". El tope evita que las excepciones se acumulen. Cuenta **entradas**, no IDs: las 15 entradas vigentes corresponden a 13 IDs, porque EXC-DAST-01 (baseline + AF) y EXC-VEX-01 (GHSA para Grype + CVE para Trivy) tienen 2 cada una. Con `MAXIMO=16` queda margen para 1 entrada. | Igual, más el tope |
| 19 | Regresiones con curl | Convertir el hallazgo en prueba: cada PR de remediación agrega la suya en `scripts/regresiones.d/` para que la vulnerabilidad no vuelva. Pasó de 9 pruebas en #2 a 34 en la integración. | Más estricto (la clase no lo pide) |
| 20 | ZAP: FAIL solo en pasivas | Clase 6: baseline pasivo en cada PR que bloquea con FAIL, archivo de reglas versionado, `-I` para que los WARN no fallen, `fail_action: true` y una justificación por cada IGNORE. En FAIL solo están las reglas que ya pasan: el gate bloquea regresiones sin bloquear la deuda. Con #10, las 6 reglas de cabeceras y 10028 pasaron de WARN a FAIL, siguiendo la idea de endurecer por etapas. | Igual |
| 21 | ZAP AF autenticado: Medium o más | Punto extra del enunciado. Cubre lo que el baseline no ve sin sesión: `/memos`, `/profile`, `/contributions` y `/allocations`. Usa el escaneo activo acotado a 90019, 40012, 40014 y 20019. El umbral Medium bloquea lo que la clase 6 pide corregir. Lo que queda en Low o como falso positivo tiene un `alertFilter` con aprobación y vencimiento (EXC-DAST-01, -02, -03, -05 y -06). | Más estricto (la clase lo muestra en local) |
| 22 | Secretos fuera de los logs | T-SEC-01 incluye CWE-532: `config.js` imprimía la configuración completa. La regresión comprueba en tiempo de ejecución lo que el PR #4 corrigió en el código. En `46691199140`: `OK: sin secretos en los logs`. | No está en la clase |
| 23 | `gate-final` | GitHub documenta que "a job that is skipped will report its status as *Success*. It will not prevent a pull request from merging, even if it is a required check". Sin este agregador, un PR con `sast` en rojo deja `build`, `iac` y `dast` saltados, y esos checks cuentan como verdes. | No está en la clase (fallar cerrado) |

## 4. Plazos de remediación (ASVS V15.1.1)

ASVS 5.0 V15.1.1 (L1) pide que la documentación defina plazos según el riesgo. Se usan los de la clase 3.

| Señal | Plazo | Mientras tanto |
|---|---|---|
| KEV con corrección | No entra a `main` (gates 4 y 16). Si aparece en `main` por una deriva que detecta el escaneo nocturno: el mismo día. | Issue y PR de corrección |
| Critical con corrección (CVSS ≥ 9) | No entra (gates 5, 15 y 17). Por deriva en `main`: 7 días. | Issue y PR. EXC-BG solo si la deriva bloquea un PR que no la causó |
| High con corrección (CVSS 7–8.9) | No entra. Por deriva en `main`: 30 días. | Igual |
| High o Critical sin corrección | VEX `not_affected` con análisis de alcanzabilidad, o excepción con vencimiento | Dependency-Track avisa cuando sale el parche |
| Medium | 90 días | DefectDojo y DT |
| Low | Según capacidad | DefectDojo |
| Excepción | Vencimiento máximo de 120 días. Hoy todas vencen el 2027-03-31, que cae justo a 120 días del 1-dic. **El gate 18 no controla este máximo**: solo compara `vence < HOY` (sección 11). | El gate 18 pone `iac` en rojo desde el día siguiente al vencimiento, también en el escaneo nocturno |

## 5. Protección de la rama `main`

**Estado al 1-dic-2026, 16:50 UTC (verificado con `gh api`):**
- `gh api repos/PabloP150/nodegoat-devsecops/branches/main/protection` responde `404 Branch not protected`.
- El único colaborador es PabloP150. La invitación a Sirk02 (permiso `write`) se envió el 1-dic a las 13:55 UTC y sigue pendiente (`gh api repos/PabloP150/nodegoat-devsecops/invitations`).
- `.github/CODEOWNERS` solo está en el PR #14.
- `main` = `c5cb68a`, es decir, upstream sin pipeline ni carpeta `security/`. Ningún PR está fusionado.

El requisito del enunciado ("los checks de seguridad son obligatorios en la protección de la rama main") no depende del revisor. Por eso hay un plan A y un plan B con hora límite.

**Orden (plan A):**

```bash
# 1. Sirk02 acepta la invitación (ya enviada). Verificar:
gh api repos/PabloP150/nodegoat-devsecops/collaborators --jq '.[].login'
# 2. Fusionar #2, luego #3 a #8 y luego #14 (CODEOWNERS, Dependabot, pre-commit)
# 3. Activar la protección y guardar la evidencia en el repo
gh api -X PUT repos/PabloP150/nodegoat-devsecops/branches/main/protection --input proteccion.json
gh api repos/PabloP150/nodegoat-devsecops/branches/main/protection > security/evidencia/proteccion-main.json
# 4. Con la protección activa: #10, #11, #12 y #13, en ese orden (#12 necesita #10 y #11)
```

**Plan B. Hora límite: 2-dic-2026 a las 12:00 (Guatemala).** Si a esa hora Sirk02 todavía no es colaborador, se activa igual la protección con un `proteccion.json` que difiere del plan A solo en las revisiones:
- los 8 checks requeridos;
- `enforce_admins: true`;
- `"required_pull_request_reviews": {"required_approving_review_count": 0, "require_code_owner_reviews": false, "dismiss_stale_reviews": true}`.

La desviación se registra como EXC-REV-01 (`excepciones.md`, sección 4): no hay revisión obligatoria de un segundo integrante. Vence cuando Sirk02 acepte, a más tardar el 2026-12-09. En ese momento se aplica el plan A con el mismo `PUT`. El requisito de los checks obligatorios se cumple igual, y la salida de `gh api .../branches/main/protection` se guarda como evidencia.

`proteccion.json` (plan A):

```json
{
  "required_status_checks": {
    "strict": true,
    "checks": [
      {"context": "secretos",   "app_id": 15368},
      {"context": "sast",       "app_id": 15368},
      {"context": "sca",        "app_id": 15368},
      {"context": "pruebas",    "app_id": 15368},
      {"context": "build",      "app_id": 15368},
      {"context": "iac",        "app_id": 15368},
      {"context": "dast",       "app_id": 15368},
      {"context": "gate-final", "app_id": 15368}
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 1,
    "require_code_owner_reviews": true,
    "dismiss_stale_reviews": true
  },
  "required_conversation_resolution": true,
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
```

`.github/CODEOWNERS` (en el PR #14):

```
*                        @PabloP150 @Sirk02
/.github/                @PabloP150 @Sirk02
/.semgrep/               @PabloP150 @Sirk02
/.zap/                   @PabloP150 @Sirk02
/infra/                  @PabloP150 @Sirk02
/scripts/                @PabloP150 @Sirk02
/security/               @PabloP150 @Sirk02
/package.json            @PabloP150 @Sirk02
/package-lock.json       @PabloP150 @Sirk02
/server.js               @PabloP150 @Sirk02
```

| Ajuste | Valor | Por qué |
|---|---|---|
| Checks requeridos | `secretos`, `sast`, `sca`, `pruebas`, `build`, `iac`, `dast` y `gate-final` | Son los `name:` de cada job. GitHub solo los ofrece después de que corrieron una vez, y ya corrieron en `46691199140`. `gate-final` cubre el caso de un check saltado. Cada etapa se exige también por separado para que la página del PR muestre cuál bloquea. Esto cumple el requisito del enunciado: "Los checks de seguridad son obligatorios en la protección de la rama main". |
| `app_id: 15368` | La app de GitHub Actions | Con `contexts` sin app, cualquier *commit status* con el mismo nombre cumpliría el check, por ejemplo uno creado con la API por un token con permiso de estados. Con `checks` + `app_id`, solo cuenta el check run del workflow. |
| No requeridos | `publicacion`, `publicar-plataformas` y los checks de code scanning (`Semgrep OSS`, `gitleaks`, `grype`, `Checkov`, `KICS` y `Trivy`) | `publicacion` no decide nada. Sobre `publicar-plataformas`, ver la sección 6. Los checks de code scanning muestran el SARIF de esos mismos gates y serían duplicados. |
| 1 aprobación + CODEOWNERS | `required_approving_review_count: 1`, `require_code_owner_reviews: true` | Clase 5, guardrail 2. El autor no puede aprobar su propio PR, así que todo PR de Pablo necesita la aprobación de Sirk02. Nadie puede debilitar un gate (por ejemplo, quitar `--error`) sin que el otro lo vea. Además, el repo tiene `can_approve_pull_request_reviews: false`: un workflow no puede aprobar PR con el `GITHUB_TOKEN`. En el plan B este ajuste queda en 0 hasta que Sirk02 acepte. |
| `dismiss_stale_reviews` | `true` | Un push posterior a la aprobación la invalida. Así no se puede cambiar un PR ya aprobado. |
| `enforce_admins` | `true` | Pablo es admin. Sin este ajuste podría fusionar en rojo. La clase 5 lo dice: "Do not allow bypassing the above settings". Solo se levanta con EXC-BG, caso (b) (sección 9). |
| `required_conversation_resolution` | `true` | No se puede fusionar con comentarios de revisión sin resolver. |
| Force push y borrado | `false` | Protege el historial, que gitleaks escanea completo y que sirve de evidencia. |
| `restrictions` | `null` | La API solo permite restringir quién empuja en repos de una organización. Este repo es personal. |
| **`strict`** | **`true`** | Bajo la protección se fusionan 4 PR: #10, #11, #12 y #13. #2 a #8 y #14 entran antes de activarla, así que `strict` no les aplica. Con `strict` basta con actualizar cada PR justo antes de fusionarlo: 4 corridas de unos 7,5 min (`46691199140` tardó 7 min 33 s hasta `gate-final`), cerca de 30 min en total. A cambio, `main` nunca recibe una combinación que no corrió junta en CI. |

## 6. Por qué `publicar-plataformas` no es un gate, y cómo se controla su runner

- **Depende de la Mac, no de la seguridad del cambio.** Corre en el runner self-hosted `mac-pablo-devsecops` (etiqueta `devsecops-local`, online) contra Dependency-Track (127.0.0.1:8081) y DefectDojo (8083) locales. Si la Mac está apagada, el job queda en cola. Como check requerido, bloquearía merges por disponibilidad aunque los 23 gates ya hayan decidido.
- **No decide nada nuevo.** Publica el mismo SBOM y los mismos reportes que ya evaluaron Grype, Trivy y los demás gates. Dependency-Track hace monitoreo continuo y responde "¿qué de lo desplegado está afectado hoy?", no "¿este cambio agrega riesgo?" (clase 4: escaneo puntual frente a monitoreo continuo). DefectDojo centraliza y deduplica.
- **Evidencia real.** Falló en todas las corridas de los PR #2 a #14, también en `46691199140`, con `bash: scripts/publicar.sh: No such file or directory` (exit 127). Hace checkout de `main`, donde el script no existe hasta que se fusione #2, y los secretos `DT_URL`, `DT_API_KEY`, `DD_URL` y `DD_API_KEY` todavía no se crearon (`gh secret list` vacío). Aun así, `gate-final` del #9 terminó en `success`: su falla no contamina la decisión. Por eso la corrida completa aparece como `failure` en la lista de Actions, aunque los checks requeridos estén en verde. Mientras tanto, la evidencia de DT y DefectDojo se obtiene a mano (`remediacion.md`, sección 7).

**Controles del runner self-hosted.** Con él se pierde el guardrail de "runner efímero" de la clase 5.

| # | Riesgo | Control real | Estado |
|---|---|---|---|
| 1 | Un fork abre un PR y corre código en la Mac | Aprobación obligatoria de workflows para todo contribuidor externo: `gh api repos/PabloP150/nodegoat-devsecops/actions/permissions/fork-pr-contributor-approval` → `{"approval_policy":"all_external_contributors"}` | Vigente |
| 2 | Un colaborador (o una cuenta comprometida) cambia `devsecops.yml` en su PR | En un `pull_request`, GitHub ejecuta el `devsecops.yml` **del PR**. Quien lo abra puede quitar el `if` o cambiar los pasos y correr código en la Mac (`runs-on: devsecops-local`) con `DT_API_KEY` y `DD_API_KEY`. `ref: main` protege los scripts, no la definición del job. Es T-CI-02. Plan (`fix/ci-runner`, 2027-03-01): mover el job a un `environment` con revisor obligatorio, o que solo corra en push a `main`. | **Abierto** (T-CI-02) |
| 3 | Un paso del job lee archivos personales | El runner corre con el usuario personal de macOS: el log muestra `~/actions-runner-nodegoat` y que copia `~/.gitconfig`. Plan: un usuario de macOS dedicado, sin acceso al `$HOME` personal. | Abierto |
| 4 | — | El `if` que excluye los forks (`head.repo.full_name == github.repository`) y a Dependabot **evita corridas inútiles, no es un control de seguridad**: el PR puede editarlo. | — |
| 5 | Artefactos y secretos | Solo consume artefactos como datos. Los secretos están solo en el `env` de ese paso. El runner es exclusivo del repo y se apaga después de la defensa. | Vigente |

## 7. Permisos mínimos del token

| Alcance | Permisos | Motivo |
|---|---|---|
| Workflow (global) | `contents: read` | Requisito del enunciado y de la clase 5 ("solo lectura por defecto") |
| `secretos`, `sast`, `sca`, `iac` | `contents: read` + `security-events: write` | Solo para `github/codeql-action/upload-sarif` |
| `pruebas`, `build`, `dast`, `publicacion`, `publicar-plataformas`, `gate-final` | Heredan `contents: read` | No escriben nada en GitHub |
| Ajustes del repo | Workflow permissions = `read`; `can_approve_pull_request_reviews: false`; aprobación de workflows de forks = `all_external_contributors` | Verificado con `gh api .../actions/permissions/workflow` y `.../actions/permissions/fork-pr-contributor-approval` |

Otras medidas en el YAML:
- `persist-credentials: false` en todos los `actions/checkout`, para que el token no quede en `.git/config`.
- `allow_issue_writing: false` en ZAP, así que no hace falta `issues: write`.
- `upload-sarif` se salta cuando el actor es `dependabot[bot]`, cuyo token es de solo lectura.
- No se usa `pull_request_target`.
- `SESSION_SECRET` y las credenciales del usuario de ZAP se generan en cada corrida con `openssl rand` y se ocultan con `::add-mask::`. No hay credenciales fijas en el repo.
- Los reportes DAST se suben solo si `scripts/redactar_zap.sh` terminó bien.
- Los secretos `DT_URL`, `DT_API_KEY`, `DD_URL` y `DD_API_KEY` están solo en el paso de publicación.
- No se despliega en la nube, así que OIDC no aplica.

## 8. Fijación por SHA y por digest

Las acciones de terceros están fijadas por el SHA de 40 caracteres, con el tag como comentario:

| Acción | SHA | Versión |
|---|---|---|
| `actions/checkout` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | v7.0.1 |
| `github/codeql-action/upload-sarif` | `1bd86f2fdb4b86187fa4059f16f31a3202acc9ea` | v4.39.4 |
| `actions/upload-artifact` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | v7.0.2 |
| `actions/download-artifact` | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | v8.0.2 |
| `zaproxy/action-baseline` | `de8ad967d3548d44ef623df22cf95c3b0baf8b25` | v0.15.0 |

Las 10 imágenes de herramientas se fijan por versión y digest (bloque `env:` de `devsecops.yml`):

```
IMG_GITLEAKS: zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
IMG_SEMGREP:  semgrep/semgrep:1.187.0@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062
IMG_NODE:     node:24.23.0-alpine3.24@sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c
IMG_SYFT:     anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
IMG_GRYPE:    anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c
IMG_TRIVY:    aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
IMG_CHECKOV:  bridgecrew/checkov:3.4.12@sha256:a1953c4c33200d97bc71f740048cae5a5afa8a38fdd8f8fb82842e1e3071e3fb
IMG_KICS:     checkmarx/kics:v2.2.1@sha256:49ccc54b6ae7f5d5fc95e96f8f95c18c57f3bba047ab611a03d80792bdff6757
IMG_HADOLINT: hadolint/hadolint:v2.14.0@sha256:27086352fd5e1907ea2b934eb1023f217c5ae087992eb59fde121dce9c9ff21e
IMG_ZAP:      ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
```

- **Imágenes de despliegue.** La base de `infra/Dockerfile` (`node:24.23.0-alpine3.24@sha256:da569d43…`) y `mongo:8.0@sha256:479e85ce…` (MongoDB 8.0.38) en `infra/docker-compose.yml` (desde el #8; antes `mongo:4.4.29`) también van por digest.
- **Por qué.** En marzo de 2025 se comprometió `tj-actions/changed-files` (CVE-2025-30066): los atacantes movieron los tags a un commit malicioso. Quien tenía la acción fijada por SHA no se vio afectado (clase 5, guardrail 2 del pipeline).
- **Cómo se impide la regresión.**
  - Código: la regla propia `gha-accion-sin-sha` (ERROR, gate 3) marca cualquier `uses:` que no apunte a un SHA de 40 caracteres. Bajó de 6 a 0 con el PR #3.
  - Plataforma, **por activar**: hoy `gh api repos/PabloP150/nodegoat-devsecops/actions/permissions` devuelve `allowed_actions: all` y `sha_pinning_required: false`. Hay que activar "Require actions to be pinned to a full-length commit SHA" y limitar las acciones a las de GitHub más `zaproxy/*`:
    - `gh api -X PUT repos/PabloP150/nodegoat-devsecops/actions/permissions -F enabled=true -f allowed_actions=selected -F sha_pinning_required=true`
    - `gh api -X PUT repos/PabloP150/nodegoat-devsecops/actions/permissions/selected-actions -F github_owned_allowed=true -f 'patterns_allowed[]=zaproxy/*'`

    Así la regla de Semgrep deja de ser el único control.
- **Actualización.** `.github/dependabot.yml` está en el PR #14: github-actions (actualiza el SHA y conserva el comentario de versión), npm y docker (`/infra`), con frecuencia semanal. Las alertas y los security updates de Dependabot hay que activarlos aparte:
  - `gh api -X PUT repos/PabloP150/nodegoat-devsecops/vulnerability-alerts`
  - `gh api -X PUT repos/PabloP150/nodegoat-devsecops/automated-security-fixes`

  Limitación: Dependabot no actualiza las imágenes `IMG_*` del bloque `env:`, así que se revisan a mano cada mes.

## 9. Break-glass (EXC-BG)

**Cuándo se usa:**
- (a) El revisor no responde en 1 h el día de la entrega y **todos los checks requeridos están en verde**. Lo único que se omite es la revisión.
- (b) Un gate falla por una deriva que el cambio no causó (un CVE nuevo en la base de datos o una regla nueva del registro de Semgrep), y el PR no introduce el hallazgo. Es el único caso que permite fusionar con un check en rojo.

**Nunca se usa para:**
- un secreto o un KEV que introduce el propio PR;
- modificar o quitar un gate del YAML;
- fusionar con checks en rojo por el caso (a).

| Paso | Caso (a): solo se omite la revisión | Caso (b): check en rojo por deriva |
|---|---|---|
| 1 | Abrir el issue `EXC-BG-AAAAMMDD` con la causa, el enlace a la corrida, quién autoriza y **la salida de `gh pr checks <n> -R PabloP150/nodegoat-devsecops`** con los 8 checks requeridos en `pass`. | Abrir el issue `EXC-BG-AAAAMMDD` con la causa, el check en rojo, el enlace a la corrida, la evidencia de que el hallazgo no viene del PR y quién autoriza. |
| 2 | `gh api -X PATCH repos/PabloP150/nodegoat-devsecops/branches/main/protection/required_pull_request_reviews -F required_approving_review_count=0 -F require_code_owner_reviews=false`. `enforce_admins` sigue activo, así que los checks siguen siendo obligatorios. | `gh api -X DELETE repos/PabloP150/nodegoat-devsecops/branches/main/protection/enforce_admins` |
| 3 | Fusionar con normalidad. | Fusionar como admin. |
| 4 | Restaurar con el mismo `PATCH` y los valores `1` y `true`, y verificar con `gh api .../protection/required_pull_request_reviews`. | `gh api -X POST repos/PabloP150/nodegoat-devsecops/branches/main/protection/enforce_admins`, y verificar con `gh api repos/PabloP150/nodegoat-devsecops/branches/main/protection/enforce_admins --jq .enabled` → `true`. |
| 5 | Registrar el uso en `security/excepciones.md` (sección "Usos de break-glass"). Sirk02 revisa el PR después de fusionado. | Registrar el uso en `security/excepciones.md`. En menos de 24 h, abrir el PR de corrección o registrar la excepción formal. |

## 10. Adopción por etapas

Así se aplica la regla de la clase 5 "endurecer por etapas". Los gates bloquean con exit ≠ 0 desde el primer día. Lo que llega después es su **obligatoriedad** (checks requeridos), y llega cuando la línea base ya está en cero. Además, las reglas de ZAP pasan de WARN a FAIL PR por PR.

| Etapa | PR | Qué cambia | Resultado por regla (medido) |
|---|---|---|---|
| 0 | #1 (issue) | Registro y aprobación de las excepciones iniciales | — |
| 1 | #2 `ci/devsecops` (`f955a5a`) | Pipeline con 21 gates, todavía **sin protección de rama** | Corrida `46676164505`: `secretos` y `pruebas` en verde. `sast` en rojo (23 ERROR / 7 WARNING). `sca` en rojo (Grype 14C/58H/23M/10L + 1 por VEX). `build`, `iac` y `dast` saltados; `gate-final` en rojo. **Se fusiona así, antes de activar la protección**: con la protección activa, el PR que trae los gates no podría entrar. |
| 2 | #3 a #6 | `fix/ci`, `fix/secretos`, `fix/inyeccion` y `fix/web` | Semgrep ERROR 23 → 0, medido en #9 (`46691199140`). Cada PR por separado sigue con `sast` en rojo por los ERROR que corrigen los otros, y con `sca` en rojo. |
| 3 | #7 | `fix/sca` | Grype 106 → 0 (1 en `ignoredMatches` por VEX). En el #7, `sca` está en verde y `sast` en rojo. |
| 4 | #8 | `fix/iac`, que además agrega el gate 17 (Grype de imagen) | En #9, `iac` en verde: KICS sin MEDIUM, Checkov y Trivy en 0, Grype de imagen sin High/Critical con corrección (zlib 1.4-r0) y Mongo 4.4.29 → 8.0.38. En el #8 (corrida `46691194687`), `iac`, `build` y `dast` quedan saltados porque `sast` y `sca` fallan. |
| 5 | #14 `chore/guardrails` + protección | CODEOWNERS, Dependabot y pre-commit. Después, protección de `main` (sección 5, plan A o B). | A partir de aquí, ningún PR entra en rojo |
| 6 | #10 `fix/cabeceras` y #11 `fix/librerias-js` | helmet y cookie de sesión. jQuery 3.7.1 y Bootstrap 3.4.1 vendorizados. | En #9: 10038, 10020, 10021, 10037, 10063, 10054 y 10028 pasan de WARN a FAIL (`rules.tsv`: de 2 a 9 FAIL). jQuery 3.7.1 corrige CVE-2020-11023 (KEV); 10003 queda solo en Bootstrap 3.4.1 (EXC-DAST-03) |
| 7 | #12 `feat/dast-autenticado` | ZAP AF autenticado en el pipeline (gate 21, punto extra) | En #9: 42 URL con sesión y ninguna alerta Medium o más después de los filtros |
| 8 | #13 `fix/control-acceso` | T-IDOR-01 y T-ACL-01 | En #9: +4 regresiones (`60-control-acceso.sh`) |
| — | #9 (no se fusiona) | Ensayo de integración, cabeza `e1f1449` (incluye #14) | `46691199140`: los 23 gates en verde, 34/34 regresiones, baseline con 0 FAIL, AF sin alertas Medium o más y 15 excepciones (tope 16). Solo `publicar-plataformas` en rojo (sección 6). |

Mientras duran las etapas 1 a 5 (#2 a #8 y #14), los merges son secuenciales y no exigen aprobación. Es una ventana corta, del mismo día, y cada PR muestra su regla bajando de N a 0. El riesgo de esa ventana se acepta y queda documentado aquí.

## 11. Brechas conocidas de esta política

1. **El login fallido del AF no hace fallar el plan.** En `.zap/plan.yaml` (`e1f1449`), el `requestor` exige `responseCode: 200` en `/dashboard`. Pero si no lo obtiene, `RequestorJob.java` (zap-extensions) solo emite `progress.warn(...codemismatch...)` (verificado en el código fuente), y `ExitStatusJob` convierte los *warnings* en `warnExitValue: 0`. Por eso el nombre del paso ("fail closed si no hay login") y el comentario de `plan.yaml:71` prometen más de lo que hace. El test del spider (15 URL o más) tampoco garantiza la sesión: el baseline sin sesión de `46691199140` recorrió 71 URL, porque `/tutorial` es público. Corrección: agregar al `requestor` un test `stats` con `statistic: stats.auth.success`, `site: http://web:4000`, `operator: ">="`, `value: 1` y `onFail: error`. Es el mismo patrón que usan los planes de integración de `zaproxy/zaproxy`. Además, la cabecera de `plan.yaml` documenta `--network host` con URL `http://web:4000`, que con red host no resuelve: debe decir `--network nodegoat_web`, como el paso del YAML.
2. **La imagen de Mongo no tiene gate CVSS**, solo el KEV del gate 16. El #8 cambió `mongo:4.4.29` (EOL; 104 Critical y 399 High con corrección según el cuerpo del #8) por `mongo:8.0.38` por digest, pero `grype-mongo.json` de `46691199140` aún reporta 3 High con corrección, todos en js-yaml 3.13.1 (`/opt/js-yaml`). Propuesta: repetir el gate 17 con `registry:$MONGO_IMG`; como hoy fallaría, va con EXC-IAC-02 (`excepciones.md`, sección 4) o se espera una imagen corregida. La app ya tiene dos escáneres (gates 15 y 17), pero ninguno bloquea lo que no tiene versión de corrección: `grype-imagen.json` trae 10 High por CPE de NVD sobre `libssl3`/`libcrypto3` 3.5.9-r2 (`fix.state: unknown`) que hay que revisar a mano.
3. **Reglas de ZAP que ya pasan pero siguen en WARN.**
   - 10017 da `PASS` en `46691199140` y sigue en WARN: hay que pasarla a FAIL.
   - **90022 no se pasa a FAIL todavía.** Da `PASS` solo porque el #5 cambió el campo a `type=number min=0 max=99` (`allocations.html:21`) y el spider ya no envía `threshold=ZAP`. El servidor sigue respondiendo 500 con el error dentro de la plantilla cuando el umbral no es numérico: `allocations-dao.js:65` → `next(err)` → `error.js`, que hace `res.status(500)` y muestra `{{error}}`. De hecho, la regresión `10-inyeccion.sh` busca ese texto en la página 500. Es T-ERR-01. Primero hay que corregir `error.js`, para que responda 400 con un mensaje genérico y no muestre `err`.
   - Comentarios desactualizados en `.zap/rules.tsv`: la línea 10 cita un PR que no existe (`fix/nosqli`); la 11 todavía habla de jQuery 1.10.2 y Bootstrap 3.0.0; la 13 dice "3 plantillas" (punto 6).
4. **Filtro de 10055 demasiado amplio.** El `alertFilter` de `plan.yaml:52-53` no tiene `url` ni `evidence`, así que baja a Low cualquier variante de 10055, no solo la que justifica EXC-DAST-02 (`excepciones.md`, sección 5).
5. **La aprobación se verifica como texto.** `verificar_excepciones.sh` comprueba que exista `Aprobó:`, no que la aprobación haya ocurrido. Al 1-dic, el issue #1 tiene 0 comentarios: Sirk02 debe dejar "Aprobado" antes de la entrega.
6. **CSRF invisible para ZAP.** `csurf` está comentado en `server.js`. Hay 6 formularios POST:
   - login, signup, profile y contributions envían un `_csrf` vacío, y ZAP lo toma como token;
   - memos y benefits no tienen token, y 10202 tampoco los marcó: el baseline no llega a esas páginas sin sesión, y el AF de `46691199140` llegó a `/memos` sin alertar. Desde el #13, `/benefits` responde 403 al usuario de la corrida.

   10202 da `PASS`, que es un falso negativo. T-CSRF-01 solo lo cubren EXC-DAST-04, `SameSite=Lax` (#10) y el caso WSTG-SESS-05 del pentest.
7. **Semgrep sin `--baseline-commit`.** Si el registro agrega una regla ERROR nueva que marca código viejo, bloquea PR ajenos a ese código. Es el caso (b) de EXC-BG.
8. **El verificador no controla el máximo de 120 días.** `verificar_excepciones.sh` solo compara `vence < HOY`, así que una excepción con `Vence: 2099-12-31` pasa el gate 18. Corrección en `revisar()`:
   ```bash
   MAX=$(date -u -d '+120 days' +%F 2>/dev/null || date -u -v+120d +%F)
   # ...
   elif [[ "$vence" > "$MAX" ]]; then
     err "$archivo" "$num" "$etiqueta vence a mas de 120 dias ($vence)"
   ```
   Además, el comentario de `MAXIMO=16` dice "13 al cierre", pero esa cifra son IDs; las entradas son 15.
9. **Las regresiones no comprueban un total mínimo.** La cabeza `f955a5a` ya agrega `: "${ZAP_AUTH_USER:?}"`, así que sin credenciales el script falla. Pero los archivos de `regresiones.d/` se protegen con `if [ -s "$J/c" ]`, y nada comprueba cuántas pruebas corrieron. Hay que agregar `[ "$total" -ge 34 ] || { echo "::error::Solo corrieron $total regresiones"; exit 1; }` antes del `exit $fallas` y actualizar el número en cada PR que sume pruebas. El comentario de `regresiones_dast.sh:24` dice `T-S01` en lugar del ID canónico T-AUT-02.
10. **`gha-gate-silenciado` no detecta todas las formas de silenciar un gate.** Corrección: cambiar la regex por `\|\|\s*(true\b|:(\s|$)|exit\s+0\b|echo\b)`, agregar patrones para `set +e` y para `continue-on-error: $X` con cualquier valor que no sea `false`, y sumar casos `ruleid:` en `gha-gate-silenciado.test.yml`.
11. **Dependency-Track y DefectDojo sin evidencia en CI.** `publicar-plataformas` falló en todas las corridas (sección 6): faltan el merge de #2 y los 4 secretos, aunque el runner ya está online. El plan de respaldo es correr `scripts/publicar.sh` a mano contra las instancias locales (`remediacion.md`, sección 7). La política de DT está por configurar (sección 2).

## 12. Métricas (clase 5)

| Métrica | Valor al 1-dic-2026 (corte `e1f1449`) | Cómo se mide |
|---|---|---|
| Gates en la integración | 23, todos en verde en `46691199140` (21 en #2) | `gh pr checks 9 -R PabloP150/nodegoat-devsecops` |
| PR bloqueados por `gate-final` | 12 de 13: #2 a #8 y #10 a #14 en rojo, #9 en verde. Es lo esperado en la adopción por etapas: cada PR por separado arrastra los hallazgos que corrigen los demás. | `gh pr checks <n> -R PabloP150/nodegoat-devsecops` |
| Línea base → hoy, en lo que bloquea | Semgrep ERROR 23 → 0 · Grype 106 → 0 (1 por VEX) · KICS MEDIUM 9 → 0 · Checkov 3 → 0 · ZAP High 1 → 0 · Trivy imagen 14C/76H → 0 con corrección · Grype imagen app 1C (zlib) → 0 · reglas ZAP en FAIL 2 → 9 · regresiones 9 → 34. Sin gate CVSS: Mongo 104C/399H → 3H | "Antes": corrida `46676164505` (#2) y medición local sobre upstream (`remediacion.md`, sección 7). "Hoy": artefactos `rep-*` de `46691199140` |
| Tasa de falsos positivos | Semgrep, línea base (`46676164505`): 6 de 30 (20 %). En ERROR, 3 de 23 (13 %): los 3 `detected-bcrypt-hash`, hashes bcrypt en comentarios de `db-reset.js` que no son una credencial utilizable (la clave de demo en claro ya es pública); 0 de 17 en reglas propias. En WARNING, 3 de 7: `express-cookie-session-no-httponly`, `-no-path` y `-no-domain` (`resultados/sast-top5.md`, H5 y sección 4). ZAP baseline: 2 reglas FP (10099 y 10110) y 1 falso negativo (10202). ZAP AF: 2 FP (40012 y 40014 con el ataque `;alert(1);`). | Triage de las fases 3 y 6 |
| Excepciones activas / vencidas | 15 entradas (13 IDs) / 0, con tope 16 | `bash scripts/verificar_excepciones.sh` (job `iac` de `46691199140`) |
| MTTR por severidad | Pendiente: ningún PR está fusionado | `gh pr list -R PabloP150/nodegoat-devsecops --state merged --json number,createdAt,mergedAt` |
| % de repos con gates | 1/1 (100 %), pero en `main` 0 hasta fusionar #2 | — |
