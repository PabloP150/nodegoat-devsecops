# Fase 3 · SAST: análisis de los 5 hallazgos más relevantes

**Herramienta.** Semgrep CE en el job `sast` (`.github/workflows/devsecops.yml`), con salida SARIF y JSON. `SEMGREP_CONFIGS` une 8 reglas propias versionadas en `.semgrep/reglas/` con `p/javascript`, `p/nodejs`, `p/expressjs` y `p/secrets`. Los rulesets del registro **no** están versionados: se descargan en cada corrida y su contenido puede cambiar. Hay dos pasadas: el reporte completo (131 reglas cargadas, 115 ejecutadas) y el gate `--severity ERROR --error` (72 cargadas, 68 ejecutadas). El SARIF se sube a GitHub code scanning (pestaña *Security*, categoría `sast-semgrep`; `Successfully uploaded results` en los logs de [B] y [C]).

## 1. Evidencia y criterio de selección

| Corte | Código | Evidencia | Reglas cargadas | ERROR | WARNING |
|---|---|---|---|---|---|
| **[A]** Antes, local | upstream `c5cb68a` · Semgrep 1.186.0 | `security/evidencia/antes/semgrep.json` (rama `docs/seguridad`, `3789148`) | 123 (registro) | 7 | 7 |
| **[B]** Antes, CI | PR #2 `f955a5a` (pipeline sobre upstream; checkout `458302c`) · run `46676164505` · 1.187.0 | **A versionar** en `security/evidencia/antes-ci/`: `semgrep.json`, `.sarif` y extracto del log `sast`. Hoy solo es el artefacto `rep-sast`, que expira el 2026-12-08 | 131 (123 + 8) | **23** | 7 |
| **[C]** Después, CI | PR #9 (ensayo de integración, *draft*): `e1f1449` = #2 + 11 PR (#3–#8, #10–#14); checkout `acf1b99` · run `46691199140` · 1.187.0 | `security/evidencia/despues/sast/semgrep.json` (`docs/seguridad`, `3789148`; idéntico al artefacto). Extracto del log: a versionar | 131 | **0** | 4 |

- **Gate:** [B] `Ran 68 rules on 86 files: 23 findings` → `exit code 1`. [C] `Ran 68 rules on 89 files: 0 findings` → `sast` en verde (el run termina en `failure` solo por `publicar-plataformas`).
- **Alcance:** el "después" es la rama `ci/prueba-integracion`. Al 2026-12-01 ningún PR está fusionado (`gh pr list --state merged` vacío): `main` sigue vulnerable hasta fusionarlos. `docs/seguridad` debe fusionarse antes de la entrega; mientras, se cita rama y commit.
- **Otras fuentes:** **[D]** log del job `dast` del run `46691199140` (extracto a versionar). **[E]** `security/evidencia/antes/zap-baseline.json` y `gitleaks.json` (`docs/seguridad`). Líneas de upstream, salvo "después" (`e1f1449`).

**Criterio:** (1) severidad del modelo de amenazas (`threat-model/amenazas.md`) y confianza; (2) exposición: H1–H3 son alcanzables por HTTP (`/signup` está abierto, `app/routes/index.js:37-38`), H4 afecta la firma de la sesión y H5 es un script fuera de la app; (3) variedad de reglas (taint del registro, taint propia con sanitizador, estructural propia, secretos); (4) al menos un FP.

**Por qué el XSS (T-XSS-01, Crítico 9) no entra.** `ng-swig-autoescape-off` es estructural y marca una opción global (`server.js:135-137`), no un flujo. Su cierre se prueba mejor en ejecución (6 regresiones XSS pasan [D]) y ya es el eje del top 5 DAST (40012/40014). Queda en la §4; su lugar lo ocupa H3 (Alto 6), la única regla taint propia con sanitizador.

## 2. Matriz de triage (formato de la clase)

Herramienta: Semgrep. Severidad y confianza de Semgrep: metadatos de [B]. Severidad asignada: escala de la clase, alineada con el riesgo del modelo de amenazas (entre paréntesis).

| # | Regla (ruleId) | CWE · OWASP 2025 | Sev. Semgrep → asignada | Conf. | Archivo:línea | Traza fuente → (sanitizador) → sumidero | Veredicto | Causa | Acción · [B] → [C] |
|---|---|---|---|---|---|---|---|---|---|
| H1 | `code-string-concat` (registro) + `ng-eval-entrada-usuario` (propia) | CWE-95 · A05 | ERROR → **Crítica** (T-INY-01, 9) | HIGH | `app/routes/contributions.js:32-34` | `req.body.preTax`/`afterTax`/`roth` → (ninguno) → `eval()` | VP | `eval()` sobre `req.body` sin conversión (el `parseInt` de upstream está comentado) | PR #5 · 6 → 0 |
| H2 | `ng-mongo-where` (propia) | CWE-943 · A05 | ERROR → **Crítica** (T-INY-02, 9) | HIGH | `app/data/allocations-dao.js:78` | `req.query.threshold` → (ninguno) → `$where` en `find()` | VP | `threshold` interpolado en `$where` | PR #5 · 1 → 0 |
| H3 | `ng-ssrf-url-usuario` (propia) | CWE-918 · A01 | ERROR → **Alta** (T-SSRF-01, 6) | HIGH | `app/routes/research.js:16` | `req.query.url + req.query.symbol` → (ninguno) → `needle.get()` | VP | Host tomado de `req.query.url` | PR #6 (código y regla) · 1 → 0 |
| H4 | `ng-secreto-en-config` (propia) | CWE-798 · A07; CWE-321 · A04 (`cryptoKey`) | ERROR → **Crítica** (T-SEC-01, 9) | MEDIUM | `config/env/all.js:8-9`, `config/env/development.js:6`, `config/env/test.js:6` | literal → `config/config.js:10` → `session({ secret })` | VP (4/4) | Literales en `config/env` versionados en un repo público | PR #4 · 4 → 0 |
| H5 | `detected-bcrypt-hash` (`p/secrets`) | CWE-798 · A07 | ERROR → no aplica | LOW | `artifacts/db-reset.js:19`, `:28`, `:36` | Sin flujo: comentarios que nada lee | **FP** | Detector léxico: no distingue comentario de código ni hash de credencial | PR #4 borra el código muerto · 3 → 0 |

## 3. Anatomía de cada hallazgo

### H1 · Inyección de código en el servidor (SSJS) con `eval()`

| Campo | Detalle |
|---|---|
| Reglas | `javascript.lang.security.audit.code-string-concat` (taint del registro; likelihood e impact MEDIUM) y `ng-eval-entrada-usuario` (taint propia) marcan las mismas 3 líneas: 6 hallazgos en [B]. |
| Traza | **Fuente:** `req.body.preTax`, `afterTax`, `roth` (`POST /contributions`, `index.js:52`). **Sanitizador:** ninguno; el `parseInt` está comentado (`contributions.js:36-41`). **Sumidero:** `eval(...)` en `:32`, `:33` y `:34`. |
| Veredicto | **VP.** Según el PR #5, `process.exit()` tumba el servicio y `res.end(require('fs').readFileSync('/etc/passwd'))` lee archivos del contenedor (ejecución de código arbitrario). Basta una sesión, que cualquiera crea en `/signup`. |
| Causa raíz | `eval()` sobre `req.body` sin conversión de tipo. |
| Remediación | PR #5 quita `eval`: `aEntero()` acepta solo `/^\d{1,2}$/` y convierte con `parseInt(v, 10)` (`aEntero` en `:32-35`, después); un valor inválido da `NaN` y lo rechaza la validación (`:41-49`, después). |
| Verificación | [C]: 3 → 0 en cada regla. Regresión "SSJS en /contributions no se ejecuta": **PASA** [D]. |

### H2 · Inyección NoSQL con `$where`

| Campo | Detalle |
|---|---|
| Regla | `ng-mongo-where` (estructural, propia): marca todo `$where` cuyo valor no sea una cadena constante. El registro no lo detecta (0 en [A]). |
| Traza | **Fuente:** `req.query.threshold` (`app/routes/allocations.js:19-21`) → `getByUserIdAndThreshold(...)` (`:23`). **Sanitizador:** ninguno; la validación 0–99 está comentada (`allocations-dao.js:63-76`). **Sumidero:** ``$where: `… this.stocks > '${threshold}'` `` (`:78`), que `find()` (`:86`) ejecuta como JavaScript en MongoDB. La regla no es taint: la fuente se confirmó leyendo el código. |
| Veredicto | **VP.** Según el PR #5, `1'; return 1 == '1` devuelve las asignaciones de todos los usuarios y `0';while(true){}'` cuelga la consulta (DoS). |
| Causa raíz | `threshold` interpolado en un `$where`, que MongoDB ejecuta como código. |
| Remediación | PR #5: sin `$where`; umbral validado con `/^\d{1,2}$/` y consulta `{ userId, stocks: { $gt: parseInt(threshold, 10) } }` (`allocations-dao.js:62-67`, después); el formulario usa `type="number" min="0" max="99"`. |
| Verificación | [C]: 1 → 0. Regresión "NoSQL $where en /allocations se rechaza": **PASA** [D]. |

### H3 · SSRF en `/research`

| Campo | Detalle |
|---|---|
| Regla | `ng-ssrf-url-usuario` (taint, propia); el registro no lo detecta (0 en [A]). **En [B] la regla no tenía sanitizador.** El PR #6 (`4abcae4`) agregó `pattern-sanitizers: encodeURIComponent(...)` y los casos de prueba 1 `ruleid` + 1 `ok` (`git diff f955a5a e1f1449 -- .semgrep/reglas/`). |
| Traza | **Fuente:** `req.query.url + req.query.symbol` (`research.js:15`). **Sanitizador:** ninguno. **Sumidero:** `needle.get(url, …)` (`:16`). Segundo sumidero: el cuerpo externo se reenvía como `text/html` (`:18-25`). |
| Veredicto | **VP.** El usuario elige el host: red interna, `127.0.0.1` o `169.254.169.254` (metadatos de la nube). |
| Causa raíz | El host de la petición saliente sale de `req.query.url`. |
| Remediación | PR #6: base fija `BASE_COTIZACIONES` (`research.js:7`, después), lista blanca `/^[A-Za-z0-9.^-]{1,10}$/` (`:20`), `encodeURIComponent` (`:23`), timeout de 5 s (`:25`) y respuesta `text/plain` (`:29`). |
| Validez del sanitizador | El valor codificado es solo un segmento detrás de la base fija `BASE_COTIZACIONES`: `encodeURIComponent` codifica `/`, `:`, `?`, `#` y `@`, así que no puede cambiar el esquema ni el host. |
| Verificación | [C]: 1 → 0, **pero depende del cambio de regla**: con la regla de [B], el `research.js` corregido sigue marcando `research.js:25` (ERROR, Semgrep 1.187.0). Lo que confirma el cierre sin depender de la regla son las regresiones "SSRF: /research ignora url=" y "SSRF: simbolo invalido … se rechaza" (400): **PASAN** [D]. |

### H4 · Secretos escritos en la configuración

| Campo | Detalle |
|---|---|
| Regla | `ng-secreto-en-config` (estructural + `metavariable-regex`, propia; confianza MEDIUM): clave con `secret`, `apikey`, `cryptokey`, `token`, etc. y un literal de 8 o más caracteres. |
| Traza | **Fuente:** literales en `config/env/all.js:8` (`cookieSecret`) y `:9` (`cryptoKey`), y `zapApiKey` en `config/env/development.js:6` y `config/env/test.js:6`. Pasan por `config/config.js:10` y `server.js:17`. **Sumidero:** `session({ secret: cookieSecret })` (`server.js:82`), que firma la cookie. Además, `config/config.js:12-13` imprimía la configuración completa en los logs (CWE-532 · A09:2025). |
| Veredicto | **VP en los 4, con impacto distinto.** `cookieSecret` es el crítico: con el repo público, cualquiera firma cookies de sesión. `cryptoKey` solo lo usa código comentado (`profile-dao.js:15-40`): impacto latente. `zapApiKey` es de un ZAP de laboratorio inexistente (192.168.56.20); gitleaks la halló en el historial (`generic-api-key`, [E]). |
| Causa raíz | Secretos como literales en `config/env/*.js`, versionados en un repo público. |
| Remediación | PR #4: `cookieSecret` y `cryptoKey` vienen de `SESSION_SECRET` y `CRYPTO_KEY` (`all.js:10-11`, después) y en producción la app no arranca sin secreto (`server.js:21-28`, después). `config.js` redacta los secretos y se borra la `zapApiKey`. La del historial: **EXC-SEC-03 (issue #1, aprobación pendiente)**. El `cookieSecret` antiguo sigue en el historial, pero ya no firma nada. |
| Verificación | [C]: 4 → 0. |

### H5 · `detected-bcrypt-hash` en hashes comentados (falso positivo)

| Campo | Detalle |
|---|---|
| Regla | `generic.secrets.security.detected-bcrypt-hash` (`p/secrets`): regex léxica, sin contexto. Confianza LOW, likelihood LOW, impact HIGH; al ser ERROR, bloqueaba el gate. Igual en [A] y [B]. |
| Traza | Sin flujo. Cada coincidencia es un comentario `//"password" : "$2a$10$…", // Admin_123` en `USERS_TO_INSERT`; la semilla usa el `password` en claro de la línea anterior. |
| Veredicto | **FP.** Es un hash bcrypt, pero la debilidad que reporta (CWE-798, credencial embebida utilizable) no existe: (1) es un comentario, no código; (2) un hash bcrypt no sirve para autenticarse; (3) la clave en claro ya está al lado, así que no revela nada. `htpasswd -vb` confirma `Admin_123`, `User1_123` y `User2_123`; una clave errónea falla. |
| Causa raíz del FP | Detector léxico: no distingue un comentario de código ni un hash de una credencial. |
| Acción | PR #4 borra los 3 comentarios (código muerto) en vez de suprimirlos con `nosemgrep`, para no dejar una supresión que oculte un hash real. Sin excepción. [C]: 3 → 0. |
| Falso negativo cercano | La semilla y `user-dao.js:25` guardan la contraseña en claro y `:61` la compara con `===` (CWE-256). Ninguna regla lo detectó (T-AUT-03, pendiente). |

FP de respaldo, sin ambigüedad: `express-cookie-session-no-httponly` (§4).

## 4. Resumen antes → después por regla

| Regla | Origen | Sev. | [A] | [B] | [C] | Veredicto en la línea base | PR |
|---|---|---|---|---|---|---|---|
| `gha-accion-sin-sha` | propia | ERROR | — | 6 | 0 | VP: acciones por tag en `e2e-test.yml` (4) y `lint.yml` (2), CWE-829 | #3 |
| `ng-secreto-en-config` | propia | ERROR | — | 4 | 0 | VP (H4) | #4 |
| `detected-bcrypt-hash` | registro | ERROR | 3 | 3 | 0 | **FP** (H5) | #4 |
| `detected-private-key` | registro | ERROR | 1 | 0 (\*) | 0 | VP: llave TLS de demo (`artifacts/cert/server.key`); historial: EXC-SEC-01 | #4 |
| `code-string-concat` | registro | ERROR | 3 | 3 | 0 | VP (H1) | #5 |
| `ng-eval-entrada-usuario` | propia | ERROR | — | 3 | 0 | VP (H1) | #5 |
| `ng-mongo-where` | propia | ERROR | — | 1 | 0 | VP (H2) | #5 |
| `ng-open-redirect` | propia | ERROR | — | 1 | 0 | VP: `res.redirect(req.query.url)` (`index.js:72`); ZAP 10028 [E] → `PASS` [D] | #6 |
| `ng-ssrf-url-usuario` | propia | ERROR | — | 1 | 0 | VP (H3); el 1 → 0 también se debe al sanitizador nuevo | #6 |
| `ng-swig-autoescape-off` | propia | ERROR | — | 1 | 0 | VP: `autoescape: false` (`server.js:137`, ancla en `:135`), CWE-79; 6 regresiones XSS pasan [D] | #6 |
| `gha-gate-silenciado` | propia | ERROR | — | 0 | 0 | Sin hallazgos | — |
| **Total ERROR** | | | **7** | **23** | **0** | | |
| `express-open-redirect` | registro | WARNING | 1 | 1 | 0 | VP (igual que `ng-open-redirect`) | #6 |
| `express-cookie-session-default-name` | registro | WARNING | 1 | 1 | 0 | VP: `connect.sid` delata Express | #10 |
| `…-no-httponly` | registro | WARNING | 1 | 1 | 0 | **FP**: express-session 1.15.6 pone `httpOnly = true` (`cookie.js:28`); ZAP no levantó 10010 [E] | #10 |
| `…-no-expires` | registro | WARNING | 1 | 1 | 1 | VP antes; FP después (`maxAge` emite `Expires`) | #10 |
| `…-no-path` | registro | WARNING | 1 | 1 | 1 | FP: `path = '/'` por defecto (`cookie.js:26`) | — |
| `…-no-domain` | registro | WARNING | 1 | 1 | 1 | FP: sin `Domain` es host-only (RFC 6265 §5.3) | — |
| `…-no-secure` | registro | WARNING | 1 | 1 | 1 | VP condicional: se cierra con TLS y `COOKIE_SECURE=true` (`server.js:134`, después) | #10 (parcial) |
| **Total WARNING** | | | **7** | **7** | **4** | | |

- **(\*) Punto ciego de configuración, todavía vigente.** `.semgrepignore` hace `:include .gitignore`, y el PR #2 agregó `*.key`, `*.pem` y `.env.*` (`.env` ya estaba). [B] no escaneó `server.key` aunque estaba versionado, y [C] sigue sin ver esos patrones. Lo compensa gitleaks, que no usa `.gitignore` y revisa cada commit del PR (en `push`, todo el historial); en la línea base detectó la llave (`private-key`, `c5f265d`, [E]). Alternativa: reemplazar el `:include` por una lista explícita.
- **Las 4 WARNING de [C] no bloquean.** La cookie real (`30-cabeceras.sh`, [D]) es `sessionId=[redactado]; Path=/; Expires=…; HttpOnly; SameSite=Lax`: `-no-path`, `-no-expires` y `-no-domain` son FP porque las reglas buscan claves literales en el código. Propuesta: registrarlas en el issue #1, que no tiene excepciones SAST.
- **Tasa de FP y límites.** Top 5: 1/5. [B]: 6/30 (20 %); ERROR: 3/23 (13 %), con 0/17 en reglas propias y 3/6 en el registro. SAST no vio el IDOR de `/allocations/:userId`, la falta de `isAdmin` en `/benefits` (PR #13), el ReDoS de `profile.js:59` (PR #5) ni las contraseñas en claro (T-AUT-03).

---

## Anexo A · Reglas SAST propias (punto extra)

| Regla | Lenguaje · modo | CWE | Casos `ruleid` / `ok` (`e1f1449`) | Hallazgos en [B] |
|---|---|---|---|---|
| `ng-eval-entrada-usuario` | JS · taint | CWE-95 | 2 / 3 | 3 |
| `ng-mongo-where` | JS · estructural | CWE-943 | 3 / 2 | 1 |
| `ng-ssrf-url-usuario` | JS · taint (sanitizador desde el PR #6) | CWE-918 | 2 / 3 | 1 |
| `ng-open-redirect` | JS · taint | CWE-601 | 2 / 2 | 1 |
| `ng-swig-autoescape-off` | JS · estructural | CWE-79 | 2 / 2 | 1 |
| `ng-secreto-en-config` | JS · estructural + `metavariable-regex` | CWE-798 | 3 / 3 | 4 |
| `gha-accion-sin-sha` | YAML (GitHub Actions) | CWE-829 | 2 / 2 | 6 |
| `gha-gate-silenciado` | YAML (`continue-on-error`, `\|\| true`) | CWE-693 | 3 / 2 | 0 |
| **Total** | | | **19 / 19** | **17 de 23 ERROR** |

En [B] (`f955a5a`): `ng-ssrf-url-usuario` tenía 1 / 2 casos, el total era 18 / 18 y no había sanitizador. El PR #6 agregó 1 + 1 casos y el sanitizador.

- **Probadas en cada corrida:** el primer paso de `sast` es `semgrep --test .semgrep/reglas` (`8/8: ✓ All tests passed` en [B] y [C]).
- **Aportan 17 de los 23 ERROR de [B], todos VP.** Sin ellas, el gate habría visto 6 ERROR (3 de `eval` y 3 FP de bcrypt) y no bloquearía `$where`, SSRF, `autoescape`, `cookieSecret` ni las acciones sin SHA.
- **Local frente a CI:** pre-commit (PR #14, `--config .semgrep/reglas --severity ERROR --error`) e IDE usan el subconjunto de reglas propias (8); el CI agrega los 4 rulesets del registro. Por eso en local no aparecen `code-string-concat` ni `detected-bcrypt-hash`. Se eligió por velocidad y para trabajar sin conexión. La clase pide "la misma config que el CI": igualarla exige agregar los `p/*` al hook y a `semgrep.scan.configuration`, y requiere red.
- **Metadatos por depurar:** `ng-secreto-en-config` dice `A04:2025 (verificar categoria)`, pero el registro mapea CWE-798 a A07:2025. Quedan otros "(verificar)" en `ng-ssrf-url-usuario`, `gha-gate-silenciado` y el `asvs` de `ng-eval-entrada-usuario`.

## Anexo B · Extensión Semgrep en VS Code

**Pendiente antes de la entrega:** una captura por integrante en `security/evidencia/ide/`.

1. `git worktree add ../ng-ide ci/devsecops` (PR #2: código vulnerable + reglas) y `code ../ng-ide`.
2. Instalar la extensión **Semgrep** y, si la pide, la CLI (`brew install semgrep` o `pipx install semgrep`).
3. En `.vscode/settings.json` (local; no está versionado): `"semgrep.scan.configuration": [".semgrep/reglas"]` y `"semgrep.scan.onlyGitDirty": false`, porque por defecto solo analiza archivos modificados. Verificar los nombres en la versión instalada.
4. Ejecutar *Semgrep: Scan all files in a workspace*.
5. En `app/routes/contributions.js:32` aparece `ng-eval-entrada-usuario` (H1) subrayado y en el panel **Problemas**.

> **[CAPTURA PENDIENTE]** `![ng-eval-entrada-usuario en VS Code](../evidencia/ide/vscode-semgrep-<integrante>.png)`
