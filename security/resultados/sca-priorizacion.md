# Fase 4 · SCA y SBOM: priorización de dependencias

**Alcance.** Este documento cubre las dependencias npm de producción de NodeGoat upstream (`c5cb68a`) y su estado después de integrar 12 PR: el pipeline (#2) y los 11 PR #3–#8 y #10–#14 (`e1f1449`, run [46691199140](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140), PR #9). Cada cifra indica de qué archivo sale. EPSS y KEV se consultaron el 1-dic-2026.

**Estado de los entregables de la Fase 4 al 1-dic-2026**

| Entregable (enunciado) | Estado | Evidencia o acción |
|---|---|---|
| SBOM CycloneDX en cada build (Syft) | Cumplido | Jobs `sca` y `build` (§1) |
| Escaneo con umbral de bloqueo | Cumplido | Gates de Grype y KEV (§6) |
| Publicar en Dependency-Track con al menos una política, y la captura | **BLOQUEANTE: pendiente** | `publicar-plataformas` falla. Hay un plan B local que no necesita fusionar nada (anexo C) |
| Activar Dependabot o Renovate | **BLOQUEANTE: NO activo** | `dependabot.yml` solo está en #14, que no está fusionado, y las alertas están desactivadas (anexo C) |
| Priorizar con CVSS, EPSS, KEV y alcanzabilidad | Cumplido | §3 y §4 |
| Al menos un caso VEX | Cumplido; la aprobación está pendiente | §5 |

**Fuentes.** `antes/` es `security/evidencia/antes/`. `antes/`, `despues/` (una subcarpeta por artefacto: `sca/`, `iac/`, `dast/`…) y `security/sbom/` están en el commit local `3789148` de la rama `docs/seguridad`, sin subir; `e1f1449` solo tiene `security/vex/` (README, pendiente 8). Los archivos de EPSS, KEV y pruebas locales de abajo todavía no están en ese commit.

| Dato | Archivo |
|---|---|
| Línea base | `antes/grype.json` (Grype 0.122.1, DB del 2026-12-01 06:28 UTC) sobre `antes/sbom-antes.cdx.json` (Syft 1.57.2). Directa/transitiva: lockfile de `c5cb68a` |
| EPSS y KEV | `antes/epss-2026-12-01.json` (86 CVE, API de FIRST), `antes/epss-serie-30d.json` (los 78 CVE de la línea base, `scope=time-series`) y `antes/kev-2026.11.30.json` (1810 entradas: el mismo catálogo que usó `kev_gate.sh`). Grype trae el EPSS del 30-nov |
| Pruebas locales | `antes/grype-vex-CVE.json`, `grype-vex-GHSA.json`, `grype-jq.json`, `mod-grype.json`, `trivy-fs-con-dev.json`, `grype-imagen-antes.json` y `grype-mongo-4.4.29.json` |
| Después | Artefactos `rep-sca`, `rep-build` y `rep-iac` del run 46691199140 (vencen el 2026-12-08). Log de `sca` del #2 (run 46676164505) |

## 1. SBOM CycloneDX

- **App** (job `sca`): `npm ci --omit=dev --ignore-scripts` y luego `syft scan dir:/src --select-catalogers javascript --source-version "$GITHUB_SHA" -o cyclonedx-json@1.6=…`.
- **Imagen** (job `build`): `syft scan docker-archive:imagen/nodegoat.tar -o cyclonedx-json@1.6=…`. Es el único SBOM que incluye el binario `node@24.23.0`, que es donde aparecen los KEV del runtime (§4).
- **Por qué `@1.6`.** Syft 1.57 genera 1.7 por defecto. Se usa 1.6 porque es la versión estandarizada como ECMA-424, porque es la del ejemplo de la clase 4 y porque no está verificado que Dependency-Track 4.14 acepte 1.7. El comentario de `devsecops.yml:152` está desactualizado (pendiente de corregir): dice que Trivy 0.69 no decodifica 1.7, pero el pipeline usa Trivy 0.76.2 (`:38`) y Trivy no lee el SBOM, sino que escanea el `.tar`.

| SBOM | Spec | Componentes | Sin licencia o no SPDX |
|---|---|---|---|
| Antes, solo lockfile (`antes/sbom-antes.cdx.json`) | 1.7 | 422 (413 npm, 6 `pkg:github`, 3 `file`) | 356 (84 %): el lock v2 no trae `license` |
| Antes, en el CI del #2 (log de `sca`) | 1.6 | **414** | 34 (8 %) |
| Después, app (`rep-sca/sbom-app.cdx.json`) | 1.6 | **124** | 7 (5 %) |
| Después, imagen (`rep-build/sbom-imagen.cdx.json`) | 1.6 | 372 (134 npm, 19 apk, node, 217 `file`) | 0 npm |

Syft excluye las devDependencies. Trivy fs da 93 vulnerabilidades en producción (`antes/trivy-fs.json`) y 325 con `--include-dev-deps`.

## 2. Línea base: 106 matches, 91 hallazgos únicos

Grype dio **106 matches** (14 C, 59 H, 23 M y 10 L), con 81 IDs distintos en 41 paquetes@versión.

- **106 matches = 91 hallazgos únicos + 15 duplicados por ubicación.** Un hallazgo único es un par paquete@versión × vulnerabilidad. Todos los duplicados están bajo `forever`: brace-expansion ×8, minimatch ×4, minimist 0.0.8 ×2 e ini ×1.
- **90 de los únicos tienen corrección (13 C, 48 H, 20 M y 9 L)**; el que no tiene es swig. Son exactamente los 90 de la tabla del gate en el #2, así que «106 antes» y «90 en el #2» no se contradicen.
- **0 en KEV**, tanto en el cruce con el feed como en el campo `knownExploited` de Grype.
- `forever` 2.0.0, que solo usa `Procfile`, aporta **72 matches (68 %) y 57 únicos (63 %)**: 11 C y 44 H en matches, 10 C y 34 H en únicos. De esos 72, 70 llegan solo por esa vía. En Trivy fs son 8 de los 12 CRITICAL (`antes/trivy-fs.json`); esa es la cifra de T-SCA-01 en `amenazas.md`.

**Embudo de la clase 4:**
1. 106 matches crudos → 91 hallazgos únicos.
2. 27 en paquetes que carga el proceso web: express, body-parser, express-session, marked, mongodb y swig/lib.
3. 20 que no se descartan a nivel de función. Se excluyen path-to-regexp ×3, proxy-addr, semver, mongodb GHSA y swig. Entre los 20 quedan bson («posible») y 4 Low que solo se evaluaron a nivel de paquete.
4. 2 con plazo de 7 días: qs (por EPSS) y bson (por CVSS).
5. 0 en KEV.

## 3. Árbol de decisión (clase 4) y criterios

```
Hallazgo SCA → ¿Está en CISA KEV?
  sí → corregir de inmediato (mismo día; gates 4 y 16)
  no → ¿la función vulnerable es alcanzable?   ("posible" se trata como sí)
         no → sin corrección: VEX not_affected · con corrección: ciclo normal
         sí → ¿EPSS ≥ 0.10 o percentil ≥ 95 (máx. de 30 días), o CVSS ≥ 9.0?
                sí → 7 días
                no → ciclo normal
Ciclo normal = plazo por severidad de politica-de-bloqueo.md §4:
               Critical 7 d · High 30 d · Medium 90 d · Low según capacidad
Ajuste (clase 4): a igual plazo, va primero lo que corre en el proceso web expuesto.
```

- **El árbol solo acorta los plazos de la política; nunca los alarga.** La alcanzabilidad decide el orden dentro de un plazo y si cabe VEX cuando no hay corrección. El gate `--fail-on high --only-fixed` hace que todo High o Critical con corrección se corrija igual. Por eso minimist y uglify-js, que no son alcanzables pero tienen fix, se corrigen con `overrides` y no van a VEX.
- **CVSS: NVD › GHSA › CNA.** La clase toma el CVSS del NVD como base.
- **Umbral EPSS**: 0.10 o percentil 95, tomando el máximo de los 30 días anteriores (serie de FIRST del 1-nov al 1-dic). Lo cruzan 4 de los 78 CVE: y18n, decode-uri-component, qs y tar, todos en p96.8 o más. El siguiente, tar CVE-2021-32803, tiene 0.071 (p94.4), así que el corte cae en un hueco. Con el valor del día salen los mismos 4.
- **Sensibilidad.** Con el EPSS del 30-nov que trae Grype, qs queda en 0.066 (p94.6) y bajaría a 30 días. Según FIRST, qs estuvo en 0.10 o más del 1 al 24-nov, en 0.066 del 25 al 30 y en 0.200 el 1-dic. Por eso se usa el máximo de 30 días.
- **Pendiente:** llevar esta regla a `politica-de-bloqueo.md` §4.

## 4. Tabla de priorización (línea base)

D = directa, T = transitiva. EPSS = FIRST del 2026-12-01 (percentil). KEV = feed 2026.11.30. **Contexto**: *Web* = corre en el proceso `node server.js`, expuesto a Internet (TB1), con signup abierto y PII; *No cargado* = CLI, `Procfile` o `require` comentado.

| # | Componente (D/T, vía) | CVE · GHSA | CVSS | EPSS | KEV | Contexto | ¿Alcanzable? (evidencia) | VEX | Rama → plazo | Decisión · PR |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | qs 6.5.2 (T: express, body-parser) | CVE-2022-24999 · GHSA-hrpp-h998-j3pp (+2 Medium: CVE-2026-82417, CVE-2025-15284) | 7.5 | **0.200** (p97.5) | No | Web | **Sí**: Express parsea con qs toda query string; `req.query` en allocations.js:21, research.js:14-15 e index.js:72 | — | Alcanzable + EPSS → **7 d** | express 4.22.3 (qs 6.16.2) · #7 |
| 2 | bson 1.0.9 (T: mongodb) | CVE-2020-7610 · GHSA-v8w9-2789-6hhr (+1 Medium CVE-2019-2391) | **9.8** | 0.023 (p83.8) | No | Web | **Posible, se trata como Sí**: el driver serializa cada consulta y `bodyParser.json()` acepta objetos (vector `_bsontype`; sin PoC) | — | CVSS ≥ 9 → **7 d** | mongodb 3.7.4 (bson 1.1.6) · #7 |
| 3 | mongodb 2.2.36 (D) | GHSA-mh5c-679w-hh4r (DoS por un nombre de colección inválido) | — (High) | — | No | Web | **No**: los DAO usan nombres de colección literales (`app/data/*-dao.js`) | — | Ciclo normal (30 d); se corrige junto con la fila 2 | 3.7.4, que además hace falta porque 2.x no conecta con mongo ≥ 6 (código 352) · #7, #8 |
| 4 | marked 0.3.5 (D) | CVE-2022-21680, CVE-2022-21681, CVE-2017-16114 (ReDoS) + 3 Medium | 7.5 | 0.030 (p87.7) | No | Web | **Sí**: `marked(doc.memo)` (memos.html:31) con texto del usuario | — | 30 d; el primero de los High por exposición (T-DOS-01) | 4.3.0 · #7 |
| 5 | body-parser 1.18.3 (D y T) | CVE-2024-45590, CVE-2026-111181 (+1 Low CVE-2026-12590) | 7.5 | 0.010 (p62.4) | No | Web | Sí: `bodyParser.urlencoded()` (server.js:72) | — | 30 d | 1.20.9 · #7 |
| 6 | path-to-regexp 0.1.7 (T: express) | CVE-2024-45296, CVE-2024-52798, CVE-2026-4867 | 7.5 | 0.009 (p61.7) | No | Web | No: se necesitan 2 parámetros en un segmento, o 3 o más, y la única ruta con parámetro es `/allocations/:userId` | — | Ciclo normal (30 d) | Sube con express · #7 |
| 7 | proxy-addr 2.0.4 (T: express) | CVE-2026-90711 · GHSA-jqcg-44mw-7w3h | **9.1** (GHSA; el NVD no la puntúa; el CNA da el mismo vector) | 0.003 (**p18.9**) | No | Web | No: requiere `trust proxy`, que no está en server.js ni en app/ | — | Ciclo normal (Critical, 7 d), al final de la cola: el CVSS por sí solo ordena mal | Sube con express · #7 |
| 8 | express 4.16.4 (D) | CVE-2024-29041 (Medium), CVE-2024-43796 (Low) | 6.1 | 0.008 | No | Web | Sí: `res.redirect(req.query.url)` (index.js:72) | — | Medium → 90 d | 4.22.3 y el redirect se corrige en el código · #7, #6 |
| 9 | semver 5.6.0 (T: mongodb → require_optional) | CVE-2022-25883 · GHSA-c2qf-rxjj-qqgw | 7.5 | 0.028 (p86.7) | No | Web | No: require_optional solo pasa a semver los rangos fijos del `package.json` de mongodb-core | — | Ciclo normal (30 d) | Desaparece con mongodb 3.7.4 (no queda semver en el lock) · #7 |
| 10 | forever 2.0.0 (D) y sus transitivas: y18n, tar (18), decode-uri-component (3) y 14 paquetes más, entre ellos fsevents (*Malware in fsevents*) | **70 matches (55 únicos)**, p. ej. CVE-2020-7774, CVE-2022-38900, CVE-2021-32804 | hasta 9.8 (y18n, NVD) | **0.696** (p99.4) y18n; 0.227 decode-uri-component; 0.151 tar | No | No cargado: solo `Procfile`; el Dockerfile y el compose no lo usan | **No** | — | Ciclo normal (Critical, 7 d), que se cumple el mismo día porque quitarlo no cuesta nada | **Eliminar forever**, `Procfile` y `app.json` · #7 |
| 11 | minimist 0.0.10 (T: swig → optimist; también forever) | CVE-2021-44906 · GHSA-xvch-5gv4-984h; CVE-2020-7598 | 9.8 | 0.046 (p91.8) | No | No cargado (`bin/` de swig) | **No**: solo lo usa `bin/swig.js:5`; `lib/` no lo requiere (tarball) | No: tiene fix | Ciclo normal (Critical, 7 d) | `overrides.minimist: "0.2.4"` plano (el anidado rompe `npm ci`) · #7 |
| 12 | uglify-js 2.4.24 (T: swig) | CVE-2015-8858 · GHSA-c9f4-xj24-8jqx | 7.5 | 0.024 (p84.2) | No | No cargado | No: solo `bin/swig.js:10` | No: tiene fix | Ciclo normal (30 d) | `overrides` 2.8.29 · #7 |
| 13 | underscore 1.9.1 (D) | CVE-2021-23358, CVE-2026-27601 | 7.2 (NVD; el GHSA da 9.8) | 0.042 (p91.2) | No | Cargado, sin uso | No: `_` se importa y no se usa | — | Ciclo normal (30 d) | 1.13.8 · #7 |
| 14 | debug 2.2.0, ms, helmet-csp (T: helmet 2.3.0) | CVE-2017-20165 y 3 más | 7.5 | ≤ 0.028 (p86.8) | No | No cargado (helmet comentado) | No | — | Ciclo normal (30 d) | helmet 8.3.0, activado en #10 · #7, #10 |
| 15 | **swig 1.4.2** (D) | **GHSA-2rq5-699j-x7p6 · CVE-2023-25345** | 7.5 | 0.0105 (p65.2) | No | Web (`lib/`) | Se carga, pero el atacante **no controla** la plantilla (§5) | **not_affected** | **Sin fix** → VEX | VEX que vence el 2027-03-31 · #7, issue #1 |
| 16 | cookie, on-headers, send, serve-static (T: express, express-session) | CVE-2024-47764, CVE-2025-7339, CVE-2024-43799, CVE-2024-43800 | Low | ≤ 0.0074 | No | Web | Se cargan; como son Low, no se analizaron a nivel de función | — | Low → según capacidad | Suben con express 4.22.3 y express-session 1.19.0 · #7 |

Las 16 filas suman los 106 matches: 3+2+1+6+3+3+1+2+1+70+2+1+2+4+1+4.

**KEV del runtime.** No aparecen en el SBOM del lockfile: solo Grype los ve en las imágenes (`antes/grype-imagen-antes.json` y `antes/grype-mongo-4.4.29.json`).

| Componente | CVE | KEV (alta) | EPSS | ¿Alcanzable? | Decisión · PR |
|---|---|---|---|---|---|
| Binario node 12.22.12 | CVE-2023-44487 (HTTP/2 Rapid Reset) | Sí (2023-10-10) | 0.99999 | No: `http.createServer` es HTTP/1.1 | **Es KEV, así que se corrige igual**: `node:24.23.0-alpine3.24` por digest · #8 |
| Binario node 12.22.12 | CVE-2026-111497 (Brotli) | Sí (2026-10-27) | 0.99987 | No evaluado: es KEV | Igual que la fila anterior. Trivy no analiza el binario de Node · #8 |
| `mongo:4.4.29`, libbrotli1 1.0.7 | CVE-2026-111497 (*wont-fix*) | Sí | 0.99987 | No evaluado: es KEV | No hay parche del SO, así que se pasa a `mongo:8.0` por digest · #8 |
| `mongo:4.4.29`, servidor (el #2 fijó ese digest; el tag 4.4 apunta hoy a 4.4.30, parchada) | CVE-2025-14847 (MongoBleed) | Sí (2025-12-29) | 0.785 | **Sí**, por la red interna `datos` (`web` y `seed`) | Ningún escáner lo detecta: se verificó a mano contra el NVD (afecta a < 4.4.30) y se pasa a 8.0.38 · #8 |

## 5. Caso VEX: swig CVE-2023-25345

- **Por qué `not_affected`.** La falla es una lectura de archivos por *path traversal*, y para explotarla hay que controlar la plantilla o la ruta de `{% include %}`/`{% extends %}`. En NodeGoat, las 19 vistas usan el literal `{% extends "./layout.html" %}`, `res.render()` recibe nombres fijos y no hay `swig.render` ni `swig.compile` con datos del usuario. La justificación es `vulnerable_code_cannot_be_controlled_by_adversary`. No hay versión corregida (`not-fixed`), el paquete está abandonado, el fork también es vulnerable y migrar a nunjucks obliga a reescribir 19 plantillas. El VEX no cubre el XSS por `autoescape:false`, que se corrigió en #6.
- **GHSA frente a CVE.** Grype hace el match con el GHSA y Trivy con el CVE. Grype solo aplica el *statement* cuyo `name` coincide e ignora los `aliases`: con el CVE siguen saliendo 106 matches (`grype-vex-CVE.json`); con el GHSA salen 105 y swig pasa a `ignoredMatches` (`grype-vex-GHSA.json`). Por eso `security/vex/nodegoat-2026-001.openvex.json` tiene dos statements, uno por cada ID.
- **Dónde se aplica.** Grype usa `--vex` en el reporte y en el gate de la app (`devsecops.yml:162` y `:177`) y en el gate de imagen (`:311`). En `rep-sca/grype.json` queda `ignoredMatches: 1` (`not_affected`). El reporte `grype-imagen.json` (`:303`) se genera sin `--vex`. Trivy usa `--vex` en el gate de imagen (`:294-296`).
- **El efecto es documental.** Como swig no tiene corrección, `--only-fixed`, `--ignore-unfixed` y el filtro `fix.state=="fixed"` de `kev_gate.sh` ya lo dejan fuera de los gates. Las mediciones locales:
  - sobre el SBOM corregido, donde solo queda swig (`mod-grype.json`), `grype --fail-on high` sin `--only-fixed` da exit 2 sin el VEX y 0 con él; sobre la línea base da exit 2 en los dos casos;
  - `trivy fs` e `image` pasan de exit 1 a 0 con el VEX, pero se midieron sin `--ignore-unfixed`. En el gate, que sí usa esa opción, el VEX no cambia el exit (`excepciones.md`, fila 15).
- **Gobierno.** EXC-VEX-01 (y también EXC-DAST-03, anexo B) está **registrada** en el issue #1 y vence el 2027-03-31. La aprobación de Sirk02 está **pendiente**: al 1-dic el issue tiene 0 comentarios. Cuando comente «Aprobado», se enlaza aquí.
  - Mientras tanto, el `impact_statement` del OpenVEX dice «Aprobó: Sirk02», y hay que cambiarlo por «Aprobó: pendiente (Sirk02, issue #1)».
  - No sirve «Aprobación: pendiente», porque el gate 18 busca `Aprobó:` (`verificar_excepciones.sh:22`).

## 6. Resultado DESPUÉS (run 46691199140: `sca`, `iac` y `gate-final` en *success*)

| Métrica | Antes | Después | Fuente |
|---|---|---|---|
| Grype app | 106 matches del SBOM local (91 únicos). En el CI del #2, 90 únicos con fix (13 C, 48 H): exit 2 | **0**, más 1 en `ignoredMatches` (swig); gate verde | `antes/grype.json` · `rep-sca/grype.json` · logs de `sca` |
| GATE KEV app | 0 | **0** (catálogo 2026.11.30, 1810 entradas) | Logs de `sca` |
| KEV de las imágenes (app / mongo) | 2 en node 12 / 1 *wont-fix* en mongo:4.4.29 | **0 / 0** | Archivos de imagen de antes · logs de `iac` |
| Grype imagen de la app | 289 (25 C, 142 H) | 18 (11 H y 7 M), ninguno `fixed`, así que el gate queda en verde. swig aparece porque este reporte no aplica el VEX (`:303`); el gate (`:310-311`) sí | `grype-imagen-antes.json` · `rep-iac/grype-imagen.json` |
| Trivy imagen, HIGH/CRITICAL con fix | 9 del SO + 79 de Node | **0** | `antes/trivy-image.json` · `rep-iac/trivy-imagen.json` |
| Licencias prohibidas | 0 | **0** | `rep-sca/licencias.txt` |
| % unknown/no SPDX | 8 % (34/414, CI del #2) | **5 % (7/124)** | Logs de `sca` · `licencias.txt` |
| Componentes del SBOM de la app | 414 (CI del #2) | 124 (−70 %) | Log de `sca` del #2 · `sbom-app.cdx.json` |

Los 7 unknown son:
- bcrypt-nodejs, node-esapi y uid-safe, que no traen `license`;
- optimist y wordwrap, con `MIT/X11`;
- el propio `package.json`, con `"Apache 2.0"` (pendiente de corregir);
- la entrada `file`.

En Mongo 8.0 (`rep-iac/grype-mongo.json`) quedan 3 High con fix en js-yaml 3.13.1, y ningún gate los bloquea por CVSS: es una brecha documentada en `politica-de-bloqueo.md` §11.

---

## Anexo A. Un KEV que solo ve el gate KEV: jQuery CVE-2020-11023 (`demo/gate-sca`)

La rama `demo/gate-sca` (commit `7a57ca2`, no se fusiona) agrega `"jquery": "3.4.1"` a `dependencies`.

| Señal | Valor | Fuente |
|---|---|---|
| Grype | GHSA-jpcq-cgw6-v4j6 (CVE-2020-11023), **Medium**, CVSS 6.9, fix en 3.5.0 | `antes/grype-jq.json`: Grype local sobre un SBOM que solo contiene jquery 3.4.1 (2 matches, los dos Medium con fix) |
| CISA KEV | **Sí**, desde 2025-01-23 (fecha límite 2025-02-13) | Feed 2026.11.30 |
| EPSS | 0.849 (p99.7) | FIRST |
| GATE Grype `--fail-on high --only-fixed` | **exit 0 (verde)**: no hay ningún High ni Critical con fix | Simulación local sobre `grype-jq.json` |
| GATE KEV `kev_gate.sh` | **exit 1 (rojo)**: 1 hit, `jquery@3.4.1 CVE-2020-11023` | Simulación local: la lógica de `kev_gate.sh` sobre `grype-jq.json` con el feed 2026.11.30 |

- **Lección.** La severidad no mide la explotación, y por eso el KEV va en un paso propio:
  - Grype anota `knownExploited` en el JSON, pero `--fail-on` solo corta por severidad;
  - el script cruza `.vulnerability.id` (el GHSA) y `.relatedVulnerabilities[].id` (el CVE) con el feed de CISA, y usa el espejo `cisagov/kev-data` como respaldo;
  - falla cerrado si el catálogo trae 1000 entradas o menos.
- **Contraste.** CVE-2020-11022, de la misma versión, tiene un EPSS más alto (0.992) y **no** está en KEV. EPSS es una probabilidad; KEV es explotación confirmada.
- Falta la captura: la rama todavía no tiene runs en GitHub.

## Anexo B. Punto ciego: librerías vendorizadas (solo las ve ZAP 10003)

- `app/assets/vendor/jquery.min.js` (1.10.2) y `bootstrap/bootstrap.js` (3.0.0) se copiaron al repo; no se instalan con npm. Por eso hay **0 ocurrencias** de jquery o bootstrap en `antes/sbom-antes.cdx.json`, `antes/grype.json`, `antes/trivy-fs.json` y `antes/trivy-image.json`.
- Solo las detectó el DAST. `antes/zap-baseline.json` tiene la regla 10003 *Vulnerable JS Library* (Medium, CWE-1395) con 2 instancias: jQuery 1.10.2 (CVE-2020-11023, CVE-2015-9251 y CVE-2019-11358) y Bootstrap 3.0.0 (7 CVE).
- **CVE-2020-11023 está en KEV.** La línea base tenía un KEV en el frontend que el gate KEV no podía ver, porque solo lee lo que inventaría el SBOM. El "0 KEV en dependencias" vale solo para lo que el SBOM incluye.
- **Remediación (#11).** jQuery 3.7.1 y Bootstrap 3.4.1, con el hash SRI verificado y registrado en `app/assets/vendor/VERSIONES.md` (inventario manual). Después, ZAP 10003 da 1 instancia: Bootstrap 3.4.1, con CVE-2024-6485 y CVE-2025-1647 (`rep-dast/report_json.json`). No es alcanzable: la app no usa el plugin *button* y los popovers tienen texto fijo. Está **registrada** como EXC-DAST-03 en el issue #1; la aprobación de Sirk02 está pendiente y vence el 2027-03-31.

## Anexo C. Dependency-Track y monitoreo continuo (bloqueantes de la Fase 4)

| Elemento | Estado al 1-dic-2026 | Causa y evidencia |
|---|---|---|
| Job `publicar-plataformas` | En *failure* en todos los PR, también en el run 46691199140 (exit 127) | Hace checkout de `main` (`c5cb68a`), que no tiene `scripts/publicar.sh` porque el #2 no está fusionado: `bash: scripts/publicar.sh: No such file or directory`. **Además, no existen los secretos `DT_URL`/`DT_API_KEY` ni `DD_*`** (`actions/secrets`: `total_count: 0`). Con el #2 fusionado y sin esos secretos, el job seguiría fallando (README, pendiente 3). No es un gate, así que `gate-final` quedó en *success* |
| Captura de DT con una política | **Pendiente (bloqueante)** | Plan B, abajo |
| Dependabot | **NO activo** | `dependabot.yml` solo está en #14, que no está fusionado. Las alertas están desactivadas: `GET /vulnerability-alerts` → 404 y `automated-security-fixes` → `enabled: false` (README, pendiente 6; T-SCA-01) |
| Escaneo nocturno (`cron: "0 7 * * *"`) | **Inactivo hasta fusionar el #2** | `schedule` solo corre desde la rama por defecto, y `main` no tiene `devsecops.yml`: solo tiene `e2e-test.yml` y `lint.yml`, que vienen de upstream |

**Plan B, que no necesita fusionar nada:**
1. Levantar DT 4.14.7 en local (README, sección *Dependency-Track*). Antes de subir nada, crear las políticas de `politica-de-bloqueo.md` §2. Para el enunciado basta con una: `nodegoat-severidad-alta` (`Severity IS CRITICAL` o `IS HIGH` → FAIL). Las otras dos son `nodegoat-licencias-prohibidas` (FAIL) y `nodegoat-copyleft` (WARN).
2. Descargar los SBOM del run antes de que venzan: `gh run download 46691199140 -n rep-sca -n rep-build -D reportes-ci`.
3. Subirlos con `scripts/publicar.sh --dir reportes-ci`, desde la rama del #2 o del #9. El script exige también `DD_URL` y `DD_API_KEY` (l.26). Para subir solo a DT basta con curl:
   ```bash
   curl -sS --fail -X POST "$DT_URL/api/v1/bom" -H "X-Api-Key: $DT_API_KEY" \
     --form-string projectName=nodegoat --form-string projectVersion=main \
     --form-string autoCreate=true -F bom=@reportes-ci/sbom-app.cdx.json
   ```
   Se repite con `nodegoat-imagen` y `sbom-imagen.cdx.json`.
4. Capturar la violación de `nodegoat-severidad-alta`, que en el SBOM corregido la da swig (High), **antes** de registrar el análisis de swig. Como respaldo se puede subir `antes/sbom-antes.cdx.json` como versión `linea-base` (14 Critical según Grype). Está en spec 1.7: si DT no la acepta, hay que regenerarla en 1.6.
5. Registrar swig en *Audit* como **Not Affected**. DT no importa OpenVEX, así que se hace en la UI, con `PUT /api/v1/analysis` o subiendo un CycloneDX VEX a `/api/v1/vex`.
6. Capturar: el proyecto `nodegoat` con 124 componentes, la violación de la política, swig en *Audit* y el proyecto `nodegoat-imagen`.
7. **Dependabot, hoy mismo:** activar en *Settings → Code security* las *Dependabot alerts* y las *security updates* (o `gh api -X PUT …/vulnerability-alerts` y `…/automated-security-fixes`). Funcionan sobre el manifiesto de `main` aunque no exista `dependabot.yml`. Después, enlazar aquí una alerta o un PR. Esos PR apuntan al lock de upstream y pueden chocar con el #7: sirven como evidencia y no se fusionan.
