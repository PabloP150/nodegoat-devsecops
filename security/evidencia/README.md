# Evidencia de escaneos (antes / después)

| Carpeta | Origen | Fecha | Commit escaneado |
|---|---|---|---|
| `antes/` | Escaneos locales de NodeGoat **upstream**, con las herramientas y flags del pipeline (gitleaks, Semgrep, Syft, Grype, Trivy, Checkov, hadolint, ZAP baseline) | 2026-12-01 | `c5cb68a` (OWASP/NodeGoat master) |
| `despues/` | Artefactos del run de GitHub Actions [46691199140](https://github.com/PabloP150/nodegoat-devsecops/actions/runs/46691199140) (PR #9, integración del pipeline + 12 PRs) | 2026-12-01 | `e1f1449` |

- Los reportes de ZAP se redactaron con `scripts/redactar_zap.sh`: se eliminan cookies de sesión y contraseñas.
- gitleaks se ejecutó con `--redact`. Antes de commitear, la carpeta se volvió a escanear con gitleaks y no se encontró ningún secreto.
- Los SBOM CycloneDX están en `security/sbom/`:
  - `sbom-app-antes.cdx.json` (CycloneDX 1.7, upstream);
  - `sbom-app.cdx.json` y `sbom-imagen.cdx.json` (CycloneDX 1.6, después).
