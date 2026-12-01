#!/usr/bin/env bash
# Etapa 6 (publicacion): SBOM -> Dependency-Track y hallazgos -> DefectDojo.
# Corre en el runner self-hosted de la Mac (job publicar-plataformas) o a mano (capa de respaldo).
# Compatible con bash 3.2 (macOS): sin arrays asociativos ni mapfile. Nunca imprime las API keys.
#
# Uso:
#   scripts/publicar.sh --dir <carpeta_reportes> [--version <v>] [--engagement <nombre>]
#                       [--cerrar-viejos true|false] [--sufijo " local"]
# Variables: DT_URL, DT_API_KEY, DD_URL, DD_API_KEY (obligatorias); PR_NUMBER y GITHUB_EVENT_NAME (opcionales)
#   - PR:            version pr-<n>, engagement "PR-<n>", sin cerrar hallazgos viejos
#   - push/schedule: version main,   engagement "CI main", close_old_findings=true (los corregidos pasan a Mitigated)
set -euo pipefail

DIR=""; VERSION=""; ENGAGEMENT=""; CERRAR=""; SUFIJO=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR=$2; shift 2 ;;
    --version) VERSION=$2; shift 2 ;;
    --engagement) ENGAGEMENT=$2; shift 2 ;;
    --cerrar-viejos) CERRAR=$2; shift 2 ;;
    --sufijo) SUFIJO=$2; shift 2 ;;
    *) echo "argumento desconocido: $1" >&2; exit 2 ;;
  esac
done
[ -d "$DIR" ] || { echo "::error::No existe la carpeta de reportes: $DIR"; exit 1; }
: "${DT_URL:?falta DT_URL}" "${DT_API_KEY:?falta DT_API_KEY}" "${DD_URL:?falta DD_URL}" "${DD_API_KEY:?falta DD_API_KEY}"

if [ -n "${PR_NUMBER:-}" ]; then
  VERSION=${VERSION:-pr-$PR_NUMBER}; ENGAGEMENT=${ENGAGEMENT:-PR-$PR_NUMBER}; CERRAR=${CERRAR:-false}
else
  VERSION=${VERSION:-main}; ENGAGEMENT=${ENGAGEMENT:-CI main}; CERRAR=${CERRAR:-true}
fi
echo "Publicando: version=$VERSION engagement='$ENGAGEMENT' close_old_findings=$CERRAR"

buscar() { find "$DIR" -type f -name "$1" 2>/dev/null | head -1; }
publicados=0

# ---- Dependency-Track: SBOM de la app y de la imagen ----
publicar_dt() { # $1 proyecto  $2 archivo
  [ -n "$2" ] || { echo "::warning::Sin SBOM para $1"; return 0; }
  curl -sS --fail --max-time 120 -X POST "$DT_URL/api/v1/bom" -H "X-Api-Key: $DT_API_KEY" \
    --form-string "projectName=$1" --form-string "projectVersion=$VERSION" \
    --form-string "autoCreate=true" -F "bom=@$2" -o /dev/null
  echo "DT  <- $1@$VERSION ($(basename "$2"))"; publicados=$((publicados + 1))
}
publicar_dt nodegoat "$(buscar sbom-app.cdx.json)"
publicar_dt nodegoat-imagen "$(buscar sbom-imagen.cdx.json)"

# ---- DefectDojo: reimport por herramienta (test_title fijo => el antes/despues se compara) ----
publicar_dd() { # $1 archivo  $2 scan_type  $3 test_title
  [ -n "$1" ] || { echo "::warning::Sin reporte para '$3'"; return 0; }
  curl -sS --fail --max-time 300 -X POST "$DD_URL/api/v2/reimport-scan/" \
    -H "Authorization: Token $DD_API_KEY" \
    --form-string "scan_type=$2" --form-string "test_title=$3$SUFIJO" \
    --form-string "product_type_name=Proyecto final" --form-string "product_name=nodegoat" \
    --form-string "engagement_name=$ENGAGEMENT" --form-string "auto_create_context=true" \
    --form-string "close_old_findings=$CERRAR" --form-string "minimum_severity=Info" \
    --form-string "active=true" --form-string "verified=false" \
    -F "file=@$1" -o /dev/null
  echo "DD  <- $3$SUFIJO ($(basename "$1"))"; publicados=$((publicados + 1))
}
# archivo | scan_type de DefectDojo | titulo
while IFS='|' read -r archivo tipo titulo; do
  [ -z "$archivo" ] && continue
  publicar_dd "$(buscar "$archivo")" "$tipo" "$titulo"
done <<'TABLA'
gitleaks.json|Gitleaks Scan|Secretos - gitleaks
semgrep.json|Semgrep JSON Report|SAST - Semgrep
grype.json|Anchore Grype|SCA - Grype
trivy-imagen.json|Trivy Scan|Contenedor - Trivy imagen
checkov-iac.json|Checkov Scan|IaC - Checkov
checkov-gha.json|Checkov Scan|IaC - Checkov workflows
results.json|KICS Scan|IaC - KICS
hadolint.json|Hadolint Dockerfile check|IaC - hadolint
report_xml.xml|ZAP Scan|DAST - ZAP baseline
zap-af-autenticado.xml|ZAP Scan|DAST - ZAP autenticado
TABLA

echo "Publicaciones exitosas: $publicados"
[ "$publicados" -gt 0 ] || { echo "::error::No se publico nada"; exit 1; }
