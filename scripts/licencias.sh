#!/usr/bin/env bash
# Gate de licencias sobre un SBOM CycloneDX (Syft).
#   BLOQUEA: forbidden (AGPL, SSPL, BUSL: copyleft de red / no OSI)
#   AVISA:   restricted (GPL, LGPL, MPL, EPL, CDDL)
#   MIDE:    unknown (sin licencia o texto no SPDX) -> metrica de la politica
# Uso: scripts/licencias.sh <sbom.cdx.json>
set -euo pipefail
SBOM="${1:?uso: licencias.sh <sbom.cdx.json>}"
jq -e '.bomFormat == "CycloneDX" and (.components | length) > 0' "$SBOM" >/dev/null \
  || { echo "::error::SBOM vacio o no CycloneDX: $SBOM"; exit 1; }
LIC=$(jq -r '.components[] | [.name + "@" + (.version // "?"),
        ([.licenses[]? | .license.id // .license.name // .expression] | join(" | "))] | @tsv' "$SBOM")
TOTAL=$(printf '%s\n' "$LIC" | grep -c . || true)
FORB=$(printf '%s\n' "$LIC" | grep -E $'\t.*\\b(AGPL|SSPL|BUSL)' || true)
REST=$(printf '%s\n' "$LIC" | grep -E $'\t.*\\b(GPL|LGPL|MPL|EPL|CDDL)' | grep -vE $'\t.*\\b(AGPL)' || true)
UNK=$(printf '%s\n' "$LIC" | awk -F'\t' '$2=="" || $2 !~ /^[A-Za-z0-9.+-]+( (OR|AND|WITH) [A-Za-z0-9.+-]+)*( \| [A-Za-z0-9.+-]+( (OR|AND|WITH) [A-Za-z0-9.+-]+)*)*$/' || true)
NU=$(printf '%s\n' "$UNK" | grep -c . || true)
echo "Componentes: $TOTAL | unknown/no SPDX: $NU ($(( NU * 100 / (TOTAL > 0 ? TOTAL : 1) ))%)"
[ -n "$UNK" ] && printf '%s\n' "$UNK" | sed 's/^/  unknown: /' | head -30
[ -n "$REST" ] && { echo "::warning::Licencias restricted (revisar):"; printf '%s\n' "$REST"; }
if [ -n "$FORB" ]; then
  echo "::error::Licencias prohibidas (AGPL/SSPL/BUSL):"; printf '%s\n' "$FORB"; exit 1
fi
echo "OK: 0 licencias prohibidas"
