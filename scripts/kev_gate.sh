#!/usr/bin/env bash
# Gate KEV: falla si algun hallazgo de Grype CON FIX esta en CISA KEV.
# Uso: scripts/kev_gate.sh grype.json   (no puede fallar abierto)
set -euo pipefail
GRYPE_JSON="${1:?uso: kev_gate.sh <grype.json>}"
KEV="${RUNNER_TEMP:-/tmp}/kev.json"
URL1="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
URL2="https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
if ! curl -sS --fail --retry 3 --max-time 60 -o "$KEV" "$URL1"; then
  echo "::warning::CISA no respondio; usando espejo cisagov/kev-data"
  curl -sS --fail --retry 3 --max-time 60 -o "$KEV" "$URL2"
fi
N=$(jq '.vulnerabilities | length' "$KEV")
if [ "$N" -le 1000 ]; then echo "::error::Catalogo KEV sospechoso ($N entradas)"; exit 1; fi
echo "Catalogo KEV $(jq -r .catalogVersion "$KEV") con $N entradas"
jq -r '.vulnerabilities[].cveID' "$KEV" | sort -u > "${KEV}.ids"
# GHSA en .vulnerability.id y CVE en .relatedVulnerabilities[].id (npm/Maven)
jq -r '.matches[] | select(.vulnerability.fix.state=="fixed")
       | [.artifact.name+"@"+.artifact.version, .vulnerability.id, (.relatedVulnerabilities[]?.id)] | @tsv' "$GRYPE_JSON" \
  | awk -F'\t' 'NR==FNR{kev[$1]=1; next} {for(i=2;i<=NF;i++) if($i in kev) print $1"\t"$i}' "${KEV}.ids" - | sort -u > "${KEV}.hits"
if [ -s "${KEV}.hits" ]; then
  echo "::error::Dependencias en CISA KEV con correccion disponible:"; cat "${KEV}.hits"; exit 1
fi
echo "OK: 0 hallazgos KEV con fix"
