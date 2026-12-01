#!/usr/bin/env bash
# Gate de excepciones (clase 5: solicitud -> aprobacion -> vencimiento -> revision).
# Revisa TODOS los mecanismos de excepcion del repo y falla si alguna:
#   - no trae aprobacion ("Aprobó:" / "Aprobo:"),
#   - no trae vencimiento ("Vence: AAAA-MM-DD") o ya vencio,
#   - o si el total supera el tope MAXIMO.
# Adaptado de la tarea iac-seguridad-pipeline; aqui un archivo esperado que falte es error
# (en la tarea, el "|| true" del grep tapaba ese caso). Compatible con bash 3.2 (macOS).
set -euo pipefail

MAXIMO=16   # 13 al cierre del proyecto; margen de 3 (cada una con issue, aprobacion y vencimiento)
HOY=$(date -u +%F)
fallas=0
total=0

err() { echo "::error file=$1,line=$2::$3"; fallas=1; }

# Valida un texto de justificacion: aprobacion + vencimiento vigente.
revisar() { # $1 archivo  $2 linea  $3 texto  $4 etiqueta
  local archivo=$1 num=$2 texto=$3 etiqueta=$4 vence
  total=$((total + 1))
  if ! grep -qE 'Aprob(ó|o):' <<< "$texto"; then
    err "$archivo" "$num" "$etiqueta sin aprobacion (falta 'Aprobó:')"
  fi
  vence=$(printf '%s' "$texto" | grep -oE 'Vence: ?[0-9]{4}-[0-9]{2}-[0-9]{2}' | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1 || true)
  if [ -z "$vence" ]; then
    err "$archivo" "$num" "$etiqueta sin vencimiento (falta 'Vence: AAAA-MM-DD')"
  elif [[ "$vence" < "$HOY" ]]; then
    err "$archivo" "$num" "$etiqueta vencida el $vence: revisarla o corregir el hallazgo"
  else
    echo "OK  $etiqueta vigente hasta $vence -> $archivo:$num"
  fi
}

# Archivos de excepcion que DEBEN existir (aunque esten vacios)
for f in .gitleaksignore .trivyignore .zap/rules.tsv .zap/plan.yaml security/vex; do
  [ -e "$f" ] || err "$f" 1 "Falta el archivo/carpeta de excepciones esperado"
done

# 1) .gitleaksignore: cada bloque de fingerprints va precedido de un comentario justificado
if [ -f .gitleaksignore ]; then
  comentario=""; num_c=0; n=0; usado=1
  while IFS= read -r linea || [ -n "$linea" ]; do
    n=$((n + 1))
    case "$linea" in
      "#"*) comentario=$linea; num_c=$n; usado=0 ;;
      "") ;;
      *)
        if [ -z "$comentario" ]; then
          err .gitleaksignore "$n" "Fingerprint sin comentario de justificacion"
        elif [ "$usado" -eq 0 ]; then
          revisar .gitleaksignore "$num_c" "$comentario" "gitleaks"; usado=1
        fi ;;
    esac
  done < .gitleaksignore
fi

# 2) Comentarios en linea: nosemgrep, checkov:skip, hadolint ignore (la justificacion va en la misma linea)
inline=$(grep -rnE 'nosemgrep|checkov:skip=|hadolint ignore=' \
  --include='*.js' --include='*.yml' --include='*.yaml' --include='Dockerfile*' \
  --exclude-dir=node_modules --exclude-dir=.semgrep --exclude-dir=security --exclude-dir=reportes \
  app config server.js artifacts infra .github 2>/dev/null || true)
while IFS= read -r linea; do
  [ -z "$linea" ] && continue
  revisar "$(echo "$linea" | cut -d: -f1)" "$(echo "$linea" | cut -d: -f2)" "$linea" "supresion en linea"
done <<< "$inline"

# 3) KICS: "# kics-scan ignore-block" con la justificacion en las 3 lineas anteriores
kics=$(grep -rnE 'kics-scan ignore' --exclude-dir=node_modules infra 2>/dev/null || true)
while IFS= read -r linea; do
  [ -z "$linea" ] && continue
  archivo=$(echo "$linea" | cut -d: -f1); num=$(echo "$linea" | cut -d: -f2)
  desde=$((num > 3 ? num - 3 : 1))
  revisar "$archivo" "$num" "$(sed -n "${desde},${num}p" "$archivo")" "kics ignore-block"
done <<< "$kics"

# 4) .trivyignore: cada CVE con exp:AAAA-MM-DD y comentario Aprobó en la linea anterior
if [ -f .trivyignore ]; then
  prev=""; n=0
  while IFS= read -r linea || [ -n "$linea" ]; do
    n=$((n + 1))
    case "$linea" in
      "#"*|"") prev=$linea ;;
      *) revisar .trivyignore "$n" "$prev $(echo "$linea" | sed -E 's/exp:/Vence: /')" "trivyignore"; prev="" ;;
    esac
  done < .trivyignore
fi

# 5) ZAP rules.tsv: las filas IGNORE llevan justificacion en la columna 3
if [ -f .zap/rules.tsv ]; then
  n=0
  while IFS= read -r linea || [ -n "$linea" ]; do
    n=$((n + 1))
    accion=$(printf '%s' "$linea" | awk -F'\t' '{print $2}')
    [ "$accion" = "IGNORE" ] && revisar .zap/rules.tsv "$n" "$linea" "ZAP IGNORE $(printf '%s' "$linea" | cut -f1)"
  done < .zap/rules.tsv
fi

# 6) ZAP plan.yaml: cada alertFilter (- ruleId:) con comentario justificado en la linea anterior
if [ -f .zap/plan.yaml ]; then
  filtros=$(grep -nE '^[[:space:]]*- ruleId:' .zap/plan.yaml || true)
  while IFS= read -r linea; do
    [ -z "$linea" ] && continue
    num=$(echo "$linea" | cut -d: -f1)
    revisar .zap/plan.yaml "$num" "$(sed -n "$((num - 1))p" .zap/plan.yaml)" "ZAP alertFilter"
  done <<< "$filtros"
fi

# 7) VEX: cada statement con "Aprobó:" y "Vence:" en impact_statement
for v in security/vex/*.json; do
  [ -f "$v" ] || continue
  i=0
  while IFS= read -r st; do
    i=$((i + 1))
    revisar "$v" "$i" "$st" "VEX statement $i"
  done < <(jq -r '.statements[] | (.vulnerability.name + " " + (.impact_statement // ""))' "$v")
done

echo "Excepciones vigentes: $total (tope: $MAXIMO)"
if [ "$total" -gt "$MAXIMO" ]; then
  echo "::error::Hay $total excepciones y el tope es $MAXIMO"
  fallas=1
fi
exit $fallas
