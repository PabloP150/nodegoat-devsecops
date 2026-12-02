---
name: Aceptación de riesgo (excepción)
about: Solicitar una excepción a un gate de seguridad (proceso de 4 pasos de la clase 5)
title: "Aceptación de riesgo: <hallazgo>"
labels: excepcion
---

## 1. Solicitud
- **Herramienta / regla:**
- **Hallazgo (archivo, línea, CVE o regla):**
- **Por qué no se corrige ahora (alcanzabilidad, falso positivo o falta de fix):**
- **Controles compensatorios:**

## 2. Aprobación
El revisor (CODEOWNER distinto del autor) comenta "Aprobado" en este issue.

## 3. Vencimiento
- **Vence (AAAA-MM-DD):**  (máximo 6 meses)

## 4. Revisión
Mecanismo en el repo (`.gitleaksignore`, `.trivyignore exp:`, `checkov:skip`, IGNORE en `.zap/rules.tsv`, `alertFilter` o VEX), con `Aprobó: <usuario>, issue #N | Vence: AAAA-MM-DD`. `scripts/verificar_excepciones.sh` hace fallar el pipeline si vence o falta la aprobación.
