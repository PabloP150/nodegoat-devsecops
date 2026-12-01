## Qué cambia y por qué

## Si es una remediación (plantilla de la clase 2)
| Campo | Valor |
|---|---|
| Hallazgo / detector | (herramienta, regla, ID de DefectDojo) |
| Severidad | |
| OWASP Top 10:2025 / CWE | |
| Amenaza / requisito ASVS | (T-…, V…) |

**¿Por qué es vulnerable?**

**¿Cómo se remedia?**

**Evidencia antes → después:** (corrida en rojo → corrida en verde; regresión agregada en `scripts/regresiones.d/`)

## Checklist
- [ ] El pipeline `devsecops` pasa sin `|| true` ni `continue-on-error`
- [ ] Si se agrega una excepción: tiene `Aprobó:` + `Vence:` y está registrada en el issue de aceptación de riesgo
- [ ] Ningún secreto, token o llave en el diff (gitleaks y push protection)
- [ ] Uso de IA declarado si aplica
