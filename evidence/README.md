# Artefactos y Evidencias Reproducibles — VigilantesDelDespliegue

Este directorio almacena las evidencias técnicas sanitizadas y los fixtures reproducibles que permiten operar el laboratorio 100% sin conexión a Internet durante la exposición académica.

## Estructura

- `fixtures/` — Datos sintéticos revisados, casos reales documentados (2025–2026) y configuraciones de referencia.
- `samples/` — Reportes congelados y sanitizados de NuGet Audit, OWASP Dependency-Check, SBOM (SPDX), Trivy y comparaciones Antes/Después (`EV-01` a `EV-16`).
- `reports/` — Reportes generados dinámicamente por las herramientas locales (ignorados en Git salvo `.gitkeep`).

> **Regla de Seguridad (RNF-01 / RNF-12):** Ningún archivo en este directorio contiene credenciales reales, tokens válidos ni información personal identificable (PII).
