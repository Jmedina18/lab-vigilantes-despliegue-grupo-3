# Índice de Ingeniería Documental — VigilantesDelDespliegue

Este directorio contiene la especificación completa de ingeniería de software, arquitectura, seguridad, contratos y trazabilidad del proyecto **VigilantesDelDespliegue**.

## Documentos Principales

1. [SRS.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/SRS.md) — Especificación de Requisitos de Software (`RF-01`..`RF-18`, `RNF-01`..`RNF-15`, módulos `MOD-00`..`MOD-13`).
2. [USE-CASES.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/USE-CASES.md) — Especificación formal de los 12 casos de uso (`UC-01`..`UC-12`).
3. [ARCHITECTURE.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ARCHITECTURE.md) — Arquitectura por capas en .NET 10 LTS, separación Control Plane vs. Demo Plane, máquina de estados y esquema PostgreSQL.
4. [API-DESIGN.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/API-DESIGN.md) y [openapi.yaml](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/openapi.yaml) — Diseño de la API REST `/api/v1`, errores RFC 9457 `ProblemDetails`, contratos SignalR `/hubs/events` y especificación OpenAPI 3.1.
5. [THREAT-MODEL.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/THREAT-MODEL.md) — Modelo de amenazas STRIDE, fronteras de confianza y controles de aislamiento.
6. [LOGGING-POLICY.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/LOGGING-POLICY.md) — Política de auditoría en PostgreSQL, cadena de hashes SHA-256, sanitización, reglas `SEC-*` y modo *fail-closed*.
7. [TEST-PLAN.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/TEST-PLAN.md) — Estrategia de pruebas multinivel y catálogo de 25 pruebas obligatorias (`T-001`..`T-025`).
8. [TRACEABILITY-MATRIX.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/TRACEABILITY-MATRIX.md) — Matriz de trazabilidad extremo a extremo (RF ↔ RNF ↔ UC ↔ Feature ↔ API ↔ Regla ↔ Prueba ↔ Evidencia).
9. [EVIDENCE-MATRIX.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/EVIDENCE-MATRIX.md) — Catálogo de evidencias reproducibles (`EV-01`..`EV-16`) y entregable complementario del Laboratorio 1.
10. [RUNBOOK.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/RUNBOOK.md) — Manual de operación, comandos Docker Compose, contingencia offline y solución de problemas.
11. [PRESENTATION-SCRIPT.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/PRESENTATION-SCRIPT.md) — Guion de defensa de 20–25 minutos y patrón narrativo de 10 pasos por módulo.
12. [DEFINITION-OF-DONE.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/DEFINITION-OF-DONE.md) — Criterios de finalización y los 10 controles del checklist de salida a producción.

## Registros de Decisiones de Arquitectura (`ADR/`)

- [ADR-001-blazor.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-001-blazor.md)
- [ADR-002-demo-isolation.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-002-demo-isolation.md)
- [ADR-003-audit-storage.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-003-audit-storage.md)
- [ADR-004-openapi-production.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-004-openapi-production.md)
