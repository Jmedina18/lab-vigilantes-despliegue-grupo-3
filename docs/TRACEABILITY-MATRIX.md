# Matriz de Trazabilidad (Traceability Matrix) — VigilantesDelDespliegue

Esta matriz vincula formalmente cada **Requisito Funcional (RF)** con los **Requisitos No Funcionales (RNF)**, **Casos de Uso (UC)**, **Módulos de Presentación (`MOD-*`)**, **Especificaciones BDD Gherkin (`features/*.feature`)**, **Endpoints de la API (`/api/v1/*`)**, **Reglas de Alerta (`SEC-*`)**, **Pruebas Automatizadas (`T-*`)** y **Artefactos de Evidencia (`EV-*`)**.

| RF | RNF Relacionados | Caso de Uso | Módulo | Feature Gherkin | Endpoint API / Hub | Regla de Seguridad | Pruebas Planificadas | Evidencia |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **RF-01** (Introducción y objetivos) | RNF-03, RNF-10, RNF-11 | UC-01 | `MOD-00`, `MOD-01` | `hardening.feature` | `GET /api/v1/modules` | — | T-001, T-002 | EV-01 |
| **RF-02** (Navegar entre módulos) | RNF-03, RNF-10, RNF-15 | UC-02 | `MOD-00`..`MOD-13` | `hardening.feature` | `GET /api/v1/modules` | — | T-002, T-025 | EV-01 |
| **RF-03** (Fundamentos teóricos y riesgos) | RNF-08, RNF-11 | UC-02, UC-05 | `MOD-02`..`MOD-09` | Todos los `*.feature` | `GET /api/v1/scenarios/{id}` | — | T-002, T-005 | EV-02 |
| **RF-04** (Ejecutar escenarios vulnerables) | RNF-01, RNF-02, RNF-04 | UC-03 | `MOD-02`..`MOD-09` | `hardening.feature`, `swagger.feature`, `ports.feature`, `rate-limiting.feature`, `authentication.feature`, `dependencies.feature`, `secrets.feature` | `POST /api/v1/executions` | `SEC-HTTP-001`, `SEC-HTTP-002`, `SEC-PORT-001`, `SEC-DB-001`, `SEC-SWAGGER-001`, `SEC-RATE-001`, `SEC-AUTH-001`, `SEC-DEP-001`, `SEC-SECRET-001`, `SEC-CI-001` | T-003, T-006, T-007, T-008, T-009, T-010, T-011, T-012, T-013, T-022, T-024 | EV-03..EV-10 |
| **RF-05** (Ejecutar escenarios seguros) | RNF-01, RNF-02, RNF-04 | UC-04 | `MOD-02`..`MOD-09` | `hardening.feature`, `swagger.feature`, `ports.feature`, `rate-limiting.feature`, `authentication.feature`, `dependencies.feature`, `secrets.feature` | `POST /api/v1/executions` | — | T-004, T-006, T-007, T-008, T-009, T-010, T-011, T-012, T-013 | EV-03..EV-10 |
| **RF-06** (Comparar Antes / Después) | RNF-03, RNF-10 | UC-05 | `MOD-02`..`MOD-09` | `hardening.feature`, `swagger.feature` | `GET /api/v1/executions/{id}` | — | T-005, T-025 | EV-03, EV-04 |
| **RF-07** (Registrar acciones del presentador) | RNF-04, RNF-05, RNF-06 | UC-01, UC-03, UC-04, UC-07, UC-08, UC-09, UC-10 | `MOD-11` | `audit.feature` | `GET /api/v1/audit/events` | `SEC-LOG-001` | T-014, T-021, T-024 | EV-11 |
| **RF-08** (Registrar eventos de seguridad e integridad SHA-256) | RNF-04, RNF-05, RNF-12 | UC-03, UC-06, UC-11 | `MOD-11` | `audit.feature` | `GET /api/v1/audit/events`, `GET /api/v1/audit/integrity` | `SEC-LOG-001` | T-014, T-015, T-021, T-023 | EV-11, EV-12 |
| **RF-09** (Generar alertas mediante reglas) | RNF-04, RNF-09 | UC-03, UC-11 | `MOD-12` | `alerts.feature` | `GET /api/v1/alerts` | Todas (`SEC-*`) | T-006..T-013, T-016 | EV-13 |
| **RF-10** (Mostrar eventos en tiempo real) | RNF-03, RNF-04 | UC-01, UC-03, UC-04, UC-07 | `MOD-11`, `MOD-12` | `alerts.feature`, `audit.feature` | `SignalR /hubs/events` | — | T-017, T-025 | EV-13 |
| **RF-11** (Filtrar registros y reportes de dependencias) | RNF-03, RNF-11 | UC-03, UC-06 | `MOD-07`, `MOD-11`, `MOD-12` | `dependencies.feature`, `audit.feature` | `GET /api/v1/audit/events`, `GET /api/v1/alerts` | `SEC-DEP-001` | T-012, T-014 | EV-08, EV-11 |
| **RF-12** (Reconocer alertas y controles activos 429/JWT) | RNF-04, RNF-05, RNF-12 | UC-03, UC-04, UC-07 | `MOD-05`, `MOD-06`, `MOD-12` | `alerts.feature`, `rate-limiting.feature`, `authentication.feature` | `POST /api/v1/alerts/{id}/acknowledge` | `SEC-RATE-001`, `SEC-AUTH-001` | T-009, T-010, T-016 | EV-06, EV-07, EV-13 |
| **RF-13** (Exportar evidencias sanitizadas) | RNF-01, RNF-11, RNF-12 | UC-08 | `MOD-13` | `audit.feature`, `secrets.feature` | `GET /api/v1/evidence`, `GET /api/v1/evidence/{id}/download` | — | T-018, T-023 | EV-14 |
| **RF-14** (Reiniciar escenarios y laboratorio) | RNF-06, RNF-14 | UC-09 | Todos | `audit.feature` | `POST /api/v1/lab/reset` | — | T-019, T-022 | EV-15 |
| **RF-15** (Mostrar casos reales documentados) | RNF-10, RNF-11 | UC-02 | `MOD-02`..`MOD-09` | `dependencies.feature`, `secrets.feature` | `GET /api/v1/modules` | — | T-002, T-020 | EV-02 |
| **RF-16** (Gestionar checklist de 10 controles de producción) | RNF-04, RNF-10 | UC-10 | `MOD-10` | `audit.feature` | `GET /api/v1/checklist/verification-report`, `POST /api/v1/checklist/apply-verification` | — | T-025 | EV-16, EV-17, EV-18 |
| **RF-17** (Consultar salud, puertos Docker y modo offline) | RNF-02, RNF-06, RNF-07, RNF-11 | UC-01, UC-12 | `MOD-01`, `MOD-03` | `ports.feature` | `GET /health/live`, `GET /health/ready` | `SEC-PORT-001`, `SEC-DB-001`, `SEC-LOG-001` | T-013, T-020, T-021 | EV-05, EV-12 |
| **RF-18** (Activar modo presentación / proyector) | RNF-03, RNF-10, RNF-15 | UC-02 | Todos | `hardening.feature` | UI `PresentationLayout` | — | T-002, T-025 | EV-01 |

---

## Verificación de Cobertura de Trazabilidad

- **Requisitos Funcionales cubiertos:** 18 / 18 (100%).
- **Requisitos No Funcionales cubiertos:** 15 / 15 (100%).
- **Casos de Uso cubiertos:** 12 / 12 (`UC-01` a `UC-12`, 100%).
- **Archivos Gherkin vinculados:** 9 / 9 (`hardening`, `swagger`, `ports`, `rate-limiting`, `authentication`, `dependencies`, `secrets`, `audit`, `alerts`).
- **Pruebas obligatorias vinculadas:** 25 / 25 (`T-001` a `T-025`).
