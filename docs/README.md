# Índice de ingeniería documental — VigilantesDelDespliegue

Documentación funcional, arquitectónica, operativa y de trazabilidad del laboratorio. El código ejecutable es la fuente de verdad; estos documentos describen el comportamiento verificado en los modos Docker y Local/Offline.

## Documentos principales

1. [SRS.md](SRS.md) — requisitos `RF-01..RF-18`, `RNF-01..RNF-15` y módulos `MOD-00..MOD-13`.
2. [USE-CASES.md](USE-CASES.md) — casos de uso `UC-01..UC-12`.
3. [ARCHITECTURE.md](ARCHITECTURE.md) — Control Plane, Demo Plane, Nginx/TLS, PostgreSQL y Cloud Emulator.
4. [API-DESIGN.md](API-DESIGN.md) y [openapi.yaml](openapi.yaml) — API `/api/v1`, RFC 9457, SignalR y contratos de terminal.
5. [THREAT-MODEL.md](THREAT-MODEL.md) — STRIDE, fronteras de confianza y controles de aislamiento.
6. [LOGGING-POLICY.md](LOGGING-POLICY.md) — auditoría PostgreSQL, SHA-256, sanitización y reglas `SEC-*`.
7. [TEST-PLAN.md](TEST-PLAN.md) — pruebas multinivel y verificaciones `T-001..T-025`.
8. [TRACEABILITY-MATRIX.md](TRACEABILITY-MATRIX.md) — relación RF ↔ RNF ↔ UC ↔ API ↔ prueba ↔ evidencia.
9. [EVIDENCE-MATRIX.md](EVIDENCE-MATRIX.md) — evidencias reproducibles `EV-01..EV-18`.
10. [RUNBOOK.md](RUNBOOK.md) — operación Docker/Local, TLS, checklist, backup y contingencia offline.
11. [PRESENTATION-SCRIPT.md](PRESENTATION-SCRIPT.md) — guion de defensa de 20–25 minutos.
12. [DEFINITION-OF-DONE.md](DEFINITION-OF-DONE.md) — criterios de finalización y 10 controles verificables.

## Decisiones de arquitectura

- [ADR-001 — Blazor](ADR/ADR-001-blazor.md)
- [ADR-002 — Aislamiento del Demo Plane](ADR/ADR-002-demo-isolation.md)
- [ADR-003 — Auditoría en PostgreSQL](ADR/ADR-003-audit-storage.md)
- [ADR-004 — OpenAPI en producción](ADR/ADR-004-openapi-production.md)
- [ADR-005 — Servicios cloud offline, TLS y recuperación](ADR/ADR-005-offline-cloud-tls-backup.md)

## Convenciones operativas

- **Docker:** solo Nginx publica `127.0.0.1:5080` y `127.0.0.1:5443`; los demás servicios permanecen internos.
- **Local/Offline:** los procesos .NET escuchan únicamente en loopback (`5100..5103`, `5080/5443`).
- **MOD-05:** un `curl.exe` local equivale a una petición; el ciclo `1..6` genera seis. En Docker, un solo `POST` de control hace que `BurstHttpScenarioExecutor` envíe seis `GET` reales.
- **Checklist:** `MOD-10` solo aplica `artifacts/checklist/latest.json`; no permite marcar ítems manualmente.
