# ADR-003 — Persistencia de Auditoría en PostgreSQL con Cadena de Hashes SHA-256 y Modo Fail-Closed

- **Estado:** Aceptado
- **Fecha:** 2026-11-25
- **Decisores:** Grupo 3 — Arquitectura de Sistemas Informáticos (UNITEC)

## Contexto

El sistema debe demostrar controles avanzados de **OWASP A09:2021 (Security Logging and Monitoring Failures)**: trazabilidad completa con `CorrelationId`, separación entre logs operativos y eventos de auditoría, detección de manipulación de registros (*tamper-evidence*), redacción de datos sensibles y comportamiento seguro cuando el subsistema de auditoría falla.

## Decisión

1. **Motor de Base de Datos:** Utilizar **PostgreSQL** como almacén relacional del Control Plane para sesiones, ejecuciones, eventos de auditoría (`audit_events`), alertas (`security_alerts`), metadatos de evidencia (`evidences`) y checklist de producción (`checklist_items`).
2. **Integridad mediante Hash Encadenado (SHA-256):** Cada `AuditEvent` almacena el hash del evento inmediatamente anterior (`PreviousHash`) y calcula su propio `RecordHash = SHA256(CanonicalEventJson + PreviousHash)`. El endpoint `GET /api/v1/audit/integrity` verifica la cadena completa desde el bloque `"GENESIS"`.
3. **Almacenamiento Híbrido para Artefactos Grandes:** Los reportes voluminosos (OWASP Dependency-Check, Trivy, SBOM SPDX) se almacenan como archivos sanitizados en `evidence/` y la tabla `audit_events` guarda únicamente su `EvidenceReference` y resumen sanitizado.
4. **Comportamiento *Fail-Closed*:** Si PostgreSQL o el servicio de escritura de auditoría no está disponible, toda operación mutable (`POST /api/v1/executions`, `POST /api/v1/lab/reset`) es rechazada con `503 Service Unavailable`, la UI muestra el estado `AUDIT DEGRADED` y se dispara la alerta crítica `SEC-LOG-001`.

## Alternativas Consideradas

1. **Archivos de texto plano o memoria volátil únicamente:** No permite demostrar consultas estructuradas, concurrencia transaccional ni persistencia real entre reinicios de contenedores.
2. **SQLite local:** Aunque ligero, PostgreSQL representa con mayor fidelidad una arquitectura empresarial en contenedores Docker Compose y permite demostrar también el aislamiento de red interna del puerto `5432`.
3. **Comportamiento *Fail-Open* (ejecutar escenarios aunque falle el log):** Rechazado porque permitiría realizar acciones en el laboratorio sin trazabilidad, contradiciendo RNF-04 y RNF-06.

## Consecuencias

### Positivas
- Trazabilidad de nivel empresarial con PostgreSQL en red interna de Docker.
- Demostración matemática y visual de detección de alteración de registros (`UC-11`).
- Cumplimiento estricto de las guías OWASP Logging Cheat Sheet.

### Negativas / Trade-offs
- Añade un contenedor PostgreSQL al `compose.yaml` y requiere health checks de arranque, además de un proveedor configurable en pruebas de integración para simular fallos del writer de auditoría.
