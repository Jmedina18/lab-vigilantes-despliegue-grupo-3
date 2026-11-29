# Matriz de Evidencias Académicas (Evidence Matrix) — VigilantesDelDespliegue

Este documento cataloga los artefactos de evidencia verificables que produce el laboratorio tanto para la defensa en vivo (con soporte 100% offline) como para el informe académico y el entregable complementario del Laboratorio 1.

## 1. Catálogo de Artefactos de Evidencia (`EV-01` a `EV-18`)

| ID Evidencia | Módulo / Escenario | Tipo de Artefacto | Ubicación en Repositorio / Runtime | Clasificación (`IsSimulated`) | Qué Demuestra |
| --- | --- | --- | --- | --- | --- |
| **EV-01** | `MOD-00`, `MOD-01` | Captura / Estado UI y Salud | `evidence/samples/ev-01-architecture-health.json` | `false` | Separación Control Plane vs. Demo Plane y estado `LAB READY`. |
| **EV-02** | `MOD-02`..`MOD-09` | Matriz de Casos Reales | `evidence/fixtures/real-world-cases.json` | `true` (Histórico) | Análisis estructurado de McHire/Paradox (2025), Axios (2026), TanStack (2026), Cloudflare/Salesloft (2025), PingCAP (2026), `tj-actions` (2025) y Asahi (2025–2026). |
| **EV-03** | `MOD-02` (Hardening: Errores HTTP) | Comparación JSON Antes/Después | `evidence/samples/ev-03-http-errors-comparison.json` | `false` | Respuesta `500` con stack trace sintético (`SEC-HTTP-001`) frente a respuesta RFC 9457 `application/problem+json` sanitizada. |
| **EV-04** | `MOD-02` (Hardening: Cabeceras HTTP — Lab 1) | Comparación de Headers HTTP | `evidence/samples/ev-04-http-headers-comparison.json` | `false` | Presencia de `Server` / `X-Powered-By` y ausencia de cabeceras de seguridad (`SEC-HTTP-002`) frente a cabeceras endurecidas (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`). |
| **EV-05** | `MOD-03` (Puertos y Redes Docker) | Inspección de Topología Docker | `evidence/samples/ev-05-docker-ports-topology.json` | `false` | Variante insegura con servicios internos publicados frente a Nginx como única superficie Docker en `127.0.0.1:5080/5443`, redes `internal:true` y PostgreSQL sin puerto host. |
| **EV-06** | `MOD-04` (Swagger / OpenAPI en Producción) | Comparación HTTP `200` vs `404` | `evidence/samples/ev-06-swagger-prod-comparison.json` | `false` | Swagger UI expuesto en perfil `Production` (`SEC-SWAGGER-001`) frente a Swagger UI deshabilitado (`404`) conservando `docs/openapi.yaml` versionado. |
| **EV-07** | `MOD-05` (Rate Limiting — Lab 1) | Traza de Ráfaga HTTP (1..6) | `evidence/samples/ev-07-rate-limiting-429.json` | `false` | Solicitudes 1 a 5 aceptadas (`200 OK`) y solicitud 6 rechazada con `429 Too Many Requests` (`FixedWindowLimiter` 5 req / 10 s) y alerta `SEC-RATE-001`. |
| **EV-08** | `MOD-06` (JWT y escalada de privilegios — Lab 1) | Comparación de autorización funcional | Evidencia runtime del escenario `jwt-validation` | `false` | Un `Customer` sin `giftcards.purchase` logra una compra Stripe sintética en Vulnerable (`201`) y es bloqueado por Secure (`403`) sin registrar el JWT completo. |
| **EV-09** | `MOD-07` (Dependencias y Supply Chain) | Reportes NuGet Audit, Dependency-Check, SBOM y Trivy | `evidence/samples/dependency-check.json`, `nuget-audit.json`, `sbom.spdx.json`, `trivy-image.json` | `true` / `false` | Detección de paquete vulnerable sobre umbral CVSS (`SEC-DEP-001`), inventario SBOM SPDX y comparación con dependencias actualizadas. |
| **EV-10** | `MOD-08` (Secretos y Stripe) | Reporte de Escaneo y Proveedor de Secretos | `evidence/samples/ev-10-secrets-comparison.json` + respuesta real `/demo/secret-status` | `false` | Detección y redacción de la clave ficticia en configuración frente a recuperación autenticada desde `CloudEmulator.Api`, con versión/auditoría y `valueExposed=false`. |
| **EV-11** | `MOD-09` (Pipeline CI/CD) | Evaluación de Workflow GitHub Actions | `evidence/samples/ev-11-cicd-pipeline-gate.json` | `false` | Comparación entre workflow permisivo con tags mutables (`@v1`) y workflow endurecido con `permissions: contents: read`, pinning por commit SHA completo y security gates (`SEC-CI-001`). |
| **EV-12** | `MOD-11` (Auditoría e Integridad SHA-256) | Volcado de Cadena Hash y Reporte de Integridad | `evidence/samples/ev-12-audit-hash-chain.json` | `false` | Verificación matemática `RecordHash = SHA256(CanonicalEventJson + PreviousHash)` en PostgreSQL y detección de adulteración (`SEC-LOG-001`). |
| **EV-13** | `MOD-12` (Motor de Alertas y Deduplicación) | Registro de Alertas Deduplicadas | `evidence/samples/ev-13-alerts-deduplication.json` | `false` | Agrupación por `RuleId + ScenarioId + SessionId + ventana temporal` con incremento de `OccurrenceCount` y transición a `Acknowledged`. |
| **EV-14** | `MOD-13` (Exportación Sanitizada) | Archivo Exportado JSON / CSV | `artifacts/exports/` (en tiempo de ejecución) | `false` | Confirmación de redacción de tokens/secretos por `SensitiveDataRedactor`. |
| **EV-15** | Operación General | Evidencia de Reset y Fail-Closed | `evidence/samples/ev-15-reset-and-failclosed.json` | `false` | Retorno determinista al estado `Ready` y bloqueo `503 AUDIT DEGRADED` ante fallo simulado de PostgreSQL. |
| **EV-16** | `MOD-10` (Checklist de Producción) | Reporte de 10 Controles Verificados | `artifacts/checklist/latest.json` | `false` | Los 10 controles se ejecutan en modo Docker o Local y `MOD-10` solo acepta el reporte cuando contiene exactamente IDs `1..10` y resultados consistentes. |
| **EV-17** | Control TLS | Certificado y validación de cadena | `artifacts/tls/ca.crt`, `artifacts/tls/server.crt` (generados localmente, no versionados) | `false` | Nginx/Kestrel presenta un certificado de servidor emitido por la CA local y la validación se realiza con `curl.exe --cacert` o `LabTlsVerifier`. |
| **EV-18** | Backup y recuperación | Backup lógico sanitizado y verificación | Metadata de `/api/v1/cloud/backups` + almacenamiento interno de `CloudEmulator.Api` | `false` | Snapshot sin secretos, hash SHA-256, JSON válido y simulacro de restauración aprobado mediante `backup-control-plane.ps1`. |

---

## 2. Separación Documental del Entregable Complementario (Laboratorio 1)

Tal como establece el Blueprint (páginas 6, 7, 8 y 28), los controles correspondientes al **Laboratorio 1** se integran técnicamente en la misma plataforma para evitar duplicar código, pero sus evidencias se identifican claramente como entregable complementario:
1. **Endurecimiento de Cabeceras HTTP (`Server` / `X-Powered-By`):** Cubierto por `EV-04`.
2. **Limitación de Solicitudes (Rate Limiting `429 Too Many Requests`):** Cubierto por `EV-07`.
3. **Autenticación JWT Bearer y autorización por scope (`403 Forbidden` ante privilegios insuficientes):** Cubierto por `EV-08`.
