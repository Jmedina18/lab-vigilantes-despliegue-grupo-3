# Plan Maestro de Pruebas (Test Plan) — VigilantesDelDespliegue

## 1. Estrategia y Niveles de Prueba

El aseguramiento de calidad de **VigilantesDelDespliegue** se estructura en cinco niveles complementarios para garantizar que tanto la arquitectura como cada escenario educativo funcionen de manera determinista:

| Nivel | Proyecto / Ubicación | Herramientas | Objetivo de Verificación |
| --- | --- | --- | --- |
| **1. Pruebas Unitarias** | `tests/Domain.Tests`, `tests/Application.Tests` | xUnit | Máquina de estados de escenarios (`409` ante transiciones inválidas), cálculo y verificación de cadena de hashes SHA-256, motor de reglas deterministas (`SEC-*`), deduplicación de alertas por ventana temporal y `SensitiveDataRedactor`. |
| **2. Pruebas de Arquitectura** | `tests/Architecture.Tests` | xUnit + Reflexión / NetArchTest | Verificar que `Domain` y `Demo.Contracts` no dependan de capas externas, que `Presentation.Web` no referencie a `Infrastructure` ni a `Vulnerable.Api`, y que se mantenga la separación Control Plane / Demo Plane. |
| **3. Pruebas de Integración** | `tests/Integration.Tests` | xUnit + `WebApplicationFactory` + PostgreSQL / Test Provider | Endpoints `/api/v1/*`, persistencia de `AuditEvent`, respuestas RFC 9457 `ProblemDetails`, comportamiento *fail-closed* (`503 AUDIT DEGRADED`), Swagger `200` vs `404`, Rate Limiting (`429` en 6.º request) y validación JWT (`401`). |
| **4. Especificaciones BDD** | `features/*.feature` | Gherkin (`# language: es`) | Escenarios de aceptación legibles por negocio/academia para Hardening, Swagger, Puertos, Rate Limiting, Autenticación JWT, Dependencias, Secretos, Auditoría y Alertas. |
| **5. Pruebas End-to-End (E2E)** | `tests/EndToEnd.Tests` | xUnit + Playwright | Flujo completo de usuario en Blazor Interactive Server: navegación entre módulos, modo proyector, ejecución de escenario, recepción en vivo por SignalR, comparación Antes/Después y exportación de evidencia. |

---

## 2. Catálogo de las 25 Pruebas Obligatorias del Sistema (T-001 a T-025)

Esta matriz unifica las pruebas `UT-01..03`, `IT-01..07`, `E2E-01` y `SEC-01..04` del Blueprint con las 25 verificaciones integrales del Plan Maestro:

| ID | Código Blueprint | Nivel | Descripción de la Prueba | Resultado Esperado |
| --- | --- | --- | --- | --- |
| **T-001** | — | Build | Compilación completa de la solución `.slnx` con `TreatWarningsAsErrors=true` | `0 Warning(s)`, `0 Error(s)` |
| **T-002** | E2E-01 | Integración / E2E | Navegación entre los 14 módulos (`MOD-00` a `MOD-13`) y modo presentación | Carga correcta `< 500 ms` |
| **T-003** | IT-01 | Integración | Ejecución de escenario en modo `Vulnerable` por actor autorizado | Estado `Completed`, `AuditEvent` y `Evidence` creados |
| **T-004** | — | Integración | Ejecución de escenario en modo `Secure` | Estado `Completed`, resultado mitigado, sin alerta de exposición |
| **T-005** | — | Integración / UI | Comparación lado a lado (*Before / After*) de respuestas HTTP y evidencias | Vista comparativa poblada con ambos modos |
| **T-006** | IT-02 / IT-03 | Integración | Exposición de Swagger en perfil `Production` (Vulnerable `200` vs. Seguro `404`) | Alerta `SEC-SWAGGER-001` en vulnerable; `404` en seguro |
| **T-007** | — | Integración | Detección de cabeceras HTTP inseguras (`Server` / `X-Powered-By`) vs. respuesta endurecida | Alerta `SEC-HTTP-002` en vulnerable; cabeceras suprimidas en seguro |
| **T-008** | — | Integración | Errores HTTP detallados (stack trace sintético) vs. RFC 9457 `ProblemDetails` | Alerta `SEC-HTTP-001` en vulnerable; JSON RFC 9457 sanitizado en seguro |
| **T-009** | IT-04 | Integración | Rate limiting: 5 solicitudes dentro del umbral y 6.ª solicitud en ventana de 10 s | Solicitudes 1..5 devuelven `200 OK`; 6.ª devuelve `429 Too Many Requests` y alerta `SEC-RATE-001` |
| **T-010** | IT-05 | Integración | Autorización funcional de compra con JWT válido de bajo privilegio | Vulnerable crea compra sintética (`201`); Secure bloquea por `MissingRequiredScope` (`403`); `SEC-AUTH-001` y token redactado |
| **T-011** | SEC-04 | Unitaria / Seg. | Detección de secreto ficticio en configuración vs. `ISecretProvider` respaldado por `CloudEmulator.Api` | Alerta crítica `SEC-SECRET-001`; identidad y versión verificables; cero secretos reales o valores enviados al navegador |
| **T-012** | SEC-01..03 | Integración / Seg. | Evaluación de reportes de dependencias (NuGet Audit, Dependency-Check, SBOM, Trivy) | Alerta `SEC-DEP-001` ante paquete sobre umbral CVSS; verificación en modo seguro |
| **T-013** | IT-06 | Infraestructura | Aislamiento de puertos y redes Docker (`127.0.0.1` y redes `internal: true`, BD sin puerto host) | Alerta `SEC-PORT-001` / `SEC-DB-001` en topología vulnerable; cero puertos internos expuestos en modo seguro |
| **T-014** | IT-01 | Integración | Persistencia completa de `AuditEvent` en PostgreSQL para toda acción mutable | Registro persistido con `CorrelationId`, `SessionId`, `ActorId` y `IsSimulated` |
| **T-015** | — | Unitaria / Int. | Verificación de integridad de la cadena de hashes SHA-256 y detección de evento alterado | `/api/v1/audit/integrity` devuelve `isValid=true`; ante alteración devuelve `isValid=false` y dispara `SEC-LOG-001` |
| **T-016** | UT-02 | Unitaria | Deduplicación de alertas repetidas en la misma sesión y ventana temporal | Una única alerta activa con `OccurrenceCount` incrementado |
| **T-017** | E2E-01 | Integración / E2E | Notificación en tiempo real de eventos y alertas mediante SignalR (`/hubs/events`) | Cliente recibe `AuditEventCreated` y `AlertCreated` sin recarga manual |
| **T-018** | — | Integración | Exportación de evidencia sanitizada en formatos JSON y CSV | Descarga válida sin tokens, secretos ni PII |
| **T-019** | IT-07 | Integración | Reinicio de escenario y laboratorio (`POST /api/v1/lab/reset`) | Estado regresa a `Ready`, contadores limpios y evento `LabResetCompleted` auditado |
| **T-020** | — | Sistema | Ejecución completa en modo offline usando fixtures y reportes locales | 100% de módulos y evidencias operan sin acceso a Internet ni CDNs |
| **T-021** | — | Unitaria / Int. | Fallo controlado del subsistema de auditoría PostgreSQL (*Fail-Closed*) | Bloquea nuevas ejecuciones con `503`, estado `AUDIT DEGRADED` y alerta `SEC-LOG-001` |
| **T-022** | UT-01 | Unitaria / Int. | Control de concurrencia e idempotencia en máquina de estados | Transición inválida o ejecución duplicada en curso responde `409 Conflict` |
| **T-023** | UT-03 | Unitaria | Redacción automática de tokens Bearer, contraseñas y claves por `SensitiveDataRedactor` | Campos sensibles reemplazados por `[REDACTED]` antes de guardar o exportar |
| **T-024** | — | Integración | Autorización de operaciones mutables por rol (`Viewer` vs. `Presenter` / `Admin`) | `Viewer` recibe `403 Forbidden` al intentar ejecutar o reiniciar escenarios |
| **T-025** | E2E-01 | E2E / Sistema | Flujo integral: portada → ejecución vulnerable → alerta → ejecución segura → comparación → aplicación del reporte verificable del checklist | Los 10 controles provienen de `artifacts/checklist/latest.json`; no existe marcado manual en la UI |

---

## 3. Criterios de Aprobación y Cobertura

**Línea base verificada el 2026-11-28:** 35/35 pruebas aprobadas, compilación con 0 advertencias y 0 errores.

`dotnet test` imprime al final el resumen de cobertura por suite mediante `Directory.Solution.targets`. `scripts/test-all.ps1` funciona offline reutilizando los binarios existentes, ejecuta las cinco suites, genera TRX y presenta al final el nombre y resultado real de cada caso agrupado por proyecto. `-Build` solicita recompilación y `-Restore` queda reservado para la preparación inicial con acceso a NuGet; ambos son opcionales.

1. **100% de aprobación** en las pruebas automatizadas ejecutadas mediante `dotnet test`.
2. **Cero advertencias de compilación** (`TreatWarningsAsErrors=true`).
3. **Cobertura mínima objetivo del 80%** en las capas `Domain` y `Application`.
4. **Cero dependencias directas prohibidas** en `Architecture.Tests`.


---

## 4. Verificación de Ejecutores Controlados y Sin Ejecución Arbitraria

| Ejecutor | Prueba Automatizada | Validación Exacta |
| --- | --- | --- |
| `HttpScenarioExecutor` (`MOD-02`, `MOD-04`, `MOD-06`, `MOD-08`) | `Orchestrator_ExecutesAll10Scenarios_AgainstRealDemoPlaneAndArtifacts...` + `HttpScenarioExecutor_RejectsArbitraryHosts_AndArbitraryPaths` | Error: stack trace + headers vs. RFC 9457. Swagger: `200` vs. `404`. JWT/autorización: compra Stripe sintética `201` vs. `403`. Secretos: configuración vulnerable vs. Secret Manager. Rechaza hosts/rutas no permitidos. |
| `BurstHttpScenarioExecutor` (`MOD-05`) | `Orchestrator_ExecutesAll10Scenarios...` (`rate-limiting`) | Un `POST` de control dispara 6 `GET` reales a `/demo/rate-limit`: `200×6` en `Vulnerable.Api` vs. `200×5 + 429` en `Secure.Api`; `requestsSent=6` y la lista `statuses` proceden de respuestas reales. |
| `ConfigurationAnalysisExecutor` (`MOD-03`, `MOD-09`) | `Orchestrator_ExecutesAll10Scenarios...` (`docker-exposed-ports`, `cicd-pipeline-gate`) | Inspección real de `compose.yaml` (`internal: true`, `127.0.0.1`) y `.github/workflows/*.yml` (`permissions: contents: read`, SHA pinning de 40 caracteres). Origen: `ConfigurationAnalysis`. |
| `ArtifactInspectionExecutor` (`MOD-07`) | `Orchestrator_ExecutesAll10Scenarios...` (`dependency-vulnerability-scan`) | Inspección de `evidence/samples/nuget-audit.json`, `dependency-check.json`, `sbom.spdx.json` y `trivy-image.json`. Origen: `Fixture`. |
| `AuditIntegrityExecutor` (`MOD-11`) | `Orchestrator_ExecutesAll10Scenarios...` (`audit-integrity`) | Verificación real de PostgreSQL y cadena SHA-256 (`RecordHash = SHA256(CanonicalPayload || PreviousHash)`). Origen: `Real`. |
