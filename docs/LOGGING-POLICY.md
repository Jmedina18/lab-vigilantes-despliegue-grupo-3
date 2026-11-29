# Política de Auditoría, Eventos y Retención (Logging Policy) — VigilantesDelDespliegue

## 1. Separación entre Registro Operativo y Auditoría de Seguridad

Siguiendo las recomendaciones de **OWASP Logging Cheat Sheet** y **OWASP A09:2021 (Security Logging and Monitoring Failures)**, el sistema separa estrictamente dos flujos de registro:

1. **`OperationalLog` (Diagnóstico Técnico):** Registra métricas de rendimiento, tiempos de arranque de contenedores, latencia HTTP (p. ej., `Request completed in 24 ms`) y trazas de infraestructura mediante `ILogger<T>`.
2. **`AuditEvent` (Evidencia de Responsabilidad y Seguridad):** Registra en **PostgreSQL** quién ejecutó qué acción, cuándo, en qué escenario y modo, con qué resultado y bajo qué identificador de correlación (`CorrelationId`), protegido mediante una cadena de hashes SHA-256.

Las solicitudes directas realizadas con `curl.exe` o Postman contra `5101/5102` también generan `DirectHttpRequestObserved`. En Docker, los accesos a `/demo-plane/...` generan `GatewayHttpRequestObserved`. La cabecera interna `X-Lab-Audit-Origin` evita duplicar el evento cuando la misma solicitud ya fue iniciada y auditada por `ScenarioOrchestrator`.

---

## 2. Esquema Canónico de `AuditEvent` y `SecurityAlert`

### 2.1 Entidad `AuditEvent` (Tabla `audit_events` en PostgreSQL)

| Campo | Tipo | Descripción |
| --- | --- | --- |
| `Id` | `Guid` (UUID) | Identificador único del evento de auditoría. |
| `SequenceNumber` | `long` | Secuencia monótona creciente para ordenamiento determinista de la cadena hash. |
| `TimestampUtc` | `DateTimeOffset` | Fecha y hora exacta en UTC (formato ISO 8601). |
| `CorrelationId` | `Guid` (UUID) | Identificador de correlación transversal (`X-Correlation-ID`). |
| `SessionId` | `Guid` (UUID) | Identificador de la sesión de presentación activa. |
| `ActorId` | `string` | Identificador del actor (`presenter`, `admin`, `system`). |
| `Action` | `string` | Acción o tipo de evento (`ScenarioExecuted`, `SwaggerExposureDetected`, `AlertAcknowledged`, `LabResetCompleted`, etc.). |
| `ScenarioId` | `string?` | Identificador del escenario asociado (p. ej., `swagger-exposure`). |
| `Mode` | `SecurityMode` | `Vulnerable`, `Secure` o `Simulation`. |
| `Result` | `ExecutionOutcome` | `Success`, `Failure` o `Rejected`. |
| `Severity` | `SecuritySeverity` | `Info`, `Low`, `Medium`, `High`, `Critical`. |
| `RuleId` | `string?` | Regla evaluada o disparada (p. ej., `SEC-SWAGGER-001`). |
| `HttpStatusCode` | `int?` | Código de estado HTTP observado durante la demostración. |
| `DurationMs` | `long?` | Duración de la operación en milisegundos. |
| `EvidenceType` | `string?` | Tipo de artefacto (`HttpComparison`, `DependencyReport`, `DockerInspection`, etc.). |
| `EvidenceReference` | `string?` | Referencia al artefacto sanitizado (nunca contiene payloads sensibles crudos). |
| `SanitizedSummaryJson` | `string` | Resumen JSON después de pasar por `SensitiveDataRedactor`. |
| `IsSimulated` | `bool` | `false` si proviene de ejecución real en el laboratorio; `true` si proviene de reproducción de fixture/incidente histórico. |
| `PreviousHash` | `string` | Hash SHA-256 (hexadecimal en minúsculas) del registro inmediatamente anterior (`"GENESIS"` para el primer evento). |
| `RecordHash` | `string` | Hash SHA-256 calculado sobre la representación canónica del evento concatenada con `PreviousHash`. |

### 2.2 Fórmula de Integridad Criptográfica (Hash Encadenado)

$$\text{RecordHash}_n = \operatorname{SHA256}\left(\text{UTF8}\left(\text{CanonicalEventJson}_n \parallel \text{PreviousHash}_{n-1}\right)\right)$$

Donde `CanonicalEventJson` serializa de forma determinista (propiedades en orden fijo, sin espacios superfluos y timestamps en formato ISO 8601 UTC exacto) los campos inmutables del evento.

---

## 3. Reglа de Sanitización y Datos Prohibidos en Logs (`SensitiveDataRedactor`)

Está **estrictamente prohibido** almacenar en PostgreSQL, logs operativos o archivos de evidencia exportados cualquiera de los siguientes elementos:
- Tokens JWT completos o cabeceras `Authorization: Bearer ...` (deben reemplazarse por `[REDACTED_BEARER_TOKEN]`).
- Claves de API secretas, incluso las sintéticas de demostración cuando pasan por el canal de auditoría (deben registrarse mediante el hash del artefacto o enmascararse como `sk_test_***REDACTED***`).
- Contraseñas o cadenas de conexión con credenciales (`Password=...` → `Password=[REDACTED]`).
- Datos personales reales (PII). Todos los datos del laboratorio son 100% sintéticos.

---

## 4. Catálogo Determinista de Reglas y Deduplicación de Alertas

| Regla | Condición Determinista | Severidad | Evidencia Asociada |
| --- | --- | --- | --- |
| `SEC-HTTP-001` | Respuesta HTTP de demostración expone stack trace o detalles internos (`500` no sanitizado) | `High` | `errorDetailsExposed=true` + payload truncado sanitizado |
| `SEC-HTTP-002` | Respuesta HTTP incluye cabeceras innecesarias de tecnología (`Server`, `X-Powered-By`) | `Low` | Lista de cabeceras detectadas |
| `SEC-PORT-001` | Servicio interno del laboratorio publica un puerto innecesario al host | `Medium` / `High` | Nombre del servicio + mapeo de puerto |
| `SEC-DB-001` | Motor de base de datos demostrativo publica el puerto `5432`/`6379` al host | `Critical` | Mapeo de puerto en inspección de configuración |
| `SEC-SWAGGER-001` | Interfaz Swagger UI accesible (`200 OK`) cuando el perfil simulado es `Production` | `Medium` (`Warning`) | `environment=Production` + ruta `/swagger` |
| `SEC-RATE-001` | Se supera el umbral de solicitudes (`>= 5` respuestas o ausencia de `429` en modo vulnerable) | `Medium` (`Warning`) | Conteo de solicitudes y códigos HTTP por ventana |
| `SEC-AUTH-001` | Usuario autenticado intenta una función sin el rol/scope requerido; Vulnerable la procesa o Secure la bloquea | `High` / `Medium` | Claims mínimos, scope requerido y resultado, sin almacenar el token |
| `SEC-SECRET-001` | Escáner detecta patrón de secreto sintético en archivo de configuración versionado | `Critical` | Ruta del archivo + hash SHA-256 del artefacto |
| `SEC-DEP-001` | Dependencia analizada supera el umbral CVSS definido en el laboratorio | `High` | Nombre de paquete + versión + ID de advisory |
| `SEC-CI-001` | Pipeline CI/CD carece de permisos mínimos, pinning por SHA completo o security gate | `High` | Nombre del job + control ausente |
| `SEC-LOG-001` | Fallo de escritura en PostgreSQL (*Audit Degraded*) o ruptura detectada en la cadena de hashes SHA-256 | `Critical` | Estado del writer o `EventId` donde se rompió la cadena |

### Regla de Deduplicación
Para evitar tormentas de alertas durante demostraciones repetitivas (como Rate Limiting), las alertas se deduplican mediante la clave compuesta:
$$\text{DeduplicationKey} = (\text{RuleId}, \text{ScenarioId}, \text{SessionId}, \text{TimeWindow}_{30\text{s}})$$
Si el mismo evento ocurre múltiples veces dentro de la ventana activa, no se inserta una fila duplicada: se actualiza `LastSeenUtc` y se incrementa `OccurrenceCount`.

---

## 5. Comportamiento *Fail-Closed* ante Fallos de Auditoría

1. Antes de ejecutar cualquier acción que cambie el estado del laboratorio (`POST /api/v1/executions`, `POST /api/v1/lab/reset`), el `ScenarioOrchestrator` intenta persistir el evento de inicio en PostgreSQL.
2. Si la escritura falla (base de datos caída, almacenamiento lleno, permisos revocados o cadena corrupta), la operación **se aborta de inmediato (fail-closed)**.
3. La interfaz de presentación permanece operativa para navegar contenido teórico, pero el botón **Ejecutar escenario** queda bloqueado y el estado global cambia a **`AUDIT DEGRADED`**.

---

## 6. Política de Retención y Eliminación Académica

- **Alcance temporal:** Los registros de PostgreSQL y los artefactos exportados en `artifacts/` contienen únicamente telemetría sintética del laboratorio académico.
- **Conservación:** Se conservan durante el desarrollo, pruebas y defensa del proyecto en la asignatura **Arquitectura de Sistemas Informáticos (2026Q4)**.
- **Purga:** Pueden reiniciarse en cualquier momento mediante `scripts/reset-lab.ps1` y se eliminan junto con los volúmenes de Docker tras la calificación final del curso.
- **Exportación:** La bitácora completa y sanitizada se descarga desde `GET /api/v1/audit/events/download?format=json|csv` o desde los botones de `MOD-11`.
