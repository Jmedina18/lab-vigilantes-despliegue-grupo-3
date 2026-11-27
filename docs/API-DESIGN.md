# Diseño de API y Contratos Técnicos — VigilantesDelDespliegue

## 1. Principios de Diseño de la API de Control

1. **Versionado Explícito:** Todos los endpoints de negocio están bajo el prefijo `/api/v1`.
2. **Contrato como Fuente de Verdad:** El contrato OpenAPI 3.1 reside versionado en [docs/openapi.yaml](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/openapi.yaml).
3. **Prohibición de Ejecución Arbitraria:** No existe ningún endpoint genérico tipo `POST /execute { "command": "...", "target": "..." }`. El endpoint de ejecución recibe únicamente un `scenarioId` pre-registrado en el catálogo de estrategias `IDemoScenario` y un modo (`Vulnerable` o `Secure`).
4. **Trazabilidad e Idempotencia:**
   - Cabecera `X-Correlation-ID` (UUID): Propagada en todas las peticiones y respuestas. Si el cliente no la envía, la API genera una nueva y la devuelve en la respuesta.
   - Cabecera `Idempotency-Key` (UUID): Requerida en `POST /api/v1/executions` para evitar ejecuciones duplicadas por doble clic.
5. **Manejo Estándar de Errores (RFC 9457):** Todas las respuestas de error (`4xx`, `5xx`) utilizan el media type `application/problem+json` con los campos estándar `type`, `title`, `status`, `detail`, `instance` y la extensión `correlationId`.

---

## 2. Catálogo de Endpoints (`/api/v1`)

> **Nota de compatibilidad:** La API soporta las rutas canónicas del Plan Maestro (`/api/v1/modules`, `/api/v1/executions`, `/api/v1/audit/events`, `/api/v1/lab/reset`) y mantiene rutas alias compatibles con el Blueprint (`/api/v1/presentation/modules`, `/api/v1/scenarios/{id}/runs`, `/api/v1/runs/{runId}`, `/api/v1/scenarios/{id}/reset`, `/api/v1/audit-events`).

| Método | Ruta Principal | Alias Compatible (Blueprint) | Rol Mínimo | Propósito |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/modules` | `/api/v1/presentation/modules` | `Viewer` | Listar los 14 módulos de presentación (`MOD-00` a `MOD-13`), teoría y casos reales. |
| `GET` | `/api/v1/scenarios` | — | `Viewer` | Listar todos los escenarios demostrativos y su estado actual (`Ready`, `Running`, etc.). |
| `GET` | `/api/v1/scenarios/{id}` | — | `Viewer` | Obtener detalle técnico, configuración comparativa y última evidencia de un escenario. |
| `POST` | `/api/v1/executions` | `/api/v1/scenarios/{id}/runs` | `Presenter` | Iniciar la ejecución controlada de un escenario en modo `Vulnerable` o `Secure`. |
| `GET` | `/api/v1/executions/{id}` | `/api/v1/runs/{runId}` | `Viewer` | Consultar el estado y resultado de una ejecución específica (`RunId`). |
| `POST` | `/api/v1/executions/{id}/cancel` | `/api/v1/runs/{runId}/cancel` | `Presenter` | Cancelar una ejecución en curso. |
| `POST` | `/api/v1/lab/reset` | `/api/v1/scenarios/{id}/reset` | `Presenter` | Reiniciar un escenario específico o la totalidad del laboratorio al estado `Ready`. |
| `GET` | `/api/v1/audit/events` | `/api/v1/audit-events` | `Viewer` | Consultar eventos de auditoría con filtros (`scenarioId`, `severity`, `mode`, `correlationId`). |
| `GET` | `/api/v1/audit/integrity` | — | `Viewer` | Verificar matemáticamente la cadena de hashes SHA-256 en PostgreSQL. |
| `GET` | `/api/v1/alerts` | — | `Viewer` | Consultar alertas de seguridad activas y reconocidas (deduplicadas). |
| `POST` | `/api/v1/alerts/{id}/acknowledge` | — | `Presenter` | Reconocer una alerta activa (`Acknowledged`) y registrar el evento de auditoría. |
| `GET` | `/api/v1/evidence` | `/api/v1/evidence/{id}` | `Viewer` | Listar o consultar metadatos y contenido sanitizado de evidencias. |
| `GET` | `/api/v1/evidence/{id}/download` | — | `Presenter` | Descargar artefacto de evidencia sanitizado en formato JSON o CSV. |
| `GET` | `/api/v1/checklist` | — | `Viewer` | Consultar los 10 controles obligatorios del checklist de salida a producción. |
| `PUT` | `/api/v1/checklist/{id}` | — | `Presenter` | Actualizar el estado de verificación de un control del checklist (`isCompleted`). |
| `GET` | `/health/live` | — | Público local | Liveness probe del proceso ASP.NET Core. |
| `GET` | `/health/ready` | — | Público local | Readiness probe (incluye estado de PostgreSQL y subsistema de auditoría). |
| `SignalR` | `/hubs/events` | — | `Viewer` | Canal en tiempo real para `AuditEventCreated`, `AlertCreated`, `AlertUpdated` y `ScenarioStateChanged`. |

---

## 3. Ejemplos de Contratos JSON

### 3.1 Solicitud de Ejecución (`POST /api/v1/executions`)

**Headers:**
```http
Content-Type: application/json
Authorization: Bearer <synthetic-local-jwt>
X-Correlation-ID: da071690-cba7-47de-a232-1f9e733d46ca
Idempotency-Key: 8af4a449-76bf-4b80-a448-768adcba9201
```

**Request Body:**
```json
{
  "scenarioId": "swagger-exposure",
  "mode": "Vulnerable",
  "presentationSessionId": "a35677a3-d131-44af-8143-c510aa3e0a41"
}
```

**Response (`200 OK` / `202 Accepted`):**
```json
{
  "runId": "1259a920-73c0-470f-b4b1-4133a25b3bc8",
  "scenarioId": "swagger-exposure",
  "state": "Completed",
  "mode": "Vulnerable",
  "correlationId": "da071690-cba7-47de-a232-1f9e733d46ca",
  "httpStatusObserved": 200,
  "durationMs": 24,
  "isSimulated": false,
  "evidenceId": "ev-9081b2c3-4410-4e9a-b110-778899aabbcc",
  "triggeredRuleId": "SEC-SWAGGER-001"
}
```

### 3.2 Respuesta de Error Estándar RFC 9457 (`409 Conflict`)

```json
{
  "type": "https://demo.local/problems/scenario-already-running",
  "title": "El escenario ya está en ejecución.",
  "status": 409,
  "detail": "Espere a que finalice o reinicie el escenario antes de iniciar una nueva ejecución.",
  "instance": "/api/v1/executions",
  "correlationId": "da071690-cba7-47de-a232-1f9e733d46ca"
}
```

### 3.3 Respuesta de Error *Fail-Closed* por Auditoría Degradada (`503 Service Unavailable`)

```json
{
  "type": "https://demo.local/problems/audit-subsystem-degraded",
  "title": "Subsistema de auditoría no disponible (Fail-Closed).",
  "status": 503,
  "detail": "No se permiten ejecuciones mutables mientras PostgreSQL o el registro de auditoría no pueda garantizar trazabilidad.",
  "instance": "/api/v1/executions",
  "correlationId": "da071690-cba7-47de-a232-1f9e733d46ca",
  "ruleId": "SEC-LOG-001"
}
```

---

## 4. Contratos de Eventos SignalR (`/hubs/events`)

El servidor emite mensajes tipados a los clientes suscritos:

```json
{
  "type": "AlertCreated",
  "timestampUtc": "2026-11-26T19:04:15Z",
  "correlationId": "da071690-cba7-47de-a232-1f9e733d46ca",
  "payload": {
    "alertId": "f331b2a0-1122-4334-9556-77889900aabb",
    "ruleId": "SEC-SWAGGER-001",
    "severity": "Medium",
    "title": "Swagger UI habilitado en perfil Production",
    "scenarioId": "swagger-exposure",
    "occurrenceCount": 1,
    "status": "Active"
  }
}
```


---

## 5. Contratos de Terminal Visual (`ScenarioCommand` y `CommandExecutionResult`)

La UI muestra el comando equivalente de PowerShell mediante `ScenarioCommand` (`IsEditable = false`), pero invoca únicamente `POST /api/v1/executions` con `{ "scenarioId": "...", "mode": "Vulnerable|Secure", "presentationSessionId": "..." }`.

La respuesta `ScenarioExecutionResponseDto` incluye el bloque `terminalResult` (`CommandExecutionResult`) y la clasificación `evidenceOrigin` (`Real`, `Fixture` o `ConfigurationAnalysis`):

```json
{
  "runId": "1259a920-73c0-470f-b4b1-4133a25b3bc8",
  "scenarioId": "swagger-exposure",
  "state": "Completed",
  "mode": "Vulnerable",
  "correlationId": "da071690-cba7-47de-a232-1f9e733d46ca",
  "httpStatusObserved": 200,
  "durationMs": 14,
  "isSimulated": false,
  "evidenceId": "ev-swagger-exposure-vulnerable-9081b2c3",
  "triggeredRuleId": "SEC-SWAGGER-001",
  "evidenceOrigin": "Real",
  "terminalResult": {
    "command": "Invoke-WebRequest -Uri \"http://vulnerable-api:8080/swagger/index.html\" -Method GET",
    "exitCode": 0,
    "httpStatus": 200,
    "standardOutput": "PS C:\\Vigilantes> Invoke-WebRequest -Uri \"http://vulnerable-api:8080/swagger/index.html\" -Method GET\nHTTP/1.1 200 OK\n...",
    "standardError": "",
    "durationMs": 14,
    "correlationId": "da071690-cba7-47de-a232-1f9e733d46ca",
    "evidenceType": "Real"
  }
}
```
