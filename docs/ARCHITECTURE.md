# Arquitectura del Sistema — VigilantesDelDespliegue

## 1. Visión Arquitectónica y Principios Rectores

**VigilantesDelDespliegue** aplica una arquitectura limpia por capas en **.NET 10 LTS (`net10.0`)** con una separación física y lógica estricta entre dos planos de ejecución:

1. **Control Plane (Plano de Control Seguro):** Contiene la interfaz interactiva en **Blazor Web App (Interactive Server)**, la **Control API (`/api/v1`)**, el **Orquestador de Escenarios (`ScenarioOrchestrator`)**, el **Motor Determinista de Reglas y Alertas (`AlertRuleEngine`)**, el hub de eventos en tiempo real (**SignalR `/hubs/events`**) y el almacenamiento persistente de auditoría y estado en **PostgreSQL**.
2. **Demo Plane (Plano de Demostración Aislado):** Contiene los servicios intencionalmente vulnerables (`Vulnerable.Api`), su contraparte endurecida (`Secure.Api`) y el conjunto de datos sintéticos (`SyntheticData`). Estos servicios nunca se exponen públicamente; operan en redes internas de Docker (`internal: true`) o vinculados exclusivamente a loopback (`127.0.0.1`).

> **Regla arquitectónica inquebrantable:** El presentador y el navegador nunca invocan directamente a `Vulnerable.Api` ni envían comandos arbitrarios. Toda interacción pasa por `Presentation.Api` → `ScenarioOrchestrator`, el cual únicamente ejecuta estrategias precompiladas que implementan `IDemoScenario`.

---

## 2. Diagrama de Arquitectura (Control Plane vs. Demo Plane)

```mermaid
flowchart TB
    Actor["Presentador / Evaluador (Navegador Local)"]

    subgraph ControlPlane["Control Plane (Entorno Seguro y Endurecido)"]
        Web["Presentation.Web (Blazor Interactive Server)"]
        Api["Presentation.Api (ASP.NET Core Web API /api/v1)"]
        Hub["SignalR Event Hub (/hubs/events)"]
        Orch["ScenarioOrchestrator (Máquina de Estados + Idempotencia)"]
        Rules["AlertRuleEngine (Reglas Deterministas SEC-*)"]
        Redactor["SensitiveDataRedactor (Sanitización PII/Secretos)"]
        PgControl[("PostgreSQL Control DB (AuditEvents + Alerts + Sessions + Checklist)")]
        EvidenceStore[("Evidence Artifacts (/evidence/fixtures & /samples)")]
    end

    subgraph DemoPlane["Demo Plane (Redes Internas Docker / Loopback 127.0.0.1)"]
        VulnApi["Vulnerable.Api (Perfil: vulnerable)"]
        SecApi["Secure.Api (Perfil: secure)"]
        SynthData["SyntheticData (Datos 100% Ficticios)"]
    end

    Actor -->|"HTTPS/HTTP 127.0.0.1:8080"| Web
    Web -->|"REST /api/v1 + X-Correlation-ID"| Api
    Hub -.->|"Eventos y Alertas en Vivo (SignalR)"| Web
    Api --> Orch
    Orch -->|"Operación Controlada (IDemoScenario)"| VulnApi
    Orch -->|"Operación Controlada (IDemoScenario)"| SecApi
    VulnApi --> SynthData
    SecApi --> SynthData
    Orch --> Redactor
    Redactor --> PgControl
    Redactor --> EvidenceStore
    Redactor --> Rules
    Rules --> PgControl
    Rules --> Hub
```

---

## 3. Estructura de Capas y Reglas de Dependencia

La solución `VigilantesDelDespliegue.slnx` se organiza en los siguientes proyectos y reglas de dependencia verificadas automáticamente por `Architecture.Tests`:

| Proyecto | Capa / Plano | Puede depender únicamente de | Responsabilidad Principal |
| --- | --- | --- | --- |
| `src/Domain` | Control Plane (Núcleo) | *Ningún proyecto interno* | Entidades (`PresentationSession`, `ScenarioExecution`, `AuditEvent`, `SecurityAlert`, `Evidence`, `ChecklistItem`), enumeraciones (`SecuritySeverity`, `ScenarioStatus`, `SecurityMode`, `AlertStatus`), máquina de estados y cálculo de hash canónico SHA-256. |
| `src/Demo.Contracts` | Contratos Compartidos | *Ningún proyecto interno* | DTOs inmutables (`record`), contratos de eventos SignalR, identificadores de reglas (`SEC-*`) y modelos de request/response versionados. |
| `src/Application` | Control Plane (Casos de Uso) | `Domain`, `Demo.Contracts` | Interfaz `IDemoScenario`, `ScenarioOrchestrator`, `AlertRuleEngine`, deduplicación de alertas, `SensitiveDataRedactor`, `AuditIntegrityVerifier` y puertos de repositorios (`IAuditRepository`, `IAlertRepository`, etc.). |
| `src/Infrastructure` | Control Plane (Adaptadores) | `Application`, `Domain`, `Demo.Contracts` | Persistencia en **PostgreSQL** (`Npgsql` / EF Core), implementación de escenarios `IDemoScenario`, lector de artefactos offline (`evidence/`), proveedor de secretos (`ISecretProvider`) y health checks. |
| `src/Presentation.Api` | Control Plane (Host API) | `Application`, `Infrastructure`, `Demo.Contracts` | Endpoints REST `/api/v1/*`, middleware de `X-Correlation-ID`, manejo global de errores **RFC 9457 (`ProblemDetails`)**, autorización por roles (`Viewer`, `Presenter`, `Admin`), contrato OpenAPI y Hub SignalR `/hubs/events`. |
| `src/Presentation.Web` | Control Plane (Frontend) | `Demo.Contracts` (y servicios cliente HTTP/SignalR) | Aplicación Blazor Interactive Server con estética SOC, modo proyector, navegación por teclado, `ComparisonPanel`, `LiveEventConsole` y `AlertPanel`. **No accede directamente a PostgreSQL ni a los contenedores del Demo Plane.** |
| `labs/SyntheticData` | Demo Plane | *Ningún proyecto interno* | Generadores deterministas de datos ficticios de e-commerce, tokens JWT sintéticos de prueba y claves con formato `sk_test_FAKE_FOR_CLASSROOM_ONLY`. |
| `labs/Vulnerable.Api` | Demo Plane | `Demo.Contracts`, `SyntheticData` | Microservicio demostrativo con configuraciones inseguras controladas (errores detallados, cabeceras expuestas, Swagger UI en perfil `Production`, sin rate limit, validación JWT incompleta). |
| `labs/Secure.Api` | Demo Plane | `Demo.Contracts`, `SyntheticData` | Microservicio demostrativo endurecido (`ProblemDetails` sanitizado, cabeceras seguras, Swagger UI deshabilitado en `Production`, `FixedWindowLimiter` 5 req/10 s, validación JWT Bearer completa, secretos vía `ISecretProvider`). |

---

## 4. Flujo de Secuencia de Ejecución y Auditoría (*Fail-Closed*)

```mermaid
sequenceDiagram
    actor P as Presentador
    participant UI as Presentation.Web (Blazor)
    participant API as Presentation.Api (/api/v1)
    participant ORCH as ScenarioOrchestrator
    participant AUDIT as PostgreSQL Audit Store
    participant DEMO as Demo Service (Vulnerable/Secure)
    participant RULES as AlertRuleEngine
    participant HUB as SignalR (/hubs/events)

    P->>UI: Pulsa "Ejecutar Escenario"
    UI->>API: POST /api/v1/executions (X-Correlation-ID, Idempotency-Key)
    API->>ORCH: ExecuteScenarioAsync(request)
    ORCH->>AUDIT: Verificar salud y registrar ACTION_REQUESTED (Hash N)
    alt PostgreSQL / Auditoría No Disponible
        AUDIT-->>ORCH: Error de persistencia
        ORCH-->>API: Fail-Closed (Estado permanece Ready + AUDIT DEGRADED)
        API-->>UI: 503 ProblemDetails (SEC-LOG-001)
    else Auditoría Operativa
        AUDIT-->>ORCH: AuditEvent confirmado
        ORCH->>DEMO: Ejecutar operación controlada (IDemoScenario)
        DEMO-->>ORCH: Observación técnica
        ORCH->>AUDIT: Sanitizar y guardar DEMO_OBSERVATION (Hash N+1) + Evidence
        ORCH->>RULES: Evaluar reglas deterministas (SEC-*)
        opt Regla Coincidente
            RULES->>AUDIT: Crear o deduplicar SecurityAlert (OccurrenceCount++)
            RULES->>HUB: Broadcast AlertCreated / AlertUpdated
            HUB-->>UI: Actualización en vivo de AlertPanel
        end
        ORCH->>HUB: Broadcast AuditEventCreated
        HUB-->>UI: Actualización en vivo de LiveEventConsole
        ORCH-->>API: ScenarioExecutionResult (Completed + CorrelationId)
        API-->>UI: 200 OK
    end
```

---

## 5. Máquina de Estados de Ejecución de Escenarios

Cada escenario gestiona su ciclo de vida mediante una máquina de estados determinista:

```mermaid
stateDiagram-v2
    [*] --> Ready
    Ready --> Starting : POST /api/v1/executions
    Starting --> Running : Auditoría previa OK
    Running --> Completed : Observación y auditoría registradas
    Running --> Failed : Error controlado en escenario
    Running --> Cancelling : POST /api/v1/executions/{id}/cancel
    Cancelling --> Cancelled : Cancelación confirmada
    Completed --> Resetting : POST /api/v1/lab/reset
    Failed --> Resetting : POST /api/v1/lab/reset
    Cancelled --> Resetting : POST /api/v1/lab/reset
    Resetting --> Ready : Estado limpio restaurado
```

- Cualquier transición no válida (por ejemplo, intentar iniciar un escenario que ya se encuentra en `Starting` o `Running`) es rechazada por la entidad de dominio y produce una respuesta HTTP **`409 Conflict`** con formato `application/problem+json` (RFC 9457).

---

## 6. Persistencia en PostgreSQL e Integridad Criptográfica

El esquema en PostgreSQL separa los registros operativos de la evidencia formal de auditoría:

1. **`presentation_sessions`**: Sesiones de exposición activas e históricas.
2. **`scenario_executions`**: Historial de ejecuciones (`RunId`, `ScenarioId`, `Mode`, `Status`, `IdempotencyKey`, `CorrelationId`, `StartedAtUtc`, `CompletedAtUtc`).
3. **`audit_events`**: Tabla append-only lógica con encadenamiento hash:
   $$\text{RecordHash}_n = \operatorname{SHA256}(\text{CanonicalEventJson}_n \parallel \text{PreviousHash}_{n-1})$$
4. **`security_alerts`**: Alertas activas y reconocidas con clave de deduplicación (`RuleId`, `ScenarioId`, `SessionId`, ventana temporal) y contador `OccurrenceCount`.
5. **`evidences`**: Metadatos y resúmenes sanitizados que referencian artefactos en `evidence/`.
6. **`checklist_items`**:Los 10 controles de salida a producción y su estado de verificación auditable.

---

## 7. Decisiones Arquitectónicas (ADRs)

Las decisiones estructurales del sistema se encuentran documentadas formalmente en `docs/ADR/`:
- [ADR-001-blazor.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-001-blazor.md) — Selección de Blazor Web App Interactive Server + SignalR + .NET 10 LTS.
- [ADR-002-demo-isolation.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-002-demo-isolation.md) — Separación Control Plane / Demo Plane, estrategia `IDemoScenario` y aislamiento en Docker Compose.
- [ADR-003-audit-storage.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-003-audit-storage.md) — Almacenamiento de auditoría en PostgreSQL con cadena de hashes SHA-256 y modo *fail-closed*.
- [ADR-004-openapi-production.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ADR/ADR-004-openapi-production.md) — Gestión de contratos OpenAPI versionados (`docs/openapi.yaml`) frente a deshabilitación de Swagger UI en producción.


---

## 8. Ejecutores Controlados y Terminal Visual (Actualización de Ejecución Real)

Para garantizar honestidad técnica absoluta durante la exposición académica, `BuiltInDemoScenarios` reemplaza cualquier respuesta preconstruida por cinco ejecutores especializados en `src/Infrastructure/Scenarios/Executors/`:

| Ejecutor | Módulos que Resuelve | Origen (`EvidenceOriginType`) | Comportamiento Técnico |
| --- | --- | --- | --- |
| **`HttpScenarioExecutor`** | `MOD-02` (`/demo/error`), `MOD-04` (`/swagger/index.html`), `MOD-06` (`/demo/protected`), `MOD-08` (`/demo/secret-status`) | `Real` | Envía peticiones HTTP reales desde `Presentation.Api` exclusivamente hacia `http://vulnerable-api:8080` y `http://secure-api:8080`. Valida lista blanca de hosts y rutas relativas. |
| **`BurstHttpScenarioExecutor`** | `MOD-05` (`/demo/rate-limit`) | `Real` | Ejecuta una ráfaga controlada de 6 solicitudes HTTP reales contra ambos contenedores, observando `200×6` en `Vulnerable.Api` frente a `200×5 + 429 Too Many Requests` en `Secure.Api`. |
| **`ConfigurationAnalysisExecutor`** | `MOD-03` (`compose.yaml`), `MOD-09` (`.github/workflows/*.yml`) | `ConfigurationAnalysis` | Analiza los archivos reales de configuración del repositorio para verificar aislamiento de redes (`internal: true`, binding `127.0.0.1`) y endurecimiento de GitHub Actions (`permissions: contents: read` y SHA pinning de 40 caracteres). |
| **`ArtifactInspectionExecutor`** | `MOD-07` (`evidence/samples/*`) | `Fixture` | Lee e inspecciona los reportes locales congelados (`nuget-audit.json`, `dependency-check.json`, `sbom.spdx.json`, `trivy-image.json`) para operación 100% offline. |
| **`AuditIntegrityExecutor`** | `MOD-11` (`PostgreSQL SHA-256 Chain`) | `Real` | Verifica matemáticamente la cadena de hashes SHA-256 almacenada en PostgreSQL (`IAuditStore`) y demuestra la detección inmediata de cualquier fila adulterada (`SEC-LOG-001`). |

### Terminal Visual (`ScenarioTerminal.razor`) y Cero Fallback Silencioso
- La interfaz Blazor presenta una terminal visual estilo PowerShell por cada entorno (**Vulnerable** y **Seguro**) con el comando `ScenarioCommand` en modo de sólo lectura (`IsEditable = false`).
- El navegador **nunca** envía comandos, URLs ni argumentos arbitrarios: envía únicamente `ScenarioId + Mode` a `POST /api/v1/executions`.
- **Sin fallback silencioso:** `PresentationStateService` ya no fabrica respuestas simuladas en el frontend si `Presentation.Api` no responde; cualquier error de red o bloqueo *fail-closed* (`503 AUDIT DEGRADED`) se presenta de forma transparente en la terminal.
