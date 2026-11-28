# VigilantesDelDespliegue — Interactive DevSecOps Security Lab

Plataforma educativa de presentación interactiva, laboratorio de seguridad controlado (OWASP A05 / A06 / A09) y sistema de auditoría y generación de evidencias construido sobre **.NET 10 LTS (`10.0.404`)**, **ASP.NET Core**, **Blazor Interactive Server**, **SignalR**, **PostgreSQL** y **Docker Compose**.

---

## 1. Propósito Académico y Frontera de Seguridad

Este repositorio implementa una presentación viva tipo **Centro de Operaciones de Seguridad (SOC)** para la asignatura **Arquitectura de Sistemas Informáticos (Maestría UNITEC)**. Demuestra de forma controlada y aislada cómo una decisión de arquitectura o despliegue modifica la superficie de ataque, cómo detectar el riesgo mediante eventos auditables y reglas deterministas, y cómo verificar su mitigación comparando estados **Antes / Después**.

> **Frontera de Seguridad:** El sistema separa estrictamente el **Control Plane** (presentación Blazor, Control API `/api/v1`, orquestador de escenarios, motor de alertas y almacenamiento de auditoría en PostgreSQL con cadena de hashes SHA-256 y comportamiento *fail-closed*) del **Demo Plane** (servicios intencionalmente vulnerables y seguros vinculados únicamente a `127.0.0.1` o redes internas de Docker `internal: true`).

---

## 2. Stack Tecnológico

| Componente | Tecnología |
| --- | --- |
| Lenguaje y Runtime | C# / .NET 10 LTS (`10.0.404`, `net10.0`) |
| Frontend Interactivo | ASP.NET Core Blazor Web App (Interactive Server) |
| Control API | ASP.NET Core Web API (`/api/v1`) + OpenAPI 3.1 + RFC 9457 `ProblemDetails` |
| Tiempo Real | ASP.NET Core SignalR (`/hubs/events`) |
| Persistencia y Auditoría | PostgreSQL (`Npgsql.EntityFrameworkCore.PostgreSQL`) + Cadena SHA-256 |
| Contenedores y Aislamiento | Docker Compose (perfiles `vulnerable`/`secure` y redes `internal: true`) |
| Pruebas y BDD | xUnit (34 pruebas), `WebApplicationFactory`, Gherkin (`features/*.feature`) |

---

## 3. Paso a Paso para Ejecutar las Pruebas Automatizadas

Desde una terminal PowerShell en la raíz del repositorio:

### 3.1 Verificar el entorno y compilar la solución (14 proyectos)

```powershell
dotnet --version          # Debe mostrar 10.0.404
dotnet restore
dotnet build --no-restore # Compila con TreatWarningsAsErrors=true (0 warnings, 0 errors)
```

### 3.2 Ejecutar todas las suites de pruebas (34 pruebas en total)

```powershell
dotnet test --no-build --logger "console;verbosity=normal"
```

O utilizando el script automatizado:

```powershell
./scripts/test-all.ps1
```

### 3.3 Ejecutar una suite de pruebas específica

```powershell
# 1. Pruebas de Dominio (Máquina de estados, cadena SHA-256, deduplicación, checklist 1..10)
dotnet test tests/Domain.Tests/Domain.Tests.csproj --no-build

# 2. Pruebas de Aplicación (Redactor de secretos/tokens, motor de reglas SEC-*, verificador SHA-256)
dotnet test tests/Application.Tests/Application.Tests.csproj --no-build

# 3. Pruebas de Arquitectura (Aislamiento estricto de capas y separación Control Plane vs. Demo Plane)
dotnet test tests/Architecture.Tests/Architecture.Tests.csproj --no-build

# 4. Pruebas de Integración (API /api/v1, 10 escenarios Vulnerable vs. Secure, 409 Conflict, 403 RBAC, 503 Fail-Closed)
dotnet test tests/Integration.Tests/Integration.Tests.csproj --no-build

# 5. Pruebas End-to-End y Validación de Infraestructura (Flujo completo de 14 módulos, Docker Compose y SHA pinning CI/CD)
dotnet test tests/EndToEnd.Tests/EndToEnd.Tests.csproj --no-build
```

### 3.4 Ejecutar el escaneo DevSecOps y exportación de evidencias

```powershell
# Ejecuta NuGet Audit nativo de .NET 10, valida docker compose config y verifica 0 secretos reales
./scripts/security-scan.ps1

# Exporta un paquete JSON sanitizado en artifacts/exports/
./scripts/export-evidence.ps1
```

---

## 4. Cómo Levantar la Aplicación Interactiva (SOC UI)

### Opción A — Ejecución directa con .NET 10 CLI (Modo Local / Offline sin Docker)

Ideal para desarrollo rápido o si Docker Desktop no está encendido (soporta operación 100% offline y pruebas directas con `curl.exe`):

1. **Terminal 1 — Iniciar `Vulnerable.Api` (`http://127.0.0.1:5101`):**
   ```powershell
   dotnet run --project labs/Vulnerable.Api/Vulnerable.Api.csproj --urls "http://127.0.0.1:5101"
   ```
2. **Terminal 2 — Iniciar `Secure.Api` (`http://127.0.0.1:5102`):**
   ```powershell
   dotnet run --project labs/Secure.Api/Secure.Api.csproj --urls "http://127.0.0.1:5102"
   ```
3. **Terminal 3 — Iniciar `Presentation.Api` (`http://127.0.0.1:5100`):**
   ```powershell
   dotnet run --project src/Presentation.Api/Presentation.Api.csproj --urls "http://127.0.0.1:5100"
   ```
4. **Terminal 4 — Iniciar Presentación Blazor SOC (`http://127.0.0.1:5080`):**
   ```powershell
   dotnet run --project src/Presentation.Web/Presentation.Web.csproj --urls "http://127.0.0.1:5080"
   ```
5. Abrir en el navegador: **`http://127.0.0.1:5080`** (y puedes probar con `curl.exe` directamente contra `127.0.0.1:5101` y `127.0.0.1:5102`, o contra `127.0.0.1:5080/demo-plane/...`).

### Opción B — Ejecución completa en contenedores con Docker Compose (PostgreSQL 17 + Redes Internas)

```powershell
# Levantar Control Plane + PostgreSQL + perfiles del Demo Plane
./scripts/start-lab.ps1 -IncludeDemoProfiles

# Abrir en navegador: http://127.0.0.1:8080

# Para detener los contenedores:
./scripts/stop-lab.ps1
```

---

## 5. Orden Recomendado para Probar los Escenarios en la Presentación

Al abrir la interfaz web (`http://127.0.0.1:5080`), recorre los módulos en el siguiente orden desde el menú lateral izquierdo (o con los botones **◀ Ant.** / **Sig. ▶** y **📽️ Modo Proyector** en la barra superior):

| Orden | Módulo y Ruta | Escenario a Probar (`IDemoScenario`) | Qué Hacer en Pantalla | Resultado Esperado (Antes vs. Después) | Regla / Caso Real |
| --- | --- | --- | --- | --- | --- |
| **1** | **`MOD-00` Introducción** (`/introduction`) | Contextualización | Revisar objetivos OWASP A05/A06/A09, verificar el badge verde **`● LAB READY`** en la barra superior y activar **📽️ Modo Proyector**. | La UI cambia a formato de exposición y la consola inferior de eventos queda activa. | McHire/Paradox & Asahi |
| **2** | **`MOD-01` Arquitectura** (`/architecture`) | Frontera Control Plane vs. Demo Plane | Inspeccionar el diagrama interactivo que separa `Presentation.Web` / `Presentation.Api` / `PostgreSQL` de `Vulnerable.Api` / `Secure.Api`. | Confirmar que no existen endpoints de comandos arbitrarios, solo estrategias `IDemoScenario`. | NIST SP 800-218 |
| **3** | **`MOD-02` Hardening HTTP** (`/hardening`) | `http-error-disclosure` | Pulsar **▶ Ejecutar Vulnerable**, luego **✓ Ejecutar Seguro** (o **⇄ Comparar Antes / Después**). | **Vulnerable:** `HTTP 500` con stack trace `System.InvalidOperationException`, `Database=demo-db` y cabeceras `Server: Kestrel`.<br>**Seguro:** `HTTP 500` `application/problem+json` (RFC 9457) sanitizado + `X-Content-Type-Options: nosniff`. | `SEC-HTTP-001` / `SEC-HTTP-002`<br>*Caso: McHire / Paradox (2025)* |
| **4** | **`MOD-03` Puertos y Redes Docker** (`/ports`) | `docker-exposed-ports` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** Detecta puertos internos (`5101`) y PostgreSQL (`5432`) expuestos al host.<br>**Seguro:** Solo `127.0.0.1:8080` expuesto; PostgreSQL y APIs en redes `internal: true`. | `SEC-PORT-001` / `SEC-DB-001`<br>*Caso: Asahi Group (2025–2026)* |
| **5** | **`MOD-04` Swagger en Producción** (`/swagger`) | `swagger-exposure` | Pulsar **▶ Ejecutar Vulnerable** y luego **✓ Ejecutar Seguro**. | **Vulnerable:** `HTTP 200 OK` con Swagger UI habilitado en perfil `Production`.<br>**Seguro:** `HTTP 404 Not Found` en runtime productivo conservando el contrato versionado en `docs/openapi.yaml`. | `SEC-SWAGGER-001`<br>*Política OpenAPI Prod* |
| **6** | **`MOD-05` Rate Limiting** (`/rate-limiting`) | `rate-limiting` | Pulsar **▶ Ejecutar Vulnerable** (Varias veces para probar deduplicación) y luego **✓ Ejecutar Seguro**. | **Vulnerable:** 6 de 6 solicitudes devuelven `200 OK` sin límite.<br>**Seguro:** Solicitudes 1..5 devuelven `200 OK` y la **6.ª solicitud devuelve `429 Too Many Requests`** (`FixedWindowLimiter` 5 req / 10 s). | `SEC-RATE-001`<br>*Entregable Lab 1* |
| **7** | **`MOD-06` JWT Bearer vs. OAuth 2.0** (`/authentication`) | `jwt-validation` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** Token sintético con audiencia inválida (`untrusted-external-client`) es aceptado (`200 OK`) por `ValidateAudience=false`.<br>**Seguro:** Rechazado con **`401 Unauthorized`** (`InvalidAudience`) y el token se redacta como `[REDACTED_BEARER_TOKEN]`. | `SEC-AUTH-001`<br>*Caso: PingCAP (Oct 2026) / Lab 1* |
| **8** | **`MOD-07` Dependencias y SBOM** (`/dependencies`) | `dependency-vulnerability-scan` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** `Example.Package 1.2.3` (CVSS `8.2` HIGH) bloquea el Security Gate.<br>**Seguro:** `dotnet package list --vulnerable --include-transitive`, Dependency-Check, SBOM SPDX y Trivy en `PASS`. | `SEC-DEP-001`<br>*Casos: Axios & TanStack (2026)* |
| **9** | **`MOD-08` Gestión de Secretos** (`/secrets`) | `secrets-management` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** Detecta la clave ficticia `sk_test_FAKE_FOR_CLASSROOM_ONLY` en `appsettings.json` (solo guarda el hash SHA-256 y la redacta como `sk_test_[REDACTED_SECRET]`).<br>**Seguro:** Leída desde `/run/secrets/stripe_key` vía `ISecretProvider`. | `SEC-SECRET-001`<br>*Caso: Cloudflare / Salesloft (2025)* |
| **10** | **`MOD-09` Pipeline CI/CD** (`/pipeline`) | `cicd-pipeline-gate` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** Acción de tercero con tag mutable (`@v1`) y sin permisos mínimos.<br>**Seguro:** `permissions: contents: read` + acciones fijadas a commit SHA de 40 caracteres + Security Gate activo. | `SEC-CI-001`<br>*Caso: tj-actions (CVE-2025-30066)* |
| **11** | **`MOD-11` Auditoría SHA-256 y Fail-Closed** (`/audit`) | `audit-integrity` y simulación de caída de DB | 1. Pulsar **🔍 Verificar Cadena SHA-256**.<br>2. En la barra superior, pulsar **Simular Fallo DB** e intentar ejecutar cualquier escenario.<br>3. Pulsar **Restaurar Auditoría**. | 1. Muestra **`INTEGRIDAD VERIFICADA (VALID)`** con todos los hashes encadenados desde `GENESIS`.<br>2. Al simular fallo de PostgreSQL, el estado pasa a **`AUDIT DEGRADED (FAIL-CLOSED)`** y bloquea toda ejecución mutable (`503`). | `SEC-LOG-001`<br>*OWASP A09:2021* |
| **12** | **`MOD-12` Centro de Alertas** (`/alerts`) | Deduplicación y Reconocimiento | Revisar las alertas agrupadas (`OccurrenceCount: xN`) y pulsar **✓ Reconocer Alerta** en cada una. | Las alertas pasan de `ACTIVE` a `ACKNOWLEDGED`, registrando `acknowledgedBy: presenter`, hora UTC y un nuevo `AuditEvent`. | Motor Determinista `SEC-*` |
| **13** | **`MOD-13` Evidencias Sanitizadas** (`/evidence`) | Verificación de Artefactos y Redacción | Inspeccionar los payloads JSON generados, su hash SHA-256 y la etiqueta `REAL (EJECUCIÓN LOCAL)` vs. `SIMULADO (HISTÓRICO)`. | Confirmar que ningún artefacto contiene tokens JWT ni secretos sin redactar (`SensitiveDataRedactor`). | NIST DevSecOps Artifacts |
| **14** | **`MOD-10` Checklist de Producción** (`/checklist`) | Validación de Cierre (`10/10`) | Marcar los **10 controles obligatorios de salida a producción**. | El indicador cambia de `0/10 PENDIENTE` a **`10/10 PRODUCTION READY`** y cada verificación queda auditada. | Cierre de Exposición |

---

## 6. Estructura del Repositorio

- `src/` — **Control Plane** (`Presentation.Web`, `Presentation.Api`, `Application`, `Domain`, `Infrastructure`, `Demo.Contracts`).
- `labs/` — **Demo Plane** (`Vulnerable.Api`, `Secure.Api`, `SyntheticData`).
- `tests/` — **5 Suites de Pruebas** (`Domain.Tests`, `Application.Tests`, `Architecture.Tests`, `Integration.Tests`, `EndToEnd.Tests`).
- `docs/` — **Ingeniería Documental** ([SRS.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/SRS.md), [USE-CASES.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/USE-CASES.md), [ARCHITECTURE.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/ARCHITECTURE.md), [API-DESIGN.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/API-DESIGN.md), [THREAT-MODEL.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/THREAT-MODEL.md), [LOGGING-POLICY.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/LOGGING-POLICY.md), [TEST-PLAN.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/TEST-PLAN.md), [TRACEABILITY-MATRIX.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/TRACEABILITY-MATRIX.md), [EVIDENCE-MATRIX.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/EVIDENCE-MATRIX.md), [RUNBOOK.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/RUNBOOK.md), [PRESENTATION-SCRIPT.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/PRESENTATION-SCRIPT.md), [DEFINITION-OF-DONE.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/DEFINITION-OF-DONE.md), [openapi.yaml](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/openapi.yaml), `ADR/ADR-001..004`).
- `features/` — **9 Especificaciones BDD Gherkin** en español (`hardening`, `swagger`, `ports`, `rate-limiting`, `authentication`, `dependencies`, `secrets`, `audit`, `alerts`).
- `evidence/` — Fixtures sintéticos y reportes congelados (`nuget-audit.json`, `dependency-check.json`, `sbom.spdx.json`, `trivy-image.json`).
- `docker/` y `compose.yaml` — Dockerfiles multietapa y topología aislada con PostgreSQL 17.
- `scripts/` — Scripts PowerShell de operación, pruebas, escaneo y exportación.

---

## 7. Estado de Fases

- [x] **F00** — Inicialización del repositorio
- [x] **F01** — Ingeniería documental
- [x] **F02** — Arquitectura base
- [x] **F03** — Auditoría y alertas (PostgreSQL + SignalR)
- [x] **F04** — Frontend y presentación
- [x] **F05** — Laboratorios de seguridad
- [x] **F06** — Docker e infraestructura
- [x] **F07** — DevSecOps y CI/CD
- [x] **F08** — Pruebas integrales
- [x] **F09** — Preparación de exposición


---

## 8. Ejecución Real por Módulo y Terminal Visual (`ScenarioTerminal.razor`)

La plataforma incluye una **terminal visual interactiva de sólo lectura (`IsEditable = false`)** por cada entorno (**Vulnerable** y **Seguro**). El navegador muestra el comando PowerShell equivalente (`ScenarioCommand`), pero envía únicamente `ScenarioId + Mode` a `POST /api/v1/executions`, donde `Presentation.Api` invoca los contenedores reales a través de las redes internas de Docker (`http://vulnerable-api:8080` y `http://secure-api:8080`) sin fallback silencioso:

| Módulo | Ejecutor Controlado | Qué Ejecuta Realmente | Origen Etiquetado |
| --- | --- | --- | --- |
| **MOD-02** | `HttpScenarioExecutor` | `GET /demo/error` contra `vulnerable-api:8080` y `secure-api:8080` (cuerpo y cabeceras HTTP reales: Stack Trace vs. RFC 9457 `ProblemDetails`) | `REAL (CONTENEDOR INTERNO)` |
| **MOD-03** | `ConfigurationAnalysisExecutor` | Análisis seguro de la topología declarada en `compose.yaml` (`127.0.0.1`, `internal: true`, PostgreSQL sin puerto host) | `ARTEFACTO LOCAL (CONFIG ANALYSIS)` |
| **MOD-04** | `HttpScenarioExecutor` | `GET /swagger/index.html` (`200 OK` en `vulnerable-api` vs. `404 Not Found` en `secure-api`) | `REAL (CONTENEDOR INTERNO)` |
| **MOD-05** | `BurstHttpScenarioExecutor` | 6 solicitudes HTTP reales a `/demo/rate-limit` (`200×6` en `vulnerable-api` vs. `200×5 + 429 Too Many Requests` en `secure-api`) | `REAL (CONTENEDOR INTERNO)` |
| **MOD-06** | `HttpScenarioExecutor` | Mismo JWT sintético (`aud=untrusted-external-client`) contra `GET /demo/protected` (`200 OK` en `vulnerable-api` vs. `401 Unauthorized` en `secure-api`) | `REAL (CONTENEDOR INTERNO)` |
| **MOD-07** | `ArtifactInspectionExecutor` | Inspección de reportes locales en `evidence/samples/` (`nuget-audit.json`, `dependency-check.json`, `sbom.spdx.json`, `trivy-image.json`) | `ARTEFACTO LOCAL (FIXTURE)` |
| **MOD-08** | `HttpScenarioExecutor` | `GET /demo/secret-status` (`appsettings.json` redactado vs. `/run/secrets/stripe_key` vía `ISecretProvider`) | `REAL (CONTENEDOR INTERNO)` |
| **MOD-09** | `ConfigurationAnalysisExecutor` | Análisis local de `.github/workflows/ci.yml` y `security.yml` (`permissions: contents: read` y SHA pinning de 40 caracteres) | `ARTEFACTO LOCAL (CONFIG ANALYSIS)` |
| **MOD-11** | `AuditIntegrityExecutor` | Verificación matemática en vivo de PostgreSQL y cadena de hashes SHA-256 desde `GENESIS` | `REAL (CONTENEDOR INTERNO)` |

---

## 9. Ejecución Manual desde el PowerShell de tu PC (Demostración en Vivo )

Debido a que los contenedores `vulnerable-api`, `secure-api` y `postgres-audit` viven dentro de redes privadas de Docker (`internal: true`, sin puertos expuestos a Windows por seguridad según **MOD-03**), desde el PowerShell de tu PC puedes demostrar la ejecución real de **dos maneras**:

### A. Compilar y ejecutar las 35 pruebas reales con .NET 10 CLI desde tu PowerShell

Abre PowerShell en la carpeta raíz del proyecto y ejecuta:

```powershell
# 1. Restaurar paquetes y compilar sin warnings ni errores
dotnet restore
dotnet build --no-restore

# 2. Ejecutar las 35 pruebas automatizadas (levanta servidores reales en memoria para Vulnerable.Api, Secure.Api y ControlPlane)
dotnet test --no-build --logger "console;verbosity=normal"

# 3. O probar individualmente la comparación HTTP real entre Vulnerable.Api y Secure.Api (Errores 500, Cabeceras, Swagger 200 vs 404, Rate Limit y JWT 200 vs 401):
dotnet test tests/Integration.Tests/Integration.Tests.csproj --no-build --filter "FullyQualifiedName~DemoPlaneServices_VulnerableVsSecure"

# 4. O probar individualmente un escenario específico en el Orquestador (ejemplo: secrets-management, rate-limiting, swagger-exposure):
dotnet test tests/Integration.Tests/Integration.Tests.csproj --no-build --filter "FullyQualifiedName~Orchestrator_ExecutesAll10Scenarios"
```

### B. Ejecutar en vivo cada módulo desde tu PowerShell contra los contenedores Docker levantados (`http://127.0.0.1:5080`)

Con `docker compose up -d` corriendo, el gateway `http://127.0.0.1:5080` encamina `/api/v1/*` hacia `Presentation.Api` dentro de la red interna de Docker. Copia y pega cualquiera de estos bloques en el **PowerShell de tu PC** para ver la salida real de los contenedores en tu consola:

```powershell
# Función auxiliar para invocar cualquier escenario en vivo desde el PowerShell de tu PC y ver su salida real:
function Invoke-LabScenario ([string]$ScenarioId, [string]$Mode) {
    $body = @{ scenarioId = $ScenarioId; mode = $Mode; presentationSessionId = [guid]::NewGuid() } | ConvertTo-Json
    $res = Invoke-RestMethod -Uri "http://127.0.0.1:5080/api/v1/executions" -Method POST -ContentType "application/json" -Body $body
    Write-Host "`n=== [$ScenarioId | $Mode] (HTTP: $($res.httpStatusObserved) | Origen: $($res.evidenceOrigin) | Regla: $($res.triggeredRuleId)) ===" -ForegroundColor Cyan
    Write-Host $res.terminalResult.standardOutput
    if ($res.terminalResult.standardError) { Write-Host $res.terminalResult.standardError -ForegroundColor Red }
}

# MOD-02: Hardening HTTP (Stack Trace + Server Kestrel vs. RFC 9457 ProblemDetails + nosniff)
Invoke-LabScenario "http-error-disclosure" "Vulnerable"
Invoke-LabScenario "http-error-disclosure" "Secure"

# MOD-03: Puertos y Redes Docker (Puertos 5101/5432 expuestos vs. redes internal:true)
Invoke-LabScenario "docker-exposed-ports" "Vulnerable"
Invoke-LabScenario "docker-exposed-ports" "Secure"

# MOD-04: Swagger UI en Producción (HTTP 200 OK vs. HTTP 404 Not Found)
Invoke-LabScenario "swagger-exposure" "Vulnerable"
Invoke-LabScenario "swagger-exposure" "Secure"

# MOD-05: Rate Limiting (Ráfaga de 6 peticiones reales: 200x6 vs. 200x5 + 429 Too Many Requests)
Invoke-LabScenario "rate-limiting" "Vulnerable"
Invoke-LabScenario "rate-limiting" "Secure"

# MOD-06: Autenticación JWT Bearer (Mismo token aud=untrusted-external-client: 200 OK vs. 401 Unauthorized)
Invoke-LabScenario "jwt-validation" "Vulnerable"
Invoke-LabScenario "jwt-validation" "Secure"

# MOD-07: Dependencias, SBOM y Supply Chain (CVSS 8.2 HIGH vs. 0 vulnerables + SPDX 2.3)
Invoke-LabScenario "dependency-vulnerability-scan" "Vulnerable"
Invoke-LabScenario "dependency-vulnerability-scan" "Secure"

# MOD-08: Gestión de Secretos (appsettings.json redactado vs. /run/secrets/stripe_key + ISecretProvider)
Invoke-LabScenario "secrets-management" "Vulnerable"
Invoke-LabScenario "secrets-management" "Secure"

# MOD-09: Pipeline CI/CD y Security Gates (Tag mutable @v1 vs. SHA Pinning 40 chars + contents:read)
Invoke-LabScenario "cicd-pipeline-gate" "Vulnerable"
Invoke-LabScenario "cicd-pipeline-gate" "Secure"

# MOD-11: Integridad Criptográfica SHA-256 en PostgreSQL
Invoke-LabScenario "audit-integrity" "Vulnerable"
Invoke-LabScenario "audit-integrity" "Secure"
```

### C. Probar todos los escenarios directamente con `curl.exe` (Funciona tanto con Docker Compose como en Modo Local/Offline)

En Windows PowerShell (usando `curl.exe -i` para ver cabeceras HTTP y cuerpo real):

```powershell
# 1. MOD-02: Errores HTTP 500 y Cabeceras (Stack Trace + X-Powered-By vs. RFC 9457 ProblemDetails + nosniff)
curl.exe -i http://127.0.0.1:5080/demo-plane/vulnerable/demo/error
curl.exe -i http://127.0.0.1:5080/demo-plane/secure/demo/error

# 2. MOD-04: Swagger UI y Documento OpenAPI 3.1 en Producción (200 OK vs. 404 Not Found)
curl.exe -i http://127.0.0.1:5080/demo-plane/vulnerable/swagger/index.html
curl.exe -i http://127.0.0.1:5080/demo-plane/vulnerable/openapi/v1.json
curl.exe -i http://127.0.0.1:5080/demo-plane/secure/swagger/index.html
curl.exe -i http://127.0.0.1:5080/demo-plane/secure/openapi/v1.json

# 3. MOD-05: Rate Limiting (6 peticiones seguidas con curl.exe: 200x6 en Vulnerable vs. 200x5 + 429 en Secure)
1..6 | ForEach-Object { Write-Host "--- Petición $_ (Vulnerable) ---"; curl.exe -s -o NUL -w "HTTP Status: %{http_code}`n" http://127.0.0.1:5080/demo-plane/vulnerable/demo/rate-limit }
1..6 | ForEach-Object { Write-Host "--- Petición $_ (Secure) ---"; curl.exe -i http://127.0.0.1:5080/demo-plane/secure/demo/rate-limit }

# 4. MOD-06: Autenticación JWT Bearer con audiencia externa no confiable (200 OK vs. 401 Unauthorized)
curl.exe -i http://127.0.0.1:5080/demo-plane/vulnerable/demo/protected
curl.exe -i http://127.0.0.1:5080/demo-plane/secure/demo/protected

# 5. MOD-08: Gestión de Secretos (appsettings.json vs. /run/secrets/stripe_key + ISecretProvider)
curl.exe -i http://127.0.0.1:5080/demo-plane/vulnerable/demo/secret-status
curl.exe -i http://127.0.0.1:5080/demo-plane/secure/demo/secret-status

# 6. MOD-11: Verificación en vivo de la cadena de hashes SHA-256 en PostgreSQL
curl.exe -i http://127.0.0.1:5080/api/v1/audit/integrity
```
*(Nota: Si estás en **Modo Local sin Docker — Opción A**, también puedes apuntar `curl.exe -i` directamente a `http://127.0.0.1:5101/demo/error` para `Vulnerable.Api` y `http://127.0.0.1:5102/demo/error` para `Secure.Api`).*
