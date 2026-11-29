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
| Contenedores y Aislamiento | Docker Compose, Nginx TLS y redes `internal: true` |
| Pruebas y BDD | xUnit, `WebApplicationFactory`, Gherkin (`features/*.feature`) |

---

## 3. Validación Automatizada de Desarrollo

Estas pruebas validan el código durante el desarrollo y son independientes de la demostración manual con `curl.exe` de la sección 9. La primera restauración de paquetes puede requerir Internet; para la exposición offline se deben utilizar imágenes Docker previamente construidas.

### 3.1 Verificar el entorno y compilar la solución

```powershell
dotnet --version          # Debe mostrar 10.0.404
dotnet restore
dotnet build --no-restore # Compila con TreatWarningsAsErrors=true (0 warnings, 0 errors)
```

### 3.2 Ejecutar todas las suites de pruebas

```powershell
dotnet test --no-build --logger "console;verbosity=normal"
```

Al finalizar, `Directory.Solution.targets` imprime un resumen de las cinco suites y sus 35 pruebas esperadas. Para obtener además el nombre y resultado de cada prueba agrupados al final, utiliza:

```powershell
./scripts/test-all.ps1
```

El script funciona offline por defecto: reutiliza los binarios existentes y ejecuta las cinco suites sin restaurar paquetes. Para recompilar antes de probar, utiliza `-Build`. Solo en la preparación inicial, con acceso a NuGet, se debe solicitar la restauración explícitamente; `-Restore` también compila:

```powershell
./scripts/test-all.ps1 -Build
./scripts/test-all.ps1 -Restore
```

Los reportes TRX quedan en `TestResults/<fecha-hora>/` (ignorado por Git). Estas pruebas no levantan Docker, no ejecutan `curl.exe` y no abren un navegador.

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

# 5. Pruebas End-to-End y Validación de Infraestructura (portada + 14 módulos, Docker Compose y SHA pinning CI/CD)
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

## 4. Cómo levantar la aplicación interactiva (SOC UI)

Primero genera la CA local y el certificado TLS. Este paso no requiere OpenSSL ni Internet:

```powershell
./scripts/generate-lab-certificates.ps1
```

Si Windows bloquea scripts por `ExecutionPolicy`, no cambies la política global; ejecuta, por ejemplo:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/start-lab.ps1
```

### Opción A — Procesos .NET locales y pruebas directas con `curl.exe`

Todos los procesos se vinculan exclusivamente a loopback. Abre cinco terminales desde la raíz del repositorio:

1. **Cloud Emulator (`5103`) — Secret Manager y servidor de backup simulado:**
   ```powershell
   dotnet run --project labs/CloudEmulator.Api/CloudEmulator.Api.csproj --urls "http://127.0.0.1:5103"
   ```
2. **Vulnerable.Api (`5101`):**
   ```powershell
   dotnet run --project labs/Vulnerable.Api/Vulnerable.Api.csproj --urls "http://127.0.0.1:5101"
   ```
3. **Secure.Api (`5102`):**
   ```powershell
   dotnet run --project labs/Secure.Api/Secure.Api.csproj --urls "http://127.0.0.1:5102"
   ```
4. **Presentation.Api (`5100`):**
   ```powershell
   dotnet run --project src/Presentation.Api/Presentation.Api.csproj --urls "http://127.0.0.1:5100"
   ```
5. **Presentation.Web (`5080` HTTP y `5443` HTTPS):**
   ```powershell
   $env:ASPNETCORE_Kestrel__Certificates__Default__Path=(Resolve-Path "artifacts/tls/server.pfx")
   $env:ASPNETCORE_Kestrel__Certificates__Default__Password="SYNTHETIC_TLS_PFX_PASS_FOR_CLASSROOM_ONLY"
   dotnet run --project src/Presentation.Web/Presentation.Web.csproj --urls "http://127.0.0.1:5080;https://localhost:5443"
   ```

Abre `https://localhost:5443`. Para validación no interactiva usa la CA del laboratorio:

```powershell
curl.exe --cacert artifacts/tls/ca.crt https://localhost:5443/health/live
```

Si el `curl.exe` de Windows usa una versión de Schannel que no admite correctamente `--cacert`, usa la verificación equivalente sin instalar la CA:

```powershell
dotnet run --project tools/LabTlsVerifier/LabTlsVerifier.csproj -c Release -- https://localhost:5443/health/live artifacts/tls/ca.crt
```

### Opción B — Docker Compose con Nginx, PostgreSQL y redes internas

```powershell
./scripts/start-lab.ps1

# HTTP:  http://127.0.0.1:5080
# HTTPS: https://localhost:5443
curl.exe --cacert artifacts/tls/ca.crt https://localhost:5443/health/live

./scripts/stop-lab.ps1
```

En Docker, Nginx es el único servicio publicado y solo en loopback (`5080`/`5443`). `Presentation.Api`, PostgreSQL, ambos Demo Plane y `CloudEmulator.Api` permanecen en redes `internal:true`. El emulador usa exclusivamente secretos ficticios y representa un Secret Manager/servidor remoto para fines académicos; no pretende ser una nube real.

### Verificación del checklist y respaldo

```powershell
# Ejecutar las 10 comprobaciones y generar artifacts/checklist/latest.json
./scripts/verify-production-checklist.ps1 -Mode Docker
# o: ./scripts/verify-production-checklist.ps1 -Mode Local

# Crear backup sanitizado y ejecutar simulacro de restauración
./scripts/backup-control-plane.ps1 -Mode Docker
```

El control de dependencias realiza `dotnet restore` para consultar la información vigente de vulnerabilidades de NuGet y, por tanto, requiere Internet durante esta verificación. Los respaldos Docker permanecen en el volumen `cloud_backup_storage` (`/app/data/backups`); en ejecución local se almacenan bajo `labs/CloudEmulator.Api/bin/<Configuración>/net10.0/artifacts/backups/`.

Luego abre `/checklist` y pulsa **Aplicar reporte verificado**. Los controles no se pueden marcar manualmente.

---

## 5. Orden Recomendado para Probar los Escenarios en la Presentación

Al abrir la interfaz web (`http://127.0.0.1:5080`), recorre los módulos en el siguiente orden desde el menú lateral izquierdo (o con los botones **◀ Ant.** / **Sig. ▶** y **📽️ Modo Proyector** en la barra superior):

| Orden | Módulo y Ruta | Escenario a Probar (`IDemoScenario`) | Qué Hacer en Pantalla | Resultado Esperado (Antes vs. Después) | Regla / Caso Real |
| --- | --- | --- | --- | --- | --- |
| **1** | **`MOD-00` Introducción** (`/introduction`) | Contextualización | Revisar objetivos OWASP A05/A06/A09, verificar el badge verde **`● LAB READY`** en la barra superior y activar **📽️ Modo Proyector**. | La UI cambia a formato de exposición y la consola inferior de eventos queda activa. | McHire/Paradox & Asahi |
| **2** | **`MOD-01` Arquitectura** (`/architecture`) | Frontera Control Plane vs. Demo Plane | Inspeccionar el diagrama interactivo que separa `Presentation.Web` / `Presentation.Api` / `PostgreSQL` de `Vulnerable.Api` / `Secure.Api`. | Confirmar que no existen endpoints de comandos arbitrarios, solo estrategias `IDemoScenario`. | NIST SP 800-218 |
| **3** | **`MOD-02` Hardening HTTP** (`/hardening`) | `http-error-disclosure` | Pulsar **▶ Ejecutar Vulnerable**, luego **✓ Ejecutar Seguro** (o **⇄ Comparar Antes / Después**). | **Vulnerable:** `HTTP 500` con stack trace `System.InvalidOperationException`, `Database=demo-db` y cabeceras `Server: Kestrel`.<br>**Seguro:** `HTTP 500` `application/problem+json` (RFC 9457) sanitizado + `X-Content-Type-Options: nosniff`. | `SEC-HTTP-001` / `SEC-HTTP-002`<br>*Caso: McHire / Paradox (2025)* |
| **4** | **`MOD-03` Puertos y Redes Docker** (`/ports`) | `docker-exposed-ports` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** El análisis local identifica una variante insegura que publicaría las APIs y PostgreSQL al host.<br>**Seguro:** Solo `127.0.0.1:5080` está publicado; PostgreSQL y APIs permanecen en redes `internal: true`. | `SEC-PORT-001` / `SEC-DB-001`<br>*Caso: Asahi Group (2025–2026)* |
| **5** | **`MOD-04` Swagger en Producción** (`/swagger`) | `swagger-exposure` | Pulsar **▶ Ejecutar Vulnerable** y luego **✓ Ejecutar Seguro**. | **Vulnerable:** `HTTP 200 OK` con Swagger UI habilitado en perfil `Production`.<br>**Seguro:** `HTTP 404 Not Found` en runtime productivo conservando el contrato versionado en `docs/openapi.yaml`. | `SEC-SWAGGER-001`<br>*Política OpenAPI Prod* |
| **6** | **`MOD-05` Rate Limiting** (`/rate-limiting`) | `rate-limiting` | Pulsar **▶ Ejecutar Vulnerable** (Varias veces para probar deduplicación) y luego **✓ Ejecutar Seguro**. | **Vulnerable:** 6 de 6 solicitudes devuelven `200 OK` sin límite.<br>**Seguro:** Solicitudes 1..5 devuelven `200 OK` y la **6.ª solicitud devuelve `429 Too Many Requests`** (`FixedWindowLimiter` 5 req / 10 s). | `SEC-RATE-001`<br>*Entregable Lab 1* |
| **7** | **`MOD-06` JWT y escalada de privilegios — Stripe sintético** (`/authentication`) | `jwt-validation` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** un `Customer` con `scope=catalog.read` compra una tarjeta de regalo sintética de USD 25 (`201 Created`) sin poseer `giftcards.purchase`.<br>**Seguro:** bloquea la operación con **`403 Forbidden`** antes de procesar el pago. | `SEC-AUTH-001`<br>*Caso: PingCAP (Oct 2026) / Lab 1* |
| **8** | **`MOD-07` Dependencias y SBOM** (`/dependencies`) | `dependency-vulnerability-scan` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** `Example.Package 1.2.3` (CVSS `8.2` HIGH) bloquea el Security Gate.<br>**Seguro:** `dotnet package list --vulnerable --include-transitive`, Dependency-Check, SBOM SPDX y Trivy en `PASS`. | `SEC-DEP-001`<br>*Casos: Axios & TanStack (2026)* |
| **9** | **`MOD-08` Gestión de Secretos** (`/secrets`) | `secrets-management` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** Detecta la clave ficticia en `appsettings.json` y la redacta.<br>**Seguro:** `Secure.Api` autentica su identidad contra `CloudEmulator.Api`, obtiene la versión en runtime y la UI solo recibe metadata (`valueExposed=false`). | `SEC-SECRET-001`<br>*Caso: Cloudflare / Salesloft (2025)* |
| **10** | **`MOD-09` Pipeline CI/CD** (`/pipeline`) | `cicd-pipeline-gate` | Pulsar **⇄ Comparar Antes / Después**. | **Vulnerable:** Acción de tercero con tag mutable (`@v1`) y sin permisos mínimos.<br>**Seguro:** `permissions: contents: read` + acciones fijadas a commit SHA de 40 caracteres + Security Gate activo. | `SEC-CI-001`<br>*Caso: tj-actions (CVE-2025-30066)* |
| **11** | **`MOD-11` Auditoría SHA-256 y Fail-Closed** (`/audit`) | `audit-integrity` y simulación de caída de DB | 1. Pulsar **🔍 Verificar Cadena SHA-256**.<br>2. En la barra superior, pulsar **Simular Fallo DB** e intentar ejecutar cualquier escenario.<br>3. Pulsar **Restaurar Auditoría**. | 1. Muestra **`INTEGRIDAD VERIFICADA (VALID)`** con todos los hashes encadenados desde `GENESIS`.<br>2. Al simular fallo de PostgreSQL, el estado pasa a **`AUDIT DEGRADED (FAIL-CLOSED)`** y bloquea toda ejecución mutable (`503`). | `SEC-LOG-001`<br>*OWASP A09:2021* |
| **12** | **`MOD-12` Centro de Alertas** (`/alerts`) | Deduplicación y Reconocimiento | Revisar las alertas agrupadas (`OccurrenceCount: xN`) y pulsar **✓ Reconocer Alerta** en cada una. | Las alertas pasan de `ACTIVE` a `ACKNOWLEDGED`, registrando `acknowledgedBy: presenter`, hora UTC y un nuevo `AuditEvent`. | Motor Determinista `SEC-*` |
| **13** | **`MOD-13` Evidencias Sanitizadas** (`/evidence`) | Verificación de Artefactos y Redacción | Inspeccionar los payloads JSON generados, su hash SHA-256 y la etiqueta `REAL (EJECUCIÓN LOCAL)` vs. `SIMULADO (HISTÓRICO)`. | Confirmar que ningún artefacto contiene tokens JWT ni secretos sin redactar (`SensitiveDataRedactor`). | NIST DevSecOps Artifacts |
| **14** | **`MOD-10` Checklist de Producción** (`/checklist`) | Validación de Cierre (`10/10`) | Ejecutar `verify-production-checklist.ps1` y pulsar **Aplicar reporte verificado**. | Solo un reporte válido con diez resultados `PASS` produce **`10/10 PRODUCTION READY`**; cada aplicación queda auditada. | Cierre de Exposición |

---

## 6. Estructura del Repositorio

- `src/` — **Control Plane** (`Presentation.Web`, `Presentation.Api`, `Application`, `Domain`, `Infrastructure`, `Demo.Contracts`).
- `labs/` — **Demo Plane y servicios simulados offline** (`Vulnerable.Api`, `Secure.Api`, `CloudEmulator.Api`, `SyntheticData`).
- `tests/` — **5 Suites de Pruebas** (`Domain.Tests`, `Application.Tests`, `Architecture.Tests`, `Integration.Tests`, `EndToEnd.Tests`).
- `docs/` — **Ingeniería documental**: [índice](docs/README.md), [SRS](docs/SRS.md), [arquitectura](docs/ARCHITECTURE.md), [casos de uso](docs/USE-CASES.md), [plan de pruebas](docs/TEST-PLAN.md), [matriz de evidencias](docs/EVIDENCE-MATRIX.md), [runbook](docs/RUNBOOK.md), [guion](docs/PRESENTATION-SCRIPT.md), [OpenAPI](docs/openapi.yaml) y `ADR-001..005`.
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
| **MOD-06** | `HttpScenarioExecutor` | Mismo JWT sintético de bajo privilegio contra `POST /demo/gift-cards/purchase` (`201 Created` en `vulnerable-api` vs. `403 Forbidden` en `secure-api`) | `REAL (CONTENEDOR INTERNO)` |
| **MOD-07** | `ArtifactInspectionExecutor` | Fixture offline reproducible basada en los reportes versionados de `evidence/samples/`; no consulta NuGet, NVD ni registros externos durante la exposición | `ARTEFACTO LOCAL (FIXTURE)` |
| **MOD-08** | `HttpScenarioExecutor` | `GET /demo/secret-status` (`appsettings.json` redactado vs. Secret Manager local autenticado, versionado y sin exponer el valor al navegador) | `REAL (CONTENEDOR INTERNO)` |
| **MOD-09** | `ConfigurationAnalysisExecutor` | Análisis local de `.github/workflows/ci.yml` y `security.yml` (`permissions: contents: read` y SHA pinning de 40 caracteres) | `ARTEFACTO LOCAL (CONFIG ANALYSIS)` |
| **MOD-11** | `AuditIntegrityExecutor` | Verificación matemática en vivo de PostgreSQL y cadena de hashes SHA-256 desde `GENESIS` | `REAL (CONTENEDOR INTERNO)` |

---

## 9. Pruebas manuales 100% offline con `curl.exe`

Estas pruebas no consultan Internet. Utiliza el bloque correspondiente a la forma en que levantaste el laboratorio en la sección 4:

- **Opción A — .NET local:** `curl.exe` accede directamente a `5101` (Vulnerable), `5102` (Secure) y `5100` (Control API).
- **Opción B — Docker Compose:** `curl.exe` accede únicamente al gateway `5080`; la Control API invoca los contenedores mediante las redes privadas de Docker.

> En Windows PowerShell se utiliza `--%` para que PowerShell no modifique las comillas del JSON. No se utiliza `Invoke-WebRequest`, `Invoke-RestMethod`, una función PowerShell ni `docker compose exec` para ejecutar las pruebas.

### 9.1 Opción A — Pruebas directas con los procesos .NET locales

Ejecuta estos comandos después de iniciar las cinco terminales de la opción A. Las respuestas provienen directamente de los servicios locales:

```powershell
# Salud de Vulnerable.Api, Secure.Api y Control API
curl.exe -i http://127.0.0.1:5101/health/live
curl.exe -i http://127.0.0.1:5102/health/live
curl.exe -i http://127.0.0.1:5100/health/ready

# MOD-02 — Error y cabeceras
curl.exe -i http://127.0.0.1:5101/demo/error
curl.exe -i http://127.0.0.1:5102/demo/error

# MOD-03 — Análisis de topología y exposición de puertos en la configuración del laboratorio
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"docker-exposed-ports\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"docker-exposed-ports\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions

# MOD-04 — Swagger en Production
curl.exe -i http://127.0.0.1:5101/swagger/index.html
curl.exe -i http://127.0.0.1:5102/swagger/index.html

# MOD-05 — Cada bloque ejecuta 6 solicitudes HTTP reales consecutivas
1..6 | ForEach-Object { Write-Host "`n--- Vulnerable $_/6 ---"; curl.exe -i http://127.0.0.1:5101/demo/rate-limit }
1..6 | ForEach-Object { Write-Host "`n--- Secure $_/6 ---"; curl.exe -i http://127.0.0.1:5102/demo/rate-limit }

# MOD-06 — Escalada funcional con JWT válido y compra Stripe sintética
# Vulnerable omite el scope y crea la compra (201); Secure exige giftcards.purchase (403).
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"jwt-validation\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"jwt-validation\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions

# MOD-07 — Dependencias, SBOM y Supply Chain (fixture offline reproducible)
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"dependency-vulnerability-scan\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"dependency-vulnerability-scan\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions

# MOD-08 — Origen del secreto sintético y metadata del Secret Manager
curl.exe -i http://127.0.0.1:5101/demo/secret-status
curl.exe -i http://127.0.0.1:5102/demo/secret-status
curl.exe -i -H "X-Lab-Service-Identity: SYNTHETIC_CLOUD_EMULATOR_IDENTITY_FOR_CLASSROOM_ONLY" http://127.0.0.1:5103/v1/secrets/stripe-key/metadata

# MOD-09 — Pipeline CI/CD: tag mutable y permisos amplios vs. SHA pinning y mínimo privilegio
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"cicd-pipeline-gate\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"cicd-pipeline-gate\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5100/api/v1/executions

# MOD-10 — Checklist de salida a producción (ejecución manual desde la raíz del repositorio)
# Entrar a la carpeta del reporte y crear latest.json antes de ejecutar el verificador
New-Item -ItemType Directory -Force -Path ".\artifacts\checklist" | Out-Null
Push-Location ".\artifacts\checklist"
'{}' | Set-Content -Path ".\latest.json" -Encoding UTF8
Pop-Location

# Ejecutar los 10 controles locales; el script reemplaza latest.json con el reporte real
./scripts/verify-production-checklist.ps1 -Mode Local

# Consultar el reporte y aplicar sus estados PASS/FAIL en el frontend
curl.exe -i http://127.0.0.1:5100/api/v1/checklist/verification-report
curl.exe -i -X POST http://127.0.0.1:5100/api/v1/checklist/apply-verification
```

Para los demás escenarios de configuración, artefactos y auditoría utiliza los mismos `POST /api/v1/executions` de la sección 9.3, sustituyendo `http://127.0.0.1:5080` por `http://127.0.0.1:5100`.

### 9.2 Opción B — Verificar el gateway y el catálogo de Docker

En Docker ningún servicio interno publica sus puertos al host. El gateway `5080` recibe el `curl` y la Control API realiza la invocación interna correspondiente.

```powershell
curl.exe -i http://127.0.0.1:5080/health/live
curl.exe -i http://127.0.0.1:5080/api/v1/scenarios
```

### 9.3 Opción B — Ejecutar los escenarios Vulnerable y Secure

Cada respuesta incluye `httpStatusObserved`, `evidenceOrigin`, `terminalResult`, `correlationId` y la regla de seguridad disparada. La sesión utilizada es sintética y local.

```powershell
# MOD-02 — Error HTTP: Stack Trace vs. RFC 9457 ProblemDetails
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"http-error-disclosure\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"http-error-disclosure\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-02 — Cabeceras divulgativas vs. cabeceras endurecidas
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"http-security-headers\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"http-security-headers\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-03 — Topología Docker y aislamiento de puertos
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"docker-exposed-ports\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"docker-exposed-ports\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-04 — Swagger en Production: HTTP 200 vs. HTTP 404
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"swagger-exposure\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"swagger-exposure\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-05 — Cada POST ordena al BurstHttpScenarioExecutor enviar 6 GET reales al contenedor seleccionado
# Vulnerable: 200 x 6. Secure: 200 x 5 + 429 en la sexta solicitud.
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"rate-limiting\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"rate-limiting\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-06 — Customer sin giftcards.purchase: compra creada (201) vs. bloqueada (403)
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"jwt-validation\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"jwt-validation\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-07 — Dependencias y SBOM mediante fixture offline reproducible
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"dependency-vulnerability-scan\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"dependency-vulnerability-scan\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-08 — Secreto en configuración vs. Secret Manager local
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"secrets-management\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"secrets-management\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-09 — Tag mutable y permisos débiles vs. SHA pinning y mínimo privilegio
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"cicd-pipeline-gate\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"cicd-pipeline-gate\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions

# MOD-11 — Comparación no destructiva: copia alterada en memoria vs. cadena real válida
# Estos dos POST no modifican PostgreSQL. Para alterar una fila real use la sección 9.5.
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"audit-integrity\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"audit-integrity\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
```

### 9.4 Opción B — Consultar la evidencia generada

```powershell
curl.exe -i http://127.0.0.1:5080/api/v1/audit/integrity
curl.exe -i http://127.0.0.1:5080/api/v1/audit/events
curl.exe -i http://127.0.0.1:5080/api/v1/alerts
curl.exe -i http://127.0.0.1:5080/api/v1/evidence
curl.exe -o audit-events.json "http://127.0.0.1:5080/api/v1/audit/events/download?format=json"
curl.exe -o audit-events.csv "http://127.0.0.1:5080/api/v1/audit/events/download?format=csv"
```

Las llamadas directas con `curl.exe` o Postman a `5101/5102` se registran como `DirectHttpRequestObserved` siempre que `Presentation.Api` esté activo en `5100`. En `MOD-11`, pulse **Actualizar bitácora** para cargar eventos creados fuera del frontend; los botones **Descargar JSON/CSV** exportan la cadena sanitizada completa.

### 9.5 Alterar un registro real y comprobar la cadena SHA-256

Esta prueba controlada modifica la acción del último `AuditEvent` almacenado en PostgreSQL y conserva su `RecordHash` original. No modifica un clon: la verificación posterior debe detectar la discrepancia real.

```powershell
# Docker: primero crea un evento; después altera el último registro real.
curl.exe --% -i -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"audit-integrity\",\"mode\":\"Secure\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions
curl.exe -i -X POST -H "X-Lab-Confirmation: ALTERAR-AUDITORIA" http://127.0.0.1:5080/api/v1/audit/tamper-demo
curl.exe -i http://127.0.0.1:5080/api/v1/audit/integrity

# Local: la misma prueba contra Presentation.Api en 5100.
curl.exe -i -X POST -H "X-Lab-Confirmation: ALTERAR-AUDITORIA" http://127.0.0.1:5100/api/v1/audit/tamper-demo
curl.exe -i http://127.0.0.1:5100/api/v1/audit/integrity

# Recuperación Docker: elimina la cadena alterada y reinicializa el laboratorio.
curl.exe -i -X POST -H "Content-Type: application/json" --data "{}" http://127.0.0.1:5080/api/v1/lab/reset
```

Resultado esperado: `isValid: false`, `brokenAtSequenceNumber` con el registro alterado y una alerta crítica `SEC-LOG-001`. El endpoint requiere una cabecera de confirmación y existe exclusivamente para esta demostración local.

En la opción B, `curl.exe` nunca accede directamente a los contenedores internos. La única superficie publicada es Nginx en `127.0.0.1:5080` (HTTP) y `127.0.0.1:5443` (HTTPS); `Presentation.Api` ejecuta la estrategia registrada y devuelve salida sanitizada. No se utiliza `docker compose exec`.

### 9.6 Evidencias Sanitizadas y Exportaciones (`MOD-13`) — Descarga y Verificación SHA-256

> **Nota importante sobre `curl.exe`:** Usa **`-o evidence.json`** (con `-o` minúscula para indicar el nombre del archivo) o **`-OJ`** (para que `curl.exe` tome el nombre `.json` de la cabecera `Content-Disposition`). Si usas solo `-O` mayúscula sin `-J`, `curl` llamará al archivo `download` por ser la última palabra de la URL.

#### Opción 1 — Automática en PowerShell (toma el `<ID>` más reciente, descarga `evidence.json` y verifica su `SHA-256`)

```powershell
# 1. Consultar la última evidencia registrada en PostgreSQL (o genera una si aún no hay)
$evList = Invoke-RestMethod "http://127.0.0.1:5080/api/v1/evidence"
if (-not $evList) {
    curl.exe --% -s -H "Content-Type: application/json" --data-raw "{\"scenarioId\":\"secrets-management\",\"mode\":\"Vulnerable\",\"presentationSessionId\":\"11111111-1111-1111-1111-111111111111\"}" http://127.0.0.1:5080/api/v1/executions | Out-Null
    $evList = Invoke-RestMethod "http://127.0.0.1:5080/api/v1/evidence"
}
$ev = $evList[0]

# 2. Crear carpetas artifacts/exports y artifacts/logs y descargar los archivos ahí con curl.exe
New-Item -ItemType Directory -Force -Path .\artifacts\exports, .\artifacts\logs | Out-Null
$jsonPath = ".\artifacts\exports\$($ev.id).json"
$csvPath  = ".\artifacts\exports\$($ev.id).csv"
curl.exe -s -o $jsonPath "http://127.0.0.1:5080/api/v1/evidence/$($ev.id)/download"
curl.exe -s -o $csvPath  "http://127.0.0.1:5080/api/v1/evidence/$($ev.id)/download?format=csv"
curl.exe -s -o .\artifacts\logs\audit-events.json "http://127.0.0.1:5080/api/v1/audit/events/download?format=json"
curl.exe -s -o .\artifacts\logs\audit-events.csv  "http://127.0.0.1:5080/api/v1/audit/events/download?format=csv"

# 3. Verificar el hash SHA-256 con Get-FileHash y compararlo con el hash de PostgreSQL
Write-Host "Archivos guardados en: $jsonPath, $csvPath y .\artifacts\logs\" -ForegroundColor Green
Get-FileHash $jsonPath -Algorithm SHA256
Write-Host "SHA-256 esperado en PostgreSQL: $($ev.artifactHashSha256.ToUpper())" -ForegroundColor Cyan
```

#### Opción 2 — Manual con `curl.exe` reemplazando `<ID>` (por ejemplo, copiando el ID desde `http://127.0.0.1:5080/evidence`)

```powershell
# Ver la lista de IDs disponibles y su artifactHashSha256:
curl.exe http://127.0.0.1:5080/api/v1/evidence

# Descargar guardándolo como evidence.json (con -o minúscula):
curl.exe -o .\evidence.json "http://127.0.0.1:5080/api/v1/evidence/<ID>/download"

# O descargar conservando el nombre oficial del servidor (ev-<escenario>-<modo>-<hash>.json) usando -OJ:
curl.exe -OJ "http://127.0.0.1:5080/api/v1/evidence/<ID>/download"

# Calcular el hash SHA-256 del archivo descargado:
Get-FileHash .\evidence.json -Algorithm SHA256
```

#### Opción 3 — Exportar el paquete completo de evidencias offline (`artifacts/exports/`)

```powershell
./scripts/export-evidence.ps1
```
