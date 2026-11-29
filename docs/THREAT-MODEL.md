# Modelo de Amenazas (Threat Model) — VigilantesDelDespliegue

## 1. Alcance y Activos a Proteger

Dado que **VigilantesDelDespliegue** es un simulador educativo que incluye configuraciones deliberadamente inseguras para fines académicos, el modelo de amenazas tiene un objetivo doble:
1. **Proteger la máquina anfitriona del estudiante/presentador y la red local (universidad/aula)** para que ningún servicio del *Demo Plane* pueda ser alcanzado desde el exterior ni abusado para ejecutar comandos arbitrarios.
2. **Proteger la integridad del *Control Plane* y del repositorio** para que no existan credenciales reales, PII ni pérdida de trazabilidad en la auditoría.

### Activos Críticos
- **ACT-01:** Máquina anfitriona donde se ejecuta Docker y .NET 10.
- **ACT-02:** Control Plane (`Presentation.Web`, `Presentation.Api`, `ScenarioOrchestrator`).
- **ACT-03:** Base de datos de auditoría en PostgreSQL y cadena de hashes SHA-256 (`audit_events`).
- **ACT-04:** Repositorio de código fuente y artefactos de evidencia (`evidence/`).
- **ACT-05:** Contenedores demostrativos del Demo Plane (`Vulnerable.Api`, `Secure.Api`).

---

## 2. Fronteras de Confianza (Trust Boundaries)

1. **TB-01 — Red Externa / Red del Aula vs. Loopback del Host (`127.0.0.1`):** Ningún servicio debe escuchar hacia la Wi-Fi/LAN. En Docker, solo Nginx publica `127.0.0.1:5080` y `127.0.0.1:5443`; el resto opera en redes internas.
2. **TB-02 — Navegador del Presentador vs. Control API (`/api/v1`):** Todas las acciones mutables requieren autorización (`Presenter`/`Admin`), clave de idempotencia y validación de máquina de estados.
3. **TB-03 — Control Plane vs. Demo Plane (Red interna Docker):** `Vulnerable.Api` y `Secure.Api` residen en redes internas de Docker (`demo-vulnerable`, `demo-secure` con `internal: true`). Solo el `ScenarioOrchestrator` interactúa con ellos mediante estrategias cerradas `IDemoScenario`.
4. **TB-04 — Subsistema de Auditoría vs. Almacenamiento / Exportación:** Todo dato que entra a PostgreSQL o sale como evidencia descargable atraviesa la frontera de sanitización (`SensitiveDataRedactor`).
5. **TB-05 — Carga de trabajo vs. Cloud Emulator:** `Secure.Api` y `Presentation.Api` usan una identidad sintética para acceder a secretos y backups. El valor del secreto nunca se reenvía al navegador y los backups que lo contengan son rechazados.

---

## 3. Análisis STRIDE y Mitigaciones

| ID | Categoría STRIDE | Amenaza Identificada | Componente Afectado | Control Preventivo / Detectivo (Mitigación) | Requisito / Regla |
| --- | --- | --- | --- | --- | --- |
| **TM-01** | **S**poofing (Suplantación) | Uso de un token JWT alterado, expirado o emitido para otra audiencia para invocar endpoints protegidos. | `Presentation.Api`, `Secure.Api` | Validación estricta de firma criptográfica, `Issuer`, `Audience` y `Lifetime` en middleware JWT Bearer; rechazo con `401 Unauthorized` y alerta `SEC-AUTH-001`. | RF-12, RNF-01, `SEC-AUTH-001` |
| **TM-02** | **T**ampering (Manipulación) | Alteración o borrado manual de registros en la tabla `audit_events` de PostgreSQL para ocultar acciones o cambiar evidencias. | PostgreSQL (`audit_events`) | Encadenamiento criptográfico `RecordHash = SHA256(CanonicalEventJson + PreviousHash)`. El verificador `/api/v1/audit/integrity` detecta cualquier ruptura y dispara `SEC-LOG-001`. | RF-08, UC-11, RNF-05, `SEC-LOG-001` |
| **TM-03** | **R**epudiation (Repudio) | Ejecución de escenarios o reinicios sin dejar rastro de quién, cuándo y bajo qué sesión/correlación ocurrió, o ejecución mientras la BD de auditoría está caída. | `ScenarioOrchestrator`, PostgreSQL | Separación de `OperationalLog` y `AuditEvent`. Comportamiento **fail-closed**: si PostgreSQL falla, se bloquean las acciones mutables y la UI muestra `AUDIT DEGRADED`. | RF-07, RNF-04, RNF-06, `SEC-LOG-001` |
| **TM-04** | **I**nformation Disclosure (Fuga de Información) | Filtración de stack traces, cabeceras de servidor, Swagger UI en producción o registro accidental de tokens JWT / claves en logs y archivos exportados. | `Vulnerable.Api` (demostrado), `Control Plane` (mitigado) | Uso de RFC 9457 `ProblemDetails` en el Control Plane y en `Secure.Api`; `SensitiveDataRedactor` en auditoría; uso exclusivo de secretos sintéticos (`sk_test_FAKE_FOR_CLASSROOM_ONLY`). | RF-04, RF-05, RF-13, RNF-01, RNF-12, `SEC-HTTP-001`, `SEC-SECRET-001` |
| **TM-05** | **D**enial of Service (Denegación de Servicio) | Ráfagas de solicitudes o doble clic en ejecución de escenarios que saturen el laboratorio durante la exposición en vivo. | `Presentation.Api`, `Secure.Api`, `ScenarioOrchestrator` | Middleware `FixedWindowLimiter` (`429 Too Many Requests`), cabecera `Idempotency-Key` y bloqueo de concurrencia en la máquina de estados (`409 Conflict`). | RF-04, RF-12, RNF-06, `SEC-RATE-001` |
| **TM-06** | **E**levation of Privilege / Remote Command Execution | Abuso de la interfaz web como consola genérica para enviar payloads arbitrarios o atacar hosts externos, o exposición del contenedor vulnerable en la red del campus. | `ScenarioOrchestrator`, Docker Compose | Prohibición de endpoints de comando libre; patrón estrategia `IDemoScenario` con destinos fijos; `internal: true` en redes Docker, binding a `127.0.0.1` y perfiles opcionales (`profiles: ["vulnerable"]`). | RF-04, RNF-01, RNF-02, `SEC-PORT-001`, `SEC-DB-001` |
| **TM-07** | Supply Chain Compromise | Introducción de paquetes NuGet vulnerables o GitHub Actions de terceros modificadas maliciosamente por tags mutables. | Repositorio y Pipeline CI/CD | Auditoría con `dotnet package list --vulnerable --include-transitive`, OWASP Dependency-Check, Trivy, permisos `contents: read` en `GITHUB_TOKEN` y acciones fijadas a commit SHA completo. | RF-11, RNF-01, `SEC-DEP-001`, `SEC-CI-001` |
