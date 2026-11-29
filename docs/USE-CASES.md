# Especificación de Casos de Uso — VigilantesDelDespliegue

## 1. Actores del Sistema

| Actor | Rol Técnico | Responsabilidades |
| --- | --- | --- |
| **Presentador (`Presenter`)** | Expositor académico | Recorre los módulos durante la defensa, ejecuta escenarios vulnerables y seguros, compara evidencias, reconoce alertas y valida el checklist de producción. |
| **Operador (`Admin`)** | Administrador del laboratorio | Inicia, reinicia o recupera el estado completo del laboratorio, verifica la integridad de la cadena de hashes en PostgreSQL y supervisa la salud de los contenedores. |
| **Observador (`Viewer`)** | Profesor / Evaluador | Consulta la teoría, inspecciona logs de auditoría, alertas y evidencias sin mutar el estado de ejecución. |

---

## 2. Catálogo y Especificación Detallada de Casos de Uso

### UC-01 — Iniciar presentación
- **Propósito:** Inicializar una sesión de presentación activa (`PresentationSession`), verificar conectividad con el Control API, PostgreSQL y el hub SignalR, y cargar el módulo introductorio (`MOD-00`).
- **Actor primario:** Presentador.
- **Precondiciones:** Los servicios del Control Plane (`Presentation.Web`, `Presentation.Api`, `PostgreSQL`) están en ejecución.
- **Postcondiciones:** Se registra el evento `PresentationSessionStarted` en PostgreSQL, el indicador global muestra `LAB READY` y el cliente queda suscrito a `/hubs/events`.
- **Flujo principal:**
  1. El presentador accede a `https://localhost:5443` (preferido) o `http://127.0.0.1:5080`.
  2. La aplicación consulta `/health/ready` y `/api/v1/modules`.
  3. El sistema crea o recupera la `PresentationSession` activa y asigna un `SessionId`.
  4. El sistema registra un `AuditEvent` de inicio de sesión.
  5. La interfaz renderiza `MOD-00` (Introducción) y conecta la consola en vivo a SignalR.
- **Flujos alternativos / Excepciones:**
  - *E1 — Base de datos de auditoría no disponible:* El sistema activa la bandera `AUDIT DEGRADED`, deshabilita los botones de ejecución mutable y muestra la alerta `SEC-LOG-001`.
- **Requisitos relacionados:** RF-01, RF-07, RF-10, RF-17, RNF-04, RNF-06.

---

### UC-02 — Navegar entre módulos y activar modo presentación
- **Propósito:** Desplazarse entre los módulos `MOD-00` a `MOD-13` mediante menú lateral o teclado, permitiendo alternar el modo proyector.
- **Actor primario:** Presentador.
- **Precondiciones:** Sesión de presentación activa (`UC-01`).
- **Postcondiciones:** La vista presenta el fundamento teórico, código comparativo, caso real e interfaz de ejecución del módulo seleccionado en `< 500 ms`.
- **Flujo principal:**
  1. El presentador selecciona un módulo en el menú lateral (`Sidebar`) o presiona las teclas de flecha (`←` / `→`).
  2. El sistema carga los metadatos del módulo, su fundamento teórico y el caso real asociado (`McHire`, `Axios`, `TanStack`, `Cloudflare`, `PingCAP`, `tj-actions` o `Asahi`).
  3. Si el presentador activa el **Modo Presentación (Proyector)**, la interfaz oculta controles administrativos, amplía la tipografía y mantiene fijo el panel inferior de eventos en vivo.
- **Flujos alternativos:**
  - *A1 — Salida de modo proyector:* Al presionar `Esc` o el botón de vista estándar, la interfaz restaura el layout completo (`MainLayout`).
- **Requisitos relacionados:** RF-02, RF-03, RF-15, RF-18, RNF-03, RNF-10, RNF-15.

---

### UC-03 — Ejecutar escenario de configuración insegura (Vulnerable)
- **Propósito:** Ejecutar de forma aislada y controlada un escenario en modo `Vulnerable`, almacenar la observación técnica, auditar la acción y disparar las alertas correspondientes.
- **Actor primario:** Presentador.
- **Precondiciones:** Sesión activa, escenario en estado `Ready`, servicio de auditoría PostgreSQL disponible (`HEALTHY`).
- **Postcondiciones:** Escenario en estado `Completed`, evidencia sanitizada almacenada, `AuditEvent` encadenado por hash SHA-256 persistido y `SecurityAlert` generada/deduplicada y notificada por SignalR.
- **Flujo principal:**
  1. El presentador selecciona un escenario (p. ej., `swagger-exposure`, `http-error-disclosure`, `rate-limit-absence`, `jwt-weak-validation`, `exposed-ports`, `secret-in-config`, `vulnerable-dependencies`, `pipeline-missing-gates`) y pulsa **Ejecutar (Vulnerable)**.
  2. El cliente envía `POST /api/v1/executions` con `mode = "Vulnerable"`, `X-Correlation-ID` e `Idempotency-Key`.
  3. El sistema verifica que el subsistema de auditoría esté operativo (*fail-closed check*).
  4. La máquina de estados transiciona `Ready → Starting → Running` y registra el `AuditEvent` `ScenarioExecutionStarted`.
  5. El `ScenarioOrchestrator` resuelve la estrategia `IDemoScenario` registrada por su identificador (sin aceptar destinos ni comandos arbitrarios) y ejecuta la comprobación aislada contra el Demo Plane o fixture verificable.
  6. El sistema sanitiza la observación, guarda la `Evidence`, registra el `AuditEvent` de resultado con su `RecordHash` SHA-256 y evalúa el motor de reglas deterministas (`SEC-*`).
  7. El motor de reglas genera o incrementa la alerta correspondiente y la publica por SignalR (`/hubs/events`).
  8. El escenario pasa a `Completed` y la UI muestra la respuesta HTTP/evidencia y la alerta en tiempo real.
- **Flujos alternativos / Excepciones:**
  - *A1 — Escenario ya en ejecución:* Si el estado es `Starting` o `Running`, la API rechaza la transición con `409 Conflict` (`application/problem+json` según RFC 9457).
  - *E1 — Fallo del servicio de auditoría PostgreSQL:* El sistema aborta la ejecución antes de invocar al Demo Plane, mantiene el escenario en `Ready`, activa `AUDIT DEGRADED` y devuelve `503 Service Unavailable`.
- **Requisitos relacionados:** RF-04, RF-07, RF-08, RF-09, RF-10, RF-11, RNF-01, RNF-02, RNF-04, RNF-05, RNF-06.

---

### UC-04 — Ejecutar escenario con configuración segura (Mitigado)
- **Propósito:** Ejecutar la contraparte `Secure` del escenario para demostrar cómo la configuración corregida mitiga el riesgo y evita disparar alertas de exposición.
- **Actor primario:** Presentador.
- **Precondiciones:** Sesión activa, escenario en estado `Ready` o `Completed`, auditoría disponible.
- **Postcondiciones:** Ejecución en modo `Secure` completada, evidencia mitigada almacenada y auditada sin generar alertas de vulnerabilidad abierta.
- **Flujo principal:**
  1. El presentador selecciona el modo **Seguro (`Secure`)** en el escenario actual y pulsa **Ejecutar**.
  2. El orquestador ejecuta la estrategia `IDemoScenario` contra `Secure.Api` o la configuración endurecida.
  3. El sistema captura la evidencia segura (p. ej., `ProblemDetails` RFC 9457 sin stack trace, `404 Not Found` para Swagger UI en producción, `429 Too Many Requests` en la 6.ª solicitud, `401 Unauthorized` ante JWT con audiencia inválida y metadata del Secret Manager offline sin exponer el valor).
  4. Se registra el `AuditEvent` encadenado en PostgreSQL y se notifica la finalización por SignalR.
- **Flujos alternativos / Excepciones:**
  - *A1 — Concurrencia:* Si hay una ejecución en curso, devuelve `409 Conflict`.
- **Requisitos relacionados:** RF-05, RF-07, RF-08, RF-10, RNF-01, RNF-02, RNF-05.

---

### UC-05 — Comparar resultados Antes / Después
- **Propósito:** Contrastar visualmente lado a lado la evidencia técnica obtenida en modo `Vulnerable` frente a la obtenida en modo `Secure`.
- **Actor primario:** Presentador.
- **Precondiciones:** El escenario cuenta con resultados (ejecutados o de referencia local) para ambos modos (`Vulnerable` y `Secure`).
- **Postcondiciones:** Se visualiza la matriz comparativa de código, estado HTTP, cabeceras, cuerpo sanitizado y alertas disparadas.
- **Flujo principal:**
  1. El presentador pulsa **Comparar Antes / Después** en el módulo activo.
  2. El componente `ComparisonPanel` presenta en dos columnas sincronizadas:
     - Configuración de código/infraestructura (`Vulnerable` vs. `Secure`).
     - Respuesta HTTP / artefacto de evidencia (`Status`, `Headers`, `Body`).
     - Eventos de auditoría y alertas generadas en cada modo.
     - Lección arquitectónica y control llevado a producción.
- **Requisitos relacionados:** RF-03, RF-06, RNF-10.

---

### UC-06 — Consultar y filtrar auditoría
- **Propósito:** Inspeccionar la bitácora de eventos de auditoría almacenados en PostgreSQL, filtrando por escenario, severidad, modo, actor o `CorrelationId`.
- **Actor primario:** Presentador / Observador.
- **Precondiciones:** Existen registros en la tabla `audit_events` de PostgreSQL.
- **Postcondiciones:** Se muestra la lista paginada/filtrada de eventos con su `CorrelationId`, marca `IsSimulated`, `PreviousHash` y `RecordHash`.
- **Flujo principal:**
  1. El actor abre el módulo `MOD-11 (Auditoría)` o expande la consola de eventos.
  2. El actor aplica filtros por `scenarioId`, `severity`, `mode` o `correlationId`.
  3. El cliente invoca `GET /api/v1/audit/events` con los parámetros de búsqueda.
  4. La interfaz muestra los eventos sanitizados y el enlace a su artefacto de evidencia.
- **Requisitos relacionados:** RF-07, RF-08, RF-11, RNF-04, RNF-12.

---

### UC-07 — Reconocer alerta de seguridad
- **Propósito:** Marcar una alerta activa como reconocida (`Acknowledged`) tras explicar su causa y mitigación durante la presentación.
- **Actor primario:** Presentador.
- **Precondiciones:** Existe una `SecurityAlert` en estado `Active`.
- **Postcondiciones:** La alerta pasa a estado `Acknowledged`, registra `AcknowledgedBy` y `AcknowledgedUtc`, genera un `AuditEvent` y actualiza todos los clientes conectados vía SignalR.
- **Flujo principal:**
  1. El presentador selecciona una alerta en `AlertPanel` o en `MOD-12 (Alertas)` y pulsa **Reconocer**.
  2. El sistema envía `POST /api/v1/alerts/{id}/acknowledge`.
  3. El backend actualiza la alerta en PostgreSQL, inserta el `AuditEvent` `AlertAcknowledged` y emite el evento SignalR `AlertUpdated`.
- **Requisitos relacionados:** RF-07, RF-09, RF-10, RF-12, RNF-05.

---

### UC-08 — Exportar evidencia sanitizada
- **Propósito:** Descargar un reporte verificable en formato JSON o CSV de las evidencias, eventos y alertas generadas durante la sesión, garantizando ausencia total de secretos o PII.
- **Actor primario:** Presentador.
- **Precondiciones:** Existe al menos una evidencia o evento registrado en la sesión.
- **Postcondiciones:** Se genera y descarga un archivo JSON/CSV sanitizado y se registra el `AuditEvent` `EvidenceExported`.
- **Flujo principal:**
  1. El presentador accede a `MOD-13 (Evidencias)` o pulsa **Exportar evidencia** en un escenario.
  2. El sistema invoca `GET /api/v1/evidence/{id}/download` (o exportación de sesión).
  3. El servicio `SensitiveDataRedactor` verifica que ningún campo contenga patrones de tokens JWT, cabeceras `Authorization`, cadenas de conexión o claves secretas.
  4. El sistema registra el `AuditEvent` de exportación y entrega el archivo al navegador.
- **Requisitos relacionados:** RF-07, RF-13, RNF-01, RNF-12.

---

### UC-09 — Reiniciar escenario o laboratorio completo
- **Propósito:** Restablecer un escenario individual o la totalidad del laboratorio a su estado inicial (`Ready`) con datos sintéticos limpios para repetir una demostración.
- **Actor primario:** Operador / Presentador.
- **Precondiciones:** Servicio de auditoría disponible.
- **Postcondiciones:** Los escenarios vuelven al estado `Ready`, los contadores temporales de rate limiting/sesión se limpian y la acción queda registrada en la cadena de auditoría.
- **Flujo principal:**
  1. El actor pulsa **Reiniciar** en un escenario o **Reiniciar Laboratorio** en la barra superior (`TopBar`).
  2. El sistema envía `POST /api/v1/lab/reset` (o reset del escenario).
  3. La máquina de estados transiciona por `Resetting → Ready` y regenera los datos sintéticos en memoria/base de datos demostrativa.
  4. Se registra el `AuditEvent` `LabResetCompleted` y se notifica por SignalR.
- **Requisitos relacionados:** RF-07, RF-14, RNF-09, RNF-14.

---

### UC-10 — Validar checklist de salida a producción
- **Propósito:** Evaluar interactivamente los 10 controles obligatorios de salida a producción al cierre de la exposición.
- **Actor primario:** Presentador.
- **Precondiciones:** Sesión de presentación activa.
- **Postcondiciones:** Los resultados de los 10 controles se aplican desde un reporte válido, se muestra `10/10 Production Ready` únicamente si todos son `PASS` y cada aplicación genera auditoría.
- **Flujo principal:**
  1. El presentador abre `MOD-10 (Checklist)`.
  2. El operador ejecuta `scripts/verify-production-checklist.ps1 -Mode Docker` o `-Mode Local`, que genera `artifacts/checklist/latest.json`.
  3. La UI consulta `GET /api/v1/checklist/verification-report` y valida esquema `1.0`, IDs exactos `1..10`, ausencia de duplicados y consistencia de `allPassed`.
  4. El presentador pulsa **Aplicar reporte verificado** (`POST /api/v1/checklist/apply-verification`).
  5. El sistema persiste y audita los diez resultados; la UI no ofrece marcado manual.
- **Requisitos relacionados:** RF-07, RF-16, RNF-04.

---

### UC-11 — Verificar integridad de la cadena de auditoría
- **Propósito:** Comprobar matemáticamente que ningún registro `AuditEvent` almacenado en PostgreSQL ha sido modificado, insertado fuera de orden o eliminado.
- **Actor primario:** Operador / Presentador.
- **Precondiciones:** Existen registros en la tabla `audit_events` de PostgreSQL.
- **Postcondiciones:** El sistema recalcula la cadena `SHA256(CanonicalEventJson + PreviousHash)` desde el evento génesis y reporta si la cadena es íntegra (`VALID`) o si fue alterada (`COMPROMISED`, disparando `SEC-LOG-001`).
- **Flujo principal:**
  1. El actor solicita **Verificar Integridad** en `MOD-11 (Auditoría)` (`GET /api/v1/audit/integrity`).
  2. El servicio `AuditIntegrityVerifier` recorre secuencialmente los eventos ordenados por secuencia/tiempo, recalculando el hash SHA-256 de cada nodo y comparándolo con `RecordHash` y el `PreviousHash` del nodo siguiente.
  3. Si todos coinciden, devuelve `isValid = true` y el total de registros verificados.
- **Flujo alternativo (Demostración de adulteración):**
  - *A1 — Copia/registro alterado:* Si en el escenario educativo de integridad se detecta una discrepancia de hash, el sistema devuelve `isValid = false`, identifica el `EventId` corrupto y dispara la alerta crítica `SEC-LOG-001`.
- **Requisitos relacionados:** RF-08, RF-09, RNF-05, RNF-06.

---

### UC-12 — Consultar salud del sistema y topología de aislamiento
- **Propósito:** Verificar el estado operativo del Control Plane, PostgreSQL y los servicios del Demo Plane, así como inspeccionar qué puertos están publicados al host frente a redes internas.
- **Actor primario:** Operador / Presentador.
- **Precondiciones:**Aplicación iniciada.
- **Postcondiciones:** Se presenta el estado de salud (`Healthy` / `Degraded`) y la matriz de aislamiento: Nginx en loopback `127.0.0.1:5080/5443` frente a servicios internos sin puertos host.
- **Flujo principal:**
  1. El sistema o el operador consulta `/health/live`, `/health/ready` o el módulo `MOD-03 (Puertos y servicios)`.
  2. El backend verifica la conexión a PostgreSQL, el estado del writer de auditoría y la configuración declarada en `compose.yaml`.
  3. La interfaz muestra el estado de cada servicio y resalta cualquier publicación innecesaria de puertos de base de datos o servicios internos (`SEC-PORT-001`, `SEC-DB-001`).
- **Requisitos relacionados:** RF-17, RNF-02, RNF-06, RNF-11.
