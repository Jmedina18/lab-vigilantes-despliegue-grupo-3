# Especificación de Requisitos de Software (SRS) — VigilantesDelDespliegue

## 1. Propósito y Motivo del Sistema

Construir una aplicación web educativa que permita presentar, ejecutar y comparar escenarios controlados de configuraciones inseguras y seguras asociadas al despliegue de un e-commerce, produciendo evidencia técnica auditable sin afectar sistemas externos.

La plataforma actúa simultáneamente como:
1. **Presentación académica interactiva** (con modo proyector tipo Centro de Operaciones de Seguridad / SOC).
2. **Laboratorio controlado de seguridad** (separación estricta entre *Control Plane* y *Demo Plane*).
3. **Sistema de auditoría y alertas** con persistencia en **PostgreSQL**, cadena de integridad criptográfica SHA-256 y comportamiento *fail-closed*.
4. **Generador de evidencias reproducibles** capaz de operar en modo 100% offline durante la defensa académica.

---

## 2. Alcance de Módulos (MOD-00 a MOD-13)

| ID | Módulo | Entregable y Enfoque OWASP |
| --- | --- | --- |
| `MOD-00` | Introducción | Contexto académico, objetivos, frontera de seguridad y OWASP Top 10 (A05, A06, A09) |
| `MOD-01` | Arquitectura | Diagrama interactivo Control Plane vs. Demo Plane y modelo de aislamiento |
| `MOD-02` | Hardening HTTP | Errores detallados vs. RFC 9457 `ProblemDetails` + Cabeceras HTTP (`Server`/`X-Powered-By`) + Caso McHire/Paradox 2025 |
| `MOD-03` | Puertos y servicios | Exposición en host vs. redes internas de Docker (`internal: true`) |
| `MOD-04` | Swagger / OpenAPI | UI interactiva expuesta en `Production` vs. deshabilitada con contrato versionado en `docs/openapi.yaml` |
| `MOD-05` | Rate limiting | Demostración controlada de umbral (5 req / 10 s → `429 Too Many Requests`) |
| `MOD-06` | JWT y privilegios | Compra de tarjeta de regalo mediante Stripe sintético: usuario autenticado sin `giftcards.purchase` (`201` vulnerable vs. `403` seguro) |
| `MOD-07` | Dependencias | NuGet Audit (`dotnet package list --vulnerable --include-transitive`), OWASP Dependency-Check, SBOM y Trivy + Casos Axios 2026 y TanStack 2026 |
| `MOD-08` | Secretos | Clave sintética en `appsettings.json` vs. Secret Manager offline con identidad de servicio, versión, rotación y auditoría + Caso Cloudflare/Salesloft 2025 |
| `MOD-09` | CI/CD e Infraestructura | Permisos mínimos `GITHUB_TOKEN`, acciones fijadas por SHA completo, OIDC y continuidad + Casos `tj-actions` (CVE-2025-30066) y Asahi 2025–2026 |
| `MOD-10` | Checklist | Validación interactiva de salida a producción con exactamente 10 controles verificables |
| `MOD-11` | Auditoría | Registro inmutable en PostgreSQL con cadena de hashes SHA-256 y verificación de integridad |
| `MOD-12` | Alertas | Motor determinista de reglas (`SEC-*`), deduplicación por ventana temporal y reconocimiento |
| `MOD-13` | Evidencias | Visualización y exportación sanitizada (JSON/CSV) sin secretos ni PII |

---

## 3. Requisitos Funcionales (RF-01 a RF-18)

> **Nota de armonización:** La siguiente tabla unifica los 18 requisitos funcionales definidos en el Blueprint de ingeniería y el Plan Maestro de Desarrollo, garantizando cobertura completa de navegación, ejecución de escenarios específicos, auditoría, alertas y checklist.

| ID | Requisito Funcional | Descripción detallada | Criterio de Aceptación Verificable |
| --- | --- | --- | --- |
| **RF-01** | Mostrar introducción y objetivos | Presentar el contexto del problema, alcance del laboratorio, reglas éticas y objetivos OWASP A05/A06/A09. | El módulo `MOD-00` carga al inicio y muestra propósito, reglas de aislamiento y arquitectura general. |
| **RF-02** | Navegar entre módulos | Permitir recorrer los módulos `MOD-00` a `MOD-13` desde el menú lateral y mediante atajos de teclado. | Cada módulo es accesible en 1 clic desde el `Sidebar` o con teclas de dirección en modo presentación (<500 ms). |
| **RF-03** | Visualizar fundamentos teóricos y riesgos | Mostrar para cada escenario el patrón narrativo: teoría, configuración vulnerable, riesgo, impacto empresarial y mitigación. | Todos los módulos técnicos exhiben fundamento teórico, fragmento de código comparativo y control preventivo/detectivo. |
| **RF-04** | Ejecutar escenarios vulnerables aislados | Ejecutar las demostraciones en modo `Vulnerable` únicamente a través del orquestador y contra destinos pre-registrados (`IDemoScenario`). | Incluye Hardening HTTP, Swagger expuesto, Puertos publicados, Rate Limiting ausente, compra con JWT sin autorización por scope, Dependencias vulnerables, Secretos en configuración y Pipeline sin gates. Solo permitido para rol `Presenter`/`Admin` en loopback. |
| **RF-05** | Ejecutar escenarios seguros | Ejecutar la contraparte `Secure` de cada escenario para demostrar la eficacia del control técnico aplicado. | Devuelve respuesta endurecida comparable (`ProblemDetails` sanitizado, `404` en Swagger UI prod, `429` en 6.º request, `401` ante JWT inválido, secretos vía `ISecretProvider`). |
| **RF-06** | Comparar resultados Antes / Después | Mostrar una vista comparativa lado a lado (*Before / After*) entre la ejecución vulnerable y la ejecución segura. | `ComparisonPanel` renderiza códigos HTTP, cabeceras, payloads sanitizados y estado de alertas de ambos modos lado a lado. |
| **RF-07** | Registrar acciones del presentador | Auditar en PostgreSQL todo inicio, finalización, cancelación, reinicio, reconocimiento de alerta y cambio en checklist. | El 100% de las operaciones mutables persiste un registro `AuditEvent` con `ActorId`, `SessionId`, `CorrelationId` y `TimestampUtc`. |
| **RF-08** | Registrar eventos y observaciones de seguridad | Almacenar observaciones técnicas sanitizadas producidas durante la ejecución de cada escenario (`DEMO_OBSERVATION`), enlazadas por hash SHA-256. | Cada `AuditEvent` calcula `RecordHash = SHA256(CanonicalEventJson + PreviousHash)` y clasifica explícitamente `IsSimulated` (`true`/`false`). |
| **RF-09** | Generar alertas mediante reglas deterministas | Evaluar cada evento contra el catálogo de reglas (`SEC-HTTP-001`, `SEC-HTTP-002`, `SEC-PORT-001`, `SEC-DB-001`, `SEC-SWAGGER-001`, `SEC-RATE-001`, `SEC-AUTH-001`, `SEC-DEP-001`, `SEC-SECRET-001`, `SEC-CI-001`, `SEC-LOG-001`). | Cuando se cumple la condición de una regla, se crea o actualiza una `SecurityAlert` deduplicada por `RuleId + ScenarioId + SessionId + ventana temporal` incrementando `OccurrenceCount`. |
| **RF-10** | Mostrar eventos y alertas en tiempo real | Transmitir eventos de auditoría y alertas recién generadas hacia la interfaz Blazor mediante SignalR (`/hubs/events`). | `LiveEventConsole` y `AlertPanel` se actualizan automáticamente en vivo sin recargar la página. |
| **RF-11** | Filtrar registros y consultar reportes de dependencias | Permitir filtrar eventos/alertas por severidad, escenario, modo o `CorrelationId`, así como inspeccionar reportes de NuGet Audit, OWASP Dependency-Check, SBOM y Trivy. | La vista filtra resultados en memoria/API y presenta reportes verificables de vulnerabilidades de paquetes e imágenes. |
| **RF-12** | Reconocer alertas y demostrar controles activos | Permitir al presentador cambiar el estado de una alerta a `Acknowledged` y verificar controles activos como Rate Limiting (`429`) y validación JWT (`401`). | `POST /api/v1/alerts/{id}/acknowledge` registra `AcknowledgedBy`, `AcknowledgedUtc` y emite un `AuditEvent`. |
| **RF-13** | Exportar evidencias sanitizadas | Generar y descargar paquetes de evidencia en formato JSON o CSV asociados a una ejecución o sesión. | El archivo exportado pasa por el redactor de secretos/PII y no contiene tokens, contraseñas ni claves reales. |
| **RF-14** | Reiniciar escenarios y laboratorio | Restablecer cualquier escenario o la sesión completa al estado `Ready`, regenerando datos sintéticos limpios. | `POST /api/v1/lab/reset` (o reset por escenario) devuelve la máquina de estados a `Ready` y audita la acción. |
| **RF-15** | Mostrar casos reales documentados | Vincular cada módulo técnico con un incidente real documentado y analizado bajo el patrón *Error técnico → Capacidad de abuso → Detección → Blast radius → Impacto → Mitigación*. | Incluye casos McHire/Paradox (2025), Axios (2026), TanStack (2026), Cloudflare/Salesloft (2025), PingCAP (2026), `tj-actions` (2025) y Asahi Group (2025–2026). |
| **RF-16** | Gestionar checklist de salida a producción | Presentar exactamente 10 controles obligatorios respaldados por pruebas reproducibles antes de salir a producción. | El módulo `MOD-10` no permite marcado manual: aplica `artifacts/checklist/latest.json` generado por la rutina Docker o Local y solo declara `10/10` cuando todos los resultados son `PASS`. |
| **RF-17** | Consultar estado de servicios y operar en modo offline | Exponer endpoints de salud (`/health/live`, `/health/ready`), topología de puertos/redes Docker y estado del subsistema de auditoría, funcionando sin Internet. | La UI muestra el indicador `LAB READY` o `AUDIT DEGRADED` y todos los recursos/evidencias cargan localmente sin depender de CDNs externos ni conexión a Internet. |
| **RF-18** | Activar modo presentación (Proyector) | Ofrecer un modo de visualización optimizado para proyección en aula que oculte controles administrativos, aumente la tipografía y guíe el escenario paso a paso. | Al activar el modo proyector (`PresentationLayout`), se simplifica la UI, se habilita navegación por teclado y se mantiene visible la consola inferior de eventos en vivo. |

---

## 4. Requisitos No Funcionales (RNF-01 a RNF-15)

| ID | Atributo de Calidad | Especificación y Métrica Medible |
| --- | --- | --- |
| **RNF-01** | Seguridad (Sin ejecución arbitraria ni secretos reales) | Cero credenciales reales versionadas en Git. Ningún endpoint acepta comandos shell, URLs o destinos arbitrarios; solo se ejecutan estrategias `IDemoScenario` registradas en código. |
| **RNF-02** | Aislamiento de Red | Los servicios del Demo Plane (`Vulnerable.Api`, `Secure.Api`, bases de datos sintéticas) solo se comunican por redes internas de Docker (`internal: true`) o loopback `127.0.0.1`. Prohibido usar `network_mode: host`. |
| **RNF-03** | Rendimiento | El tiempo de respuesta de navegación entre módulos y consultas de API locales en el Control Plane debe ser `< 500 ms` (p95), excluyendo escaneos externos pre-generados. |
| **RNF-04** | Observabilidad y Correlación | El 100% de las ejecuciones y acciones mutables genera un `RunId` y un `CorrelationId` (UUID) propagado en cabeceras HTTP (`X-Correlation-ID`), logs operativos, eventos de auditoría y mensajes SignalR. |
| **RNF-05** | Integridad de Auditoría | Los registros `AuditEvent` almacenados en PostgreSQL están encadenados mediante `RecordHash = SHA256(CanonicalEventJson + PreviousHash)`. El endpoint `/api/v1/audit/integrity` detecta cualquier alteración o eliminación de filas. |
| **RNF-06** | Disponibilidad y Fail-Safe (*Fail-Closed*) | Cada contenedor expone health checks (`/health/live`, `/health/ready`). Si PostgreSQL o el subsistema de auditoría falla, el sistema entra en modo `AUDIT DEGRADED` (*fail-closed*): permite navegar la teoría pero bloquea toda ejecución mutable de escenarios y emite la alerta crítica `SEC-LOG-001`. |
| **RNF-07** | Portabilidad | Toda la solución se construye y ejecuta de forma determinista sobre Docker Engine / Docker Desktop mediante `compose.yaml` y el SDK `.NET 10.0.404` (`net10.0`). |
| **RNF-08** | Mantenibilidad y Arquitectura Limpia | Separación estricta de capas (`Domain`, `Demo.Contracts`, `Application`, `Infrastructure`, `Presentation.Api`, `Presentation.Web`) verificada mediante pruebas automatizadas en `Architecture.Tests`. |
| **RNF-09** | Testabilidad y Cobertura | El 100% de los requisitos funcionales cuenta con pruebas automatizadas (unitarias, integración, arquitectura, BDD Gherkin y E2E). Cobertura objetivo `>= 80%` en `Domain` y `Application`. |
| **RNF-10** | Usabilidad | Interfaz tipo SOC intuitiva que permite completar el flujo *Seleccionar módulo → Ejecutar → Observar alerta → Comparar → Reiniciar* en menos de 4 interacciones por escenario. |
| **RNF-11** | Operación Offline | Una vez construidas las imágenes y precargados los artefactos en `evidence/fixtures/` y `evidence/samples/`, el 100% de la presentación y demostraciones funciona sin acceso a Internet ni CDNs. |
| **RNF-12** | Privacidad y Redacción de Logs | Cero PII real en repositorio, base de datos o capturas. El redactor de auditoría elimina o enmascara tokens `Bearer`, cabeceras `Authorization`, contraseñas y claves antes de persistir o exportar. |
| **RNF-13** | Consistencia de Contratos API | La API de control está versionada bajo `/api/v1`, documentada en `docs/openapi.yaml` (OpenAPI 3.1) y devuelve errores estandarizados conforme a **RFC 9457 (`application/problem+json`)**. |
| **RNF-14** | Recuperación y Reproducibilidad | Un único comando (`scripts/start-lab.ps1` o `docker compose up`) levanta el MVP, y la operación de reinicio (`reset`) restaura todos los escenarios a estado limpio (`Ready`) en `<= 2 minutos` (y `< 5 segundos` para reinicio lógico de sesión). |
| **RNF-15** | Accesibilidad | Navegación completa por teclado (flechas, `Tab`, `Enter`, `Esc`), alto contraste en modo oscuro/proyector y etiquetas semánticas accesibles. |

---

## 5. Restricciones de Diseño y Reglas de Negocio

1. **Idempotencia y Concurrencia:** Las solicitudes para iniciar un escenario deben incluir `Idempotency-Key` y validarse contra la máquina de estados (`Ready → Starting → Running → Completed | Failed | Cancelled → Resetting → Ready`). Intentar iniciar un escenario que ya está en estado `Starting` o `Running` devuelve `409 Conflict` con formato RFC 9457.
2. **Distinción Simulado vs. Real (`IsSimulated`):** Todo evento y evidencia debe declarar con honestidad técnica si proviene de una comprobación en vivo del contenedor/configuración (`IsSimulated = false`) o de un artefacto/incidente histórico congelado (`IsSimulated = true`).
3. **Modelo de Roles:**
   - `Viewer`: Consulta módulos teóricos, logs, alertas y evidencias.
   - `Presenter`: Permisos de `Viewer` + ejecutar escenarios, comparar, reconocer alertas y aplicar un reporte verificable del checklist; no puede marcar controles manualmente desde la UI.
   - `Admin`: Permisos de `Presenter` + reiniciar laboratorio completo y verificar integridad de base de datos.
