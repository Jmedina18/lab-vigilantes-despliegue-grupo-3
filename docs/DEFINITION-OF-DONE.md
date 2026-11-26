# Definición de Terminado (Definition of Done) — VigilantesDelDespliegue

## 1. Criterios Globales de Finalización de Ingeniería

Ninguna fase, historia, módulo o escenario del proyecto **VigilantesDelDespliegue** se considera terminado (*Done*) hasta que cumpla verificablemente con **todos** los siguientes puntos:

1. **Cumplimiento y Trazabilidad de Requisitos:**
   - Satisface los criterios de aceptación definidos en [SRS.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/SRS.md) y su flujo en [USE-CASES.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/USE-CASES.md).
   - Está registrado y actualizado en [TRACEABILITY-MATRIX.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/TRACEABILITY-MATRIX.md).
2. **Compilación Estricta en .NET 10 LTS:**
   - Compila con `dotnet build` sobre `net10.0` (SDK `10.0.404`) con **`0 Warning(s)` y `0 Error(s)`** (`TreatWarningsAsErrors=true`).
   - No introduce supresiones indiscriminadas (`#pragma warning disable`) ni bloques `catch` vacíos.
3. **Respeto de la Arquitectura y Frontera de Seguridad:**
   - Mantiene intacta la separación entre **Control Plane** (`src/`) y **Demo Plane** (`labs/`), validada por `Architecture.Tests`.
   - Ninguna configuración vulnerable reside en el Control Plane.
   - No acepta destinos, URLs ni comandos arbitrarios desde la interfaz de usuario; utiliza exclusivamente estrategias `IDemoScenario`.
4. **Cero Credenciales Reales y Cero PII:**
   - Utiliza únicamente datos sintéticos y secretos ficticios con formato explícito (`sk_test_FAKE_FOR_CLASSROOM_ONLY`).
   - El redactor `SensitiveDataRedactor` garantiza que ningún token, clave o contraseña se escriba en PostgreSQL, logs o exportaciones.
5. **Auditoría, Integridad y Observabilidad:**
   - Toda acción mutable registra su `AuditEvent` en PostgreSQL con `CorrelationId`, `SessionId`, clasificación `IsSimulated` y `RecordHash = SHA256(CanonicalEventJson + PreviousHash)`.
   - Respeta el comportamiento **fail-closed** (`AUDIT DEGRADED`) si el almacenamiento de auditoría falla.
6. **Pruebas Automatizadas Ejecutadas y Aprobadas:**
   - Cuenta con pruebas positivas y negativas (unitarias, integración, arquitectura y especificación Gherkin) que aprueban al ejecutar `dotnet test`.
7. **Evidencia y Operación Offline:**
   - Genera o actualiza su artefacto de evidencia correspondiente en `evidence/` catalogado en [EVIDENCE-MATRIX.md](file:///c:/Users/Javi/Desktop/Maestria%20Unitec/ARQUITECTURA%20DE%20SISTEMAS%20INFORM%C3%81TICOS%202026Q4/Semana%202/lab-%20vigilantes-despliegue-grupo-3/docs/EVIDENCE-MATRIX.md).
   - Funciona al 100% sin conexión a Internet ni dependencia de CDNs externos.

---

## 2. Los 10 Controles del Checklist de Salida a Producción (`MOD-10`)

El módulo de cierre de la aplicación verifica exactamente estos 10 controles de producción:

1. **Configuración de producción endurecida:** `DEBUG`/desarrollo deshabilitado, errores sanitizados con RFC 9457 `ProblemDetails` y Swagger UI restringido según política.
2. **Reducción de superficie de ataque en red:** Publicar únicamente puertos y servicios requeridos (`127.0.0.1:8080`), manteniendo servicios internos y bases de datos PostgreSQL en redes internas (`internal: true`).
3. **Cabeceras HTTP y transporte seguro:** Eliminación de cabeceras divulgativas (`Server`, `X-Powered-By`) y aplicación de cabeceras de seguridad (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`).
4. **Auditoría de dependencias de software:** Ejecución de `dotnet package list --vulnerable --include-transitive` y OWASP Dependency-Check sin vulnerabilidades por encima del umbral aprobado.
5. **Inventario SBOM y seguridad de contenedores:** Generación de SBOM (SPDX) y escaneo de imagen final con Trivy utilizando usuarios no privilegiados.
6. **Higiene y gestión de secretos:** Cero secretos reales en repositorio, imágenes, logs o `appsettings.json`; provisión mediante `/run/secrets/...` e `ISecretProvider`.
7. **Autenticación, autorización y mínimo privilegio:** Validación completa de tokens JWT Bearer (firma, `issuer`, `audience`, expiración) y control de acceso basado en roles (`Viewer`, `Presenter`, `Admin`).
8. **Protección contra abuso y pruebas automatizadas:** Políticas de Rate Limiting (`429 Too Many Requests`), idempotencia (`Idempotency-Key`), bloqueo de concurrencia (`409 Conflict`) y suite de pruebas en verde.
9. **Seguridad del pipeline CI/CD:** Permisos mínimos explícitos para `GITHUB_TOKEN` (`contents: read`), acciones de terceros fijadas a commit SHA completo y gates de seguridad activos.
10. **Observabilidad, integridad de auditoría y recuperación:** Registro de `AuditEvent` con cadena SHA-256 en PostgreSQL, modo *fail-closed* verificado, alertas deduplicadas en tiempo real y procedimiento de reset/rollback probado.
