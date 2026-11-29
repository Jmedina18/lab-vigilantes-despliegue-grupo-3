# Definición de Terminado (Definition of Done) — VigilantesDelDespliegue

## 1. Criterios Globales de Finalización de Ingeniería

Ninguna fase, historia, módulo o escenario del proyecto **VigilantesDelDespliegue** se considera terminado (*Done*) hasta que cumpla verificablemente con **todos** los siguientes puntos:

1. **Cumplimiento y Trazabilidad de Requisitos:**
   - Satisface los criterios de aceptación definidos en [SRS.md](SRS.md) y su flujo en [USE-CASES.md](USE-CASES.md).
   - Está registrado y actualizado en [TRACEABILITY-MATRIX.md](TRACEABILITY-MATRIX.md).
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
   - Genera o actualiza su artefacto de evidencia correspondiente en `evidence/` catalogado en [EVIDENCE-MATRIX.md](EVIDENCE-MATRIX.md).
   - Funciona al 100% sin conexión a Internet ni dependencia de CDNs externos.

---

## 2. Los 10 Controles del Checklist de Salida a Producción (`MOD-10`)

El módulo de cierre de la aplicación verifica exactamente estos 10 controles de producción:

1. **Hardening HTTP:** comparar el error vulnerable con el seguro y confirmar RFC 9457, cabeceras defensivas y ausencia de stack trace en `Secure.Api`.
2. **Puertos y redes:** confirmar loopback en el borde, redes `internal:true` en Docker y PostgreSQL sin `5432` publicado al host.
3. **TLS:** validar `https://localhost:5443` contra la CA local generada en `artifacts/tls/ca.crt`.
4. **OpenAPI:** comprobar Swagger UI `200` en el entorno vulnerable, `404` en el seguro y contrato versionado en `docs/openapi.yaml`.
5. **Dependencias A06:** ejecutar NuGet Audit y validar el reporte offline de OWASP Dependency-Check, identificado explícitamente como fixture sintético.
6. **SBOM y contenedores:** validar el SBOM SPDX 2.3 y el reporte Trivy offline con origen y resultado reproducibles.
7. **Secret Manager y Stripe:** comprobar que `Secure.Api` recupera el secreto ficticio del emulador local autenticado y que frontend/logs nunca reciben su valor.
8. **CI/CD:** verificar permisos mínimos, acciones fijadas a SHA completo y todas las pruebas automatizadas en verde.
9. **Backup y recuperación:** crear un respaldo lógico sanitizado en `CloudEmulator.Api` y aprobar hash SHA-256, JSON y simulacro de restauración.
10. **Auditoría y smoke test:** confirmar integridad SHA-256, catálogo de escenarios accesible y evidencias disponibles.

La única fuente que puede completar `MOD-10` es `artifacts/checklist/latest.json`, generado por `scripts/verify-production-checklist.ps1`. La interfaz no permite marcar controles manualmente.
