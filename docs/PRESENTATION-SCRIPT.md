# Guion de Exposición Académica (Presentation Script) — VigilantesDelDespliegue

## 1. Estructura de Tiempo (Defensa de 20 a 25 Minutos)

| Bloque Temporal | Módulos en Pantalla | Tema y Demostración | Responsable Sugerido |
| --- | --- | --- | --- |
| **00:00 – 02:00** | `MOD-00` (Introducción) | Problema central: por qué una mala decisión de despliegue cambia la superficie de ataque (OWASP A05, A06, A09) y reglas éticas del simulador aislado. | Integrante 1 (Arquitectura) |
| **02:00 – 04:00** | `MOD-01` (Arquitectura) | Separación **Control Plane** vs. **Demo Plane**, estrategia `IDemoScenario` (cero comandos arbitrarios) y persistencia en **PostgreSQL**. | Integrante 1 (Arquitectura) |
| **04:00 – 09:00** | `MOD-02` (Hardening), `MOD-03` (Puertos), `MOD-04` (Swagger) | Demos en vivo de stack trace vs. RFC 9457 `ProblemDetails`, cabeceras HTTP, puertos expuestos en host vs. red interna Docker, y Swagger UI en `Production` (`200` vs `404`) + Caso **McHire / Paradox (2025)**. | Integrante 4 (UX/QA/Hardening) |
| **09:00 – 12:00** | `MOD-05` (Rate Limiting), `MOD-06` (JWT y OAuth) | Demos del entregable complementario (Lab 1): ráfaga controlada hasta `429 Too Many Requests` (6.º request) y validación estricta JWT Bearer (`401` ante audiencia inválida) explicando diferencia con OAuth 2.0. | Integrante 1 / 4 |
| **12:00 – 15:00** | `MOD-07` (Dependencias) | `dotnet package list --vulnerable --include-transitive`, OWASP Dependency-Check, SBOM y Trivy + Casos reales **Axios (2026)** y **TanStack (2026)**. | Integrante 2 (DevSecOps) |
| **15:00 – 18:00** | `MOD-08` (Secretos) | Clave ficticia en `appsettings.json` frente a identidad de servicio y Secret Manager offline versionado en `CloudEmulator.Api`; la UI recibe metadata, nunca el valor + Casos **Cloudflare/Salesloft (2025)** y **PingCAP (2026)**. | Integrante 2 (DevSecOps) |
| **18:00 – 21:00** | `MOD-09` (CI/CD e Infraestructura) | Permisos mínimos `GITHUB_TOKEN`, pinning de Actions por commit SHA completo y OIDC + Casos **`tj-actions/changed-files` (CVE-2025-30066)** y **Asahi Group (2025–2026)**. | Integrante 2 / 3 |
| **21:00 – 23:00** | `MOD-11` (Auditoría), `MOD-12` (Alertas), `MOD-13` (Evidencias) | Cadena de hashes SHA-256 en PostgreSQL, demostración de comportamiento **fail-closed (`AUDIT DEGRADED`)**, deduplicación de alertas y exportación sanitizada. | Integrante 3 (Observabilidad) |
| **23:00 – 25:00** | `MOD-10` (Checklist) | Aplicar el reporte reproducible de los **10 controles de salida a producción** (`artifacts/checklist/latest.json`), mostrar TLS, backup y resultado `10/10`; la UI no permite marcado manual. | Todo el equipo |

> **Nota de adaptación a 20 minutos:** Si el tiempo asignado es de 20 minutos exactos, los módulos `MOD-05` (Rate Limiting) y `MOD-06` (JWT) se muestran directamente desde la vista comparativa pre-ejecutada en 1 minuto.

---

## 2. Patrón Verbal Estándar por Módulo (10 Pasos)

Para mantener cohesión narrativa entre los cuatro integrantes, cada demostración técnica sigue exactamente este hilo conductor en el **Modo Proyector**:

1. **"Esta es la configuración que encontramos"** (mostrar snippet vulnerable).
2. **"Este es el supuesto arquitectónico que está mal"** (explicar la falsa sensación de seguridad).
3. **"Observemos qué información o capacidad expone"** (pulsar *Ejecutar Vulnerable*).
4. **"El sistema acaba de registrar el evento en PostgreSQL con su hash encadenado"** (señalar `LiveEventConsole` con `CorrelationId`).
5. **"Aquí aparece la alerta determinista deduplicada"** (señalar `AlertPanel` con código `SEC-*`).
6. **"Esto no es teórico: ocurrió en una organización real"** (mostrar tarjeta del incidente 2025–2026: fallo, detección, daño confirmado vs. alcance potencial y lección).
7. **"Ahora aplicamos la mitigación de ingeniería"** (mostrar snippet seguro).
8. **"Repetimos exactamente la misma prueba contra el entorno endurecido"** (pulsar *Ejecutar Seguro*).
9. **"La evidencia cambia y la alerta no se dispara"** (abrir `ComparisonPanel` Antes / Después).
10. **"Este es el control preventivo y detectivo que llevamos al checklist de producción"**.

### Aclaración para `MOD-05`

Al ejecutar desde el frontend, el comando visible es un único `POST` de control. Ese `POST` hace que `BurstHttpScenarioExecutor` envíe seis solicitudes HTTP reales consecutivas al servicio seleccionado. La terminal debe mostrar `Request #1` a `Request #6`: `200×6` en Vulnerable y `200×5 + 429` en Secure. En modo local, el expositor utiliza el ciclo `1..6 | ForEach-Object { curl.exe ... }`, porque un `curl.exe` individual solo genera una petición.

---

## 3. Mensaje de Cierre de la Defensa

> *"El laboratorio VigilantesDelDespliegue no pretende demostrar cómo atacar sistemas; demuestra cómo las decisiones de arquitectura y despliegue crean, amplifican, detectan o contienen el riesgo, respaldadas por requisitos trazables, pruebas automatizadas y evidencia auditable."*
