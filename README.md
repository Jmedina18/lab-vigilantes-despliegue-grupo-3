# VigilantesDelDespliegue — Interactive DevSecOps Security Lab

Plataforma educativa de presentación interactiva, laboratorio de seguridad controlado (OWASP A05/A06/A09) y sistema de auditoría y generación de evidencias construido sobre **.NET 10 LTS**, **ASP.NET Core**, **Blazor Interactive Server**, **SignalR**, **PostgreSQL** y **Docker Compose**.

## Propósito Académico

Este repositorio implementa una presentación viva tipo **Centro de Operaciones de Seguridad (SOC)** para la asignatura **Arquitectura de Sistemas Informáticos (Maestría UNITEC)**. Demuestra de forma controlada y aislada cómo una decisión de arquitectura o despliegue modifica la superficie de ataque, cómo detectar el riesgo mediante eventos auditables y reglas deterministas, y cómo verificar su mitigación comparando estados **Antes / Después**.

> **Frontera de Seguridad:** El sistema separa estrictamente el **Control Plane** (presentación Blazor, Control API `/api/v1`, orquestador de escenarios, motor de alertas y almacenamiento de auditoría en PostgreSQL con cadena de hashes SHA-256) del **Demo Plane** (contenedores intencionalmente vulnerables y seguros vinculados únicamente a `127.0.0.1` o redes internas de Docker).

## Stack Tecnológico

| Componente | Tecnología |
| --- | --- |
| Lenguaje y Runtime | C# / .NET 10 LTS (`10.0.404`, `net10.0`) |
| Frontend Interactivo | ASP.NET Core Blazor Web App (Interactive Server) |
| Control API | ASP.NET Core Web API (`/api/v1`) + OpenAPI 3.x |
| Tiempo Real | ASP.NET Core SignalR (`/hubs/events`) |
| Persistencia y Auditoría | PostgreSQL |
| Contenedores y Aislamiento | Docker Compose (perfiles y redes internas) |
| Pruebas y BDD | xUnit, Playwright, Gherkin (`features/*.feature`) |

## Estructura del Repositorio

- `src/` — Control Plane (`Presentation.Web`, `Presentation.Api`, `Application`, `Domain`, `Infrastructure`, `Demo.Contracts`).
- `labs/` — Demo Plane (`Vulnerable.Api`, `Secure.Api`, `SyntheticData`).
- `tests/` — Pruebas unitarias, de integración, de arquitectura y E2E (`Domain.Tests`, `Application.Tests`, `Integration.Tests`, `Architecture.Tests`, `EndToEnd.Tests`).
- `docs/` — Ingeniería documental (`SRS.md`, `ARCHITECTURE.md`, `USE-CASES.md`, `API-DESIGN.md`, `THREAT-MODEL.md`, `LOGGING-POLICY.md`, `TEST-PLAN.md`, `TRACEABILITY-MATRIX.md`, `EVIDENCE-MATRIX.md`, `RUNBOOK.md`, `PRESENTATION-SCRIPT.md`, `DEFINITION-OF-DONE.md`, `openapi.yaml`, `ADR/`).
- `features/` — Especificaciones ejecutables BDD en formato Gherkin (Español).
- `evidence/` — Fixtures sintéticos, reportes congelados para modo offline y artefactos de sesión.
- `docker/` y `compose.yaml` — Definiciones de contenedores y topología de red aislada.
- `scripts/` — Automatización en PowerShell para arranque, pruebas, escaneo y exportación de evidencias.

## Estado de Fases

- [x] **F00** — Inicialización del repositorio
- [x] **F01** — Ingeniería documental
- [x] **F02** — Arquitectura base
- [x] **F03** — Auditoría y alertas (PostgreSQL + SignalR)
- [x] **F04** — Frontend y presentación
- [ ] **F05** — Laboratorios de seguridad
- [ ] **F06** — Docker e infraestructura
- [ ] **F07** — DevSecOps y CI/CD
- [ ] **F08** — Pruebas integrales
- [ ] **F09** — Preparación de exposición
