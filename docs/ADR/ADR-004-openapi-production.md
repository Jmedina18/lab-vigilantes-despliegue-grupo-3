# ADR-004 — Gestión del Contrato OpenAPI en Producción vs. Exposición de Swagger UI

- **Estado:** Aceptado
- **Fecha:** 2026-11-25
- **Decisores:** Grupo 3 — Arquitectura de Sistemas Informáticos (UNITEC)

## Contexto

Uno de los módulos centrales de la investigación (`MOD-04`) aborda la exposición de interfaces interactivas de documentación de APIs (Swagger UI / OpenAPI) en entornos de producción. Es frecuente confundir "no exponer Swagger UI públicamente en producción" con "no documentar la API".

## Decisión

1. **Contrato OpenAPI Versionado como Artefacto de Ingeniería:** La especificación formal de la API se mantiene versionada en el repositorio en `docs/openapi.yaml` (OpenAPI 3.1), sirviendo como fuente documental verificable durante todo el ciclo de vida.
2. **Restricción de UI Interactiva en Producción:**
   - En el Control Plane (`Presentation.Api`) y en `Secure.Api`, las interfaces interactivas (`UseSwaggerUI` / `MapOpenApi` público) solo se habilitan cuando `Environment.IsDevelopment()` es verdadero.
   - En `Vulnerable.Api`, se habilita deliberadamente bajo un perfil simulado `Production` (`Demo:ExposeSwagger = true`) exclusivamente para demostrar cómo el motor de reglas detecta la exposición innecesaria de metadatos y dispara la alerta `SEC-SWAGGER-001`.
3. **Defensa en Profundidad:** La documentación del módulo deja explícito que ocultar Swagger UI reduce la divulgación innecesaria de superficie de ataque, pero que la seguridad real de los endpoints depende siempre de la autenticación y autorización.

## Alternativas Consideradas

1. **Eliminar OpenAPI por completo del proyecto:** Rechazado porque empobrece la ingeniería documental y rompe el requisito RNF-13.
2. **Mantener Swagger UI siempre activo en todos los servicios:** Rechazado porque impide contrastar el estado vulnerable (`200 OK`) frente al estado mitigado (`404 Not Found`) en perfil de producción.

## Consecuencias

### Positivas
- Se conserva un contrato técnico riguroso en `docs/openapi.yaml` mientras se demuestra la política recomendada por Microsoft y OWASP A05 para entornos productivos.
- Permite pruebas de integración deterministas (`200 OK` en `Vulnerable.Api` vs. `404 Not Found` en `Secure.Api`).
