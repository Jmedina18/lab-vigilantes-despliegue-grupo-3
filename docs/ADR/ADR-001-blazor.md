# ADR-001 — Usar Blazor Web App (Interactive Server) + ASP.NET Core + SignalR sobre .NET 10 LTS

- **Estado:** Aceptado
- **Fecha:** 2026-11-25
- **Decisores:** Grupo 3 — Arquitectura de Sistemas Informáticos (UNITEC)

## Contexto

El proyecto **VigilantesDelDespliegue** requiere una plataforma interactiva tipo Centro de Operaciones de Seguridad (SOC) capaz de guiar una exposición académica en vivo, ejecutar demostraciones controladas, reflejar eventos de auditoría y alertas en tiempo real, y desplegarse de manera reproducible sin requerir conexión a Internet.

El entorno de desarrollo cuenta con el SDK **.NET 10 LTS (`10.0.404`)**, soportado hasta noviembre de 2028.

## Decisión

Adoptar **.NET 10 LTS (`net10.0`)** con:
1. **ASP.NET Core Blazor Web App** utilizando renderizado **Interactive Server** (`Presentation.Web`) para el frontend.
2. **ASP.NET Core Web API** (`Presentation.Api`) bajo `/api/v1` para el plano de control y orquestación.
3. **ASP.NET Core SignalR** (`/hubs/events`) para la transmisión en tiempo real de eventos de auditoría y alertas hacia la consola de observabilidad.
4. **Docker Compose** para el empaquetado reproducible y aislamiento de redes.

## Alternativas Consideradas

1. **Razor Pages:** Más sencillo para páginas estáticas, pero requiere JavaScript manual complejo para mantener paneles interactivos que cambian en vivo, comparadores Antes/Después y consola de eventos en tiempo real.
2. **ASP.NET Core MVC tradicional:** Excelente separación petición/respuesta, pero menos natural para experiencias reactivas de estado continuo como un dashboard SOC.
3. **SPA JavaScript separada (React / Vue / Angular):** Introduce un segundo ecosistema de compilación (Node.js/npm), duplica contratos TypeScript/C# y aumenta la superficie de dependencias externas en un proyecto académico con tiempo acotado.
4. **.NET 11 STS:** Descartado para priorizar la estabilidad de una versión LTS (.NET 10) frente a una versión STS recién publicada.

## Consecuencias

### Positivas
- Un único ecosistema tipado en C# y .NET 10 LTS de extremo a extremo.
- Menor complejidad de build y fácil reutilización de `Demo.Contracts`.
- Integración nativa con SignalR para actualizar la consola de eventos y alertas en milisegundos.
- Adecuado para un dashboard interactivo con modo proyector y funcionamiento offline.

### Negativas / Trade-offs
- Blazor Interactive Server mantiene estado de circuito en el servidor y requiere conexión WebSocket/SignalR activa (aceptable porque se ejecuta en loopback local `127.0.0.1`).
- No está diseñado para escalar como aplicación pública masiva, lo cual está explícitamente fuera del alcance del simulador académico.
