# ADR-002 — Separación Control Plane / Demo Plane y Aislamiento de Escenarios

- **Estado:** Aceptado
- **Fecha:** 2026-11-25
- **Decisores:** Grupo 3 — Arquitectura de Sistemas Informáticos (UNITEC)

## Contexto

Para demostrar configuraciones incorrectas reales (OWASP A05/A06) sin poner en riesgo la máquina anfitriona ni convertir la aplicación en una plataforma de pentesting o ejecución remota de comandos, es indispensable trazar una frontera física y lógica entre la aplicación que controla la presentación y los servicios intencionalmente vulnerables.

## Decisión

1. **Separación en dos planos:**
   - **Control Plane (`src/`):** Siempre endurecido. Contiene la interfaz Blazor, la API de control, el orquestador, la auditoría en PostgreSQL y el motor de alertas.
   - **Demo Plane (`labs/`):** Contiene `Vulnerable.Api`, `Secure.Api` y `SyntheticData`.
2. **Prohibición de ejecución arbitraria:** La API de control no expondrá ningún endpoint que acepte comandos shell, URLs arbitrarias o payloads dinámicos hacia terceros. Todas las demostraciones se implementan como estrategias cerradas mediante la interfaz `IDemoScenario` registradas por identificador conocido.
3. **Aislamiento en Docker Compose:**
   - Los servicios demostrativos utilizan perfiles explícitos (`profiles: ["vulnerable"]`, `profiles: ["secure"]`) y redes internas (`internal: true`).
   - El punto de entrada en el host se vincula exclusivamente a `127.0.0.1` (loopback). Queda prohibido el uso de `network_mode: host` y la publicación de puertos de bases de datos al exterior.
   - No se monta el socket `/var/run/docker.sock` dentro de los contenedores web.

## Alternativas Consideradas

1. **Incluir endpoints vulnerables dentro de la misma API de control (`Presentation.Api`):** Rechazado porque contamina el Control Plane, viola la defensa en profundidad y dificulta demostrar diferencias reales de configuración de despliegue entre entornos.
2. **Permitir que el usuario ingrese URLs o comandos curl desde la UI:** Rechazado por riesgo de SSRF y Command Injection (violación de RNF-01).

## Consecuencias

### Positivas
- El laboratorio es seguro por diseño para ejecutarse en el aula o en cualquier portátil.
- Demuestra en la práctica el principio de segmentación de redes y mínimo privilegio.

### Negativas / Trade-offs
- Requiere mantener proyectos separados para `Vulnerable.Api` y `Secure.Api`, lo cual se compensa compartiendo DTOs en `Demo.Contracts` y datos ficticios en `SyntheticData`.
