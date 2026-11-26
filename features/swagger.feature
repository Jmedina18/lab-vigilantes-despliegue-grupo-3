# language: es
Característica: Exposición de Swagger en producción
  Como presentador del laboratorio
  Quiero comparar la exposición de Swagger UI en un perfil de producción frente a un despliegue restringido
  Para explicar el riesgo de divulgación innecesaria de metadatos sin perder el contrato OpenAPI versionado

  Antecedentes:
    Dado que la sesión de presentación está activa
    Y el entorno simulado del escenario está marcado como "Production"

  Escenario: Documentación interactiva expuesta en el servicio vulnerable
    Dado que el escenario "swagger-exposure" está en modo "Vulnerable"
    Cuando ejecuto el escenario de exposición de Swagger
    Entonces el sistema obtiene una respuesta HTTP 200
    Y la interfaz indica que Swagger UI está habilitada en producción
    Y registra el evento de auditoría "SwaggerExposureDetected"
    Y genera una alerta con la regla "SEC-SWAGGER-001"

  Escenario: Documentación interactiva deshabilitada en el servicio seguro
    Dado que el escenario "swagger-exposure" está en modo "Secure"
    Cuando ejecuto el escenario de exposición de Swagger
    Entonces el sistema obtiene una respuesta HTTP 404
    Y Swagger UI no está disponible públicamente
    Y el contrato OpenAPI versionado continúa disponible en "docs/openapi.yaml" como artefacto documental
    Y no genera una nueva alerta de exposición
