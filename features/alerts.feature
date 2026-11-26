# language: es
Característica: Generación determinista, deduplicación y reconocimiento de alertas en tiempo real
  Como presentador del laboratorio
  Quiero que las alertas generadas por los escenarios se dedupliquen por ventana temporal y se transmitan en vivo por SignalR
  Para mantener una consola de operaciones limpia y auditable durante la exposición

  Escenario: Deduplicación de múltiples eventos idénticos en la misma ventana temporal
    Dado que la regla "SEC-RATE-001" se dispara 10 veces durante una ventana de 10 segundos en la misma sesión y escenario
    Cuando consulto las alertas activas en "/api/v1/alerts"
    Entonces existe una única alerta activa para la clave "SEC-RATE-001 + rate-limiting + sessionId"
    Y su contador "occurrenceCount" es igual a 10
    Y el cliente suscrito a "/hubs/events" recibe la notificación en tiempo real sin recargar la página

  Escenario: Reconocimiento auditable de una alerta activa
    Dado que existe una alerta en estado "Active" con regla "SEC-SWAGGER-001"
    Cuando el presentador reconoce la alerta mediante "POST /api/v1/alerts/{id}/acknowledge"
    Entonces el estado de la alerta cambia a "Acknowledged"
    Y se registran los campos "acknowledgedBy" y "acknowledgedUtc"
    Y se persiste el evento de auditoría "AlertAcknowledged" en PostgreSQL
