# language: es
Característica: Limitación de solicitudes (Rate Limiting)
  Como presentador del laboratorio
  Quiero demostrar el comportamiento de un endpoint con y sin política de limitación de tasa
  Para evidenciar la contención controlada de ráfagas mediante respuestas HTTP 429

  Esquema del escenario: Solicitudes dentro y fuera del límite en el servicio seguro
    Dado que el escenario "rate-limiting" está en modo "Secure"
    Y la política de ventana fija permite 5 solicitudes cada 10 segundos con cola 0
    Cuando ejecuto una ráfaga controlada de <cantidad> solicitudes de demostración
    Entonces la última respuesta debe tener código de estado HTTP <estado>
    Y el estado de generación de la alerta "SEC-RATE-001" debe ser <alerta_generada>

    Ejemplos:
      | cantidad | estado | alerta_generada |
      | 5        | 200    | false           |
      | 6        | 429    | true            |

  Escenario: Ausencia de límite de tasa en el servicio vulnerable
    Dado que el escenario "rate-limiting" está en modo "Vulnerable"
    Cuando ejecuto una ráfaga controlada de 6 solicitudes de demostración
    Entonces las 6 solicitudes responden con estado HTTP 200 sin aplicar estrangulamiento
    Y se registra la observación de ausencia de control de tasa con la regla "SEC-RATE-001"
