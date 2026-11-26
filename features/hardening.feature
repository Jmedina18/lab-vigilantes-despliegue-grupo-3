# language: es
Característica: Endurecimiento HTTP (Errores detallados y Cabeceras de seguridad)
  Como presentador del laboratorio DevSecOps
  Quiero comparar respuestas HTTP con errores internos y cabeceras divulgativas frente a respuestas endurecidas
  Para demostrar los riesgos de OWASP A05:2021 (Security Misconfiguration) y su mitigación con RFC 9457

  Antecedentes:
    Dado que la sesión de presentación está activa
    Y el subsistema de auditoría en PostgreSQL está disponible

  Escenario: Exposición de stack trace y detalles internos en el servicio vulnerable
    Dado que el escenario "http-error-disclosure" está en estado "Ready"
    Cuando ejecuto el escenario "http-error-disclosure" en modo "Vulnerable"
    Entonces el sistema obtiene una respuesta HTTP 500
    Y la respuesta visible contiene detalles internos de excepción y estructura del servicio
    Y se registra el evento de auditoría "HttpErrorDetailsExposed" con hash SHA-256 válido
    Y se genera una alerta activa con la regla "SEC-HTTP-001" y severidad "High"

  Escenario: Error estandarizado y sanitizado mediante RFC 9457 ProblemDetails en el servicio seguro
    Dado que el escenario "http-error-disclosure" está disponible
    Cuando ejecuto el escenario "http-error-disclosure" en modo "Secure"
    Entonces el sistema obtiene una respuesta HTTP 500 con tipo de contenido "application/problem+json"
    Y el cuerpo contiene los campos "type", "title", "status" e "instance" sin stack trace interno
    Y no se genera una alerta de exposición de errores internos

  Escenario: Comparación de cabeceras HTTP divulgativas frente a cabeceras endurecidas
    Dado que el escenario "http-security-headers" está en estado "Ready"
    Cuando ejecuto el escenario "http-security-headers" en modo "Vulnerable"
    Entonces la observación detecta cabeceras divulgativas "Server" o "X-Powered-By"
    Y se genera una alerta con la regla "SEC-HTTP-002"
    Cuando ejecuto el escenario "http-security-headers" en modo "Secure"
    Entonces la respuesta incluye "X-Content-Type-Options: nosniff" y "X-Frame-Options: DENY" sin divulgar motor de servidor
