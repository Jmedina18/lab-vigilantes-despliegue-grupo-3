# language: es
Característica: Validación estricta de autenticación JWT Bearer
  Como presentador del laboratorio
  Quiero demostrar la diferencia entre una validación JWT incompleta y una validación estricta de firma, emisor, audiencia y expiración
  Para explicar la seguridad en APIs y distinguir el formato JWT del protocolo OAuth 2.0

  Escenario: Token sintético con audiencia inválida es rechazado en el servicio seguro
    Dado un token JWT sintético firmado por el emisor de pruebas del laboratorio
    Pero cuya audiencia "aud" no corresponde a la API protegida
    Cuando ejecuto el escenario "jwt-validation" en modo "Secure"
    Entonces la API responde con estado HTTP 401
    Y se genera la alerta "SEC-AUTH-001" con el motivo normalizado "InvalidAudience"
    Y el registro de auditoría en PostgreSQL no almacena el valor del token JWT

  Escenario: Token sintético con audiencia inválida es aceptado indebidamente cuando ValidateAudience está deshabilitado
    Dado un token JWT sintético cuya audiencia "aud" no corresponde a la API
    Cuando ejecuto el escenario "jwt-validation" en modo "Vulnerable"
    Entonces el servicio vulnerable acepta el token por configuración incompleta
    Y el sistema registra la evidencia de configuración insegura de autenticación con la regla "SEC-AUTH-001"

  Escenario: Token sintético válido es aceptado en el servicio seguro
    Dado un token JWT sintético con firma, emisor, audiencia y vigencia válidos
    Cuando ejecuto la verificación de acceso autorizado en modo "Secure"
    Entonces la API responde con estado HTTP 200
