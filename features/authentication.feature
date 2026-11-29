# language: es
Característica: Autorización por privilegios sobre compras con JWT Bearer
  Como presentador del laboratorio
  Quiero demostrar que un JWT válido no concede acceso automático a todas las funciones
  Para explicar autenticación, autorización y escalada de privilegios en una compra Stripe sintética

  Escenario: Compra de tarjeta de regalo bloqueada por privilegios insuficientes
    Dado un token JWT sintético válido para un usuario con rol "Customer"
    Pero cuyo scope es "catalog.read" y no contiene "giftcards.purchase"
    Cuando ejecuto el escenario "jwt-validation" en modo "Secure"
    Entonces la API responde con estado HTTP 403
    Y no se procesa el pago Stripe sintético
    Y se genera la alerta "SEC-AUTH-001" con el motivo normalizado "MissingRequiredScope"
    Y el registro de auditoría en PostgreSQL no almacena el valor del token JWT

  Escenario: Compra aceptada indebidamente cuando no se comprueba el scope
    Dado el mismo Customer autenticado sin "giftcards.purchase"
    Cuando ejecuto el escenario "jwt-validation" en modo "Vulnerable"
    Entonces el servicio vulnerable crea una compra Stripe sintética por USD 25 con estado HTTP 201
    Y el sistema registra la omisión de autorización funcional con la regla "SEC-AUTH-001"

  Escenario: La evidencia no usa dinero ni credenciales reales
    Dado que StripeSandboxEmulator opera únicamente dentro del laboratorio offline
    Entonces los identificadores de pago y tarjeta comienzan con "pi_demo_" y "gc_demo_"
    Y ninguna solicitud sale a Internet
