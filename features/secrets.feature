# language: es
Característica: Protección de secretos y credenciales mediante proveedores seguros
  Como presentador del laboratorio
  Quiero comparar una clave ficticia expuesta en appsettings.json frente a un secreto montado en /run/secrets y leído por ISecretProvider
  Para demostrar la higiene de credenciales sin utilizar jamás secretos reales

  Escenario: Detección de clave sintética en configuración versionada en modo vulnerable
    Dado que el escenario "secrets-management" utiliza exclusivamente el valor ficticio "sk_test_FAKE_FOR_CLASSROOM_ONLY"
    Cuando ejecuto el escenario "secrets-management" en modo "Vulnerable"
    Entonces el analizador detecta el patrón de secreto expuesto en "appsettings.json"
    Y genera una alerta crítica con la regla "SEC-SECRET-001" registrando únicamente el hash SHA-256 del artefacto
    Y ningún registro de auditoría ni exportación contiene la clave sin redactar

  Escenario: Provisión segura de secreto mediante Docker Compose secrets e ISecretProvider
    Dado que el escenario "secrets-management" está en modo "Secure"
    Cuando ejecuto la verificación de provisión de secretos
    Entonces el servicio obtiene la credencial desde "/run/secrets/stripe_key" a través de "ISecretProvider"
    Y el archivo "appsettings.json" no contiene secretos
    Y no se genera la alerta "SEC-SECRET-001"
