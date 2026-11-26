# language: es
Característica: Auditoría inmutable encadenada por hash SHA-256 y modo Fail-Closed
  Como operador del laboratorio
  Quiero que cada acción mutable se registre en PostgreSQL con cadena de hashes SHA-256 y que el sistema bloquee ejecuciones si la auditoría falla
  Para demostrar controles de OWASP A09:2021 (Security Logging and Monitoring)

  Escenario: Registro encadenado y verificación exitosa de integridad de auditoría
    Dado que se han ejecutado acciones de inicio de sesión, ejecución de escenario y reinicio en PostgreSQL
    Cuando consulto la verificación de integridad en "/api/v1/audit/integrity"
    Entonces cada evento posee su "RecordHash" calculado como SHA256 del evento canónico más "PreviousHash"
    Y el reporte de integridad devuelve "isValid: true"

  Escenario: Detección de adulteración en la cadena de auditoría
    Dado que un registro histórico de prueba presenta una modificación no autorizada en sus datos
    Cuando ejecuto la verificación de integridad de la cadena de hashes
    Entonces el sistema detecta la discrepancia matemática y devuelve "isValid: false"
    Y genera una alerta crítica con la regla "SEC-LOG-001" identificando el evento comprometido

  Escenario: Comportamiento Fail-Closed cuando el almacenamiento de auditoría PostgreSQL no está disponible
    Dado que el subsistema de escritura de auditoría en PostgreSQL se encuentra en estado degradado
    Cuando el presentador intenta iniciar una ejecución mutable en "/api/v1/executions"
    Entonces el sistema rechaza la operación con estado HTTP 503
    Y el escenario permanece en estado "Ready"
    Y la interfaz muestra el indicador "AUDIT DEGRADED"
