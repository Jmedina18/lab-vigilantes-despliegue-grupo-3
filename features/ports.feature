# language: es
Característica: Aislamiento de puertos y servicios en contenedores Docker
  Como presentador del laboratorio
  Quiero contrastar una topología que publica puertos internos y de base de datos al host frente a una red interna aislada
  Para demostrar cómo reducir la superficie de ataque en el despliegue

  Escenario: Publicación innecesaria de servicios internos y base de datos al host en modo vulnerable
    Dado que el escenario "docker-exposed-ports" analiza la topología en modo "Vulnerable"
    Cuando ejecuto la inspección controlada de puertos y redes
    Entonces la vista detecta servicios internos publicados directamente al host
    Y detecta el puerto de base de datos PostgreSQL 5432 expuesto innecesariamente
    Y genera alertas con las reglas "SEC-PORT-001" y "SEC-DB-001"

  Escenario: Servicios internos y base de datos confinados a redes internas de Docker en modo seguro
    Dado que el escenario "docker-exposed-ports" analiza la topología en modo "Secure"
    Cuando ejecuto la inspección controlada de puertos y redes
    Entonces únicamente el punto de entrada de presentación está vinculado a "127.0.0.1:8080"
    Y los servicios internos y PostgreSQL residen en redes marcadas con "internal: true" sin puertos publicados al host
    Y no se generan alertas de exposición de puertos
