# language: es
Característica: Escaneo de dependencias, SBOM y riesgos en la cadena de suministro
  Como presentador del laboratorio
  Quiero evaluar reportes de NuGet Audit, OWASP Dependency-Check, SBOM y Trivy junto con controles de CI/CD
  Para demostrar la detección de componentes vulnerables (OWASP A06:2021) sin depender de conexión a Internet

  Escenario: Detección de paquete vulnerable por encima del umbral CVSS del laboratorio
    Dado que el escenario "dependency-vulnerability-scan" se ejecuta en modo "Vulnerable"
    Cuando el orquestador evalúa los reportes de NuGet Audit y OWASP Dependency-Check
    Entonces identifica al menos un componente que supera el umbral CVSS permitido
    Y marca el estado del security gate como "BLOQUEA DESPLIEGUE"
    Y genera una alerta con la regla "SEC-DEP-001"
    Y enlaza la lección con los casos reales "Axios 2026" y "TanStack 2026"

  Escenario: Verificación satisfactoria de dependencias actualizadas e inventario SBOM
    Dado que el escenario "dependency-vulnerability-scan" se ejecuta en modo "Secure"
    Cuando el orquestador evalúa el reporte mitigado y el artefacto SBOM SPDX local
    Entonces todos los escáneres reportan estado "PASS"
    Y el despliegue queda autorizado sin alertas "SEC-DEP-001"
