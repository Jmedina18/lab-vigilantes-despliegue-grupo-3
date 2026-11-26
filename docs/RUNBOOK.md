# Manual de Operación del Laboratorio (Runbook) — VigilantesDelDespliegue

## 1. Requisitos del Entorno Anfitrión

- **Sistema Operativo:** Windows 10/11 x64, Linux o macOS.
- **.NET SDK:** `.NET 10 LTS` (`10.0.404` fijado en `global.json`).
- **Contenedores:** Docker Engine `29.x+` y Docker Compose `v5.x+` (o Docker Desktop).
- **Git:** `2.40+`.
- **Conectividad:** **No requiere conexión a Internet** durante la exposición una vez restaurados los paquetes y construidas las imágenes locales.

---

## 2. Verificación Previa del Entorno

Antes de iniciar la exposición o sesión de pruebas, verificar en PowerShell desde la raíz del repositorio:

```powershell
dotnet --version
docker --version
docker compose version
```

La salida de `dotnet --version` debe confirmar `10.0.404`.

---

## 3. Procedimientos Operativos Estándar

### 3.1 Compilación y Ejecución de Pruebas Locales

```powershell
dotnet restore
dotnet build --no-restore
dotnet test --no-build
```

O mediante el script automatizado (implementado en Fase 6/7):

```powershell
./scripts/test-all.ps1
```

### 3.2 Arranque del Laboratorio con Docker Compose

Para iniciar el **Control Plane** (Presentación Blazor + Control API + PostgreSQL en red interna):

```powershell
docker compose up -d --build
```

Para iniciar adicionalmente los contenedores aislados del **Demo Plane** (perfiles `vulnerable` y `secure`):

```powershell
docker compose --profile vulnerable --profile secure up -d --build
```

O utilizando el script de inicio:

```powershell
./scripts/start-lab.ps1
```

Una vez iniciado, abrir el navegador exclusivamente en loopback local:
- **Interfaz de Presentación (SOC UI):** `http://127.0.0.1:8080`
- **Health Check Readiness:** `http://127.0.0.1:8080/health/ready`

### 3.3 Reinicio Rápido durante la Exposición (Reset a Estado Limpio)

Si durante la presentación se desea repetir una demostración desde cero (criterio `RNF-14`, `<= 2 min` para reinicio físico y `< 5 s` para reinicio lógico):

1. **Desde la Interfaz Web:** Pulsar el botón **Reiniciar Laboratorio** en la barra superior (`TopBar`) o **Reiniciar** dentro del módulo actual (`POST /api/v1/lab/reset`).
2. **Desde PowerShell:**
   ```powershell
   ./scripts/reset-lab.ps1
   ```

### 3.4 Detención Segura del Laboratorio

```powershell
./scripts/stop-lab.ps1
# o directamente:
docker compose --profile vulnerable --profile secure down
```

---

## 4. Contingencia y Modo 100% Offline

Si el aula o salón de defensa no dispone de acceso a Internet o si el motor de Docker experimenta alguna restricción en el equipo de proyección:

1. **Cero dependencia de CDNs:** Todas las hojas de estilo, fuentes, iconos y diagramas se sirven localmente desde `wwwroot/`.
2. **Evidencias Congeladas Verificables:** Los reportes de herramientas que normalmente consultan bases de datos externas (como NVD en OWASP Dependency-Check o Trivy) están pre-generados, sanitizados y versionados en `evidence/samples/` y `evidence/fixtures/`.
3. **Respaldo de Ejecución Directa .NET 10:** El Control Plane puede ejecutarse directamente con `dotnet run --project src/Presentation.Web` utilizando los escenarios locales y artefactos verificables sin requerir conexión externa.

---

## 5. Diagnóstico de Problemas Comunes (Troubleshooting)

| Síntoma en UI | Causa Probable | Acción Correctiva |
| --- | --- | --- |
| Indicador rojo **`AUDIT DEGRADED`** y botón *Ejecutar* deshabilitado | PostgreSQL no está accesible o se activó la simulación de fallo de auditoría (*fail-closed*). | Verificar el contenedor PostgreSQL (`docker compose ps`) o restablecer el estado del writer de auditoría desde `MOD-11 (Auditoría)` / `POST /api/v1/lab/reset`. |
| Respuesta **`409 Conflict`** al pulsar *Ejecutar* | El escenario ya se encuentra en estado `Starting` o `Running`. | Esperar a que termine la ejecución actual o pulsar **Reiniciar** para volver al estado `Ready`. |
| Desconexión momentánea en consola de eventos | Reconexión del circuito SignalR. | El cliente SignalR reintenta automáticamente y sincroniza los últimos eventos desde `GET /api/v1/audit/events`. |
