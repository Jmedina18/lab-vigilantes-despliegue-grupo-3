# ADR-005 — Servicios cloud offline, TLS local y respaldo verificable

- **Estado:** Aceptada
- **Fecha:** 2026-11-28

## Contexto

El laboratorio debe demostrar Secret Manager, TLS y recuperación sin depender de Internet ni de una cuenta cloud real. También debe evitar publicar directamente APIs vulnerables, PostgreSQL o el emulador hacia la LAN.

## Decisión

1. Nginx es la única superficie Docker publicada, exclusivamente en loopback: HTTP `5080` y HTTPS `5443`.
2. `generate-lab-certificates.ps1` crea una CA local y un certificado de servidor para `localhost`/`127.0.0.1`; los artefactos privados no se versionan.
3. `CloudEmulator.Api` representa dos capacidades externas controladas:
   - Secret Manager ficticio con identidad de servicio, versión, rotación y auditoría.
   - Servidor remoto de backups lógicos sanitizados con SHA-256 y simulacro de restauración.
4. `Secure.Api` obtiene el secreto ficticio en runtime. El navegador solo recibe metadata y `valueExposed=false`.
5. `backup-control-plane.ps1` y `verify-production-checklist.ps1` producen evidencia reproducible tanto en modo Docker como Local.

## Consecuencias

- La exposición funciona completamente offline después de construir/restaurar previamente las dependencias.
- La simulación demuestra patrones arquitectónicos, no equivalencia operacional con Azure Key Vault, AWS Secrets Manager o un servicio real de backups.
- Los valores, identidades y certificados son exclusivamente sintéticos y no deben reutilizarse fuera del laboratorio.
