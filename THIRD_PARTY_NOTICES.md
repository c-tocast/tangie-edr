# Avisos de terceros - Tangie-EDR

Tangie-EDR incluye o se inspira en el siguiente material de terceros.

## SwiftOnSecurity / sysmon-config

- Proyecto: https://github.com/SwiftOnSecurity/sysmon-config
- Versión de origen: 74 (2021-07-08)
- Licencia: Creative Commons Attribution 4.0 International (CC BY 4.0) - https://creativecommons.org/licenses/by/4.0/
- Uso: material derivado en `tangie/resources/sysmon/tangie-sysmon.xml` (lista de nombres de canalizaciones
  maliciosas y criterios de vigilancia de flujos alternos, claves Run y rutas de arranque).
- Cambios: **modificado por Tangie-EDR** (adaptado al esquema 4.91 de Sysmon 15.22, reglas reescritas y ampliadas).
- La copia original de referencia se conserva sin modificar en `rules/sysmonconfig-export.xml`.

## olafhartong / sysmon-modular

- Proyecto: https://github.com/olafhartong/sysmon-modular
- Licencia: MIT - pendiente de verificar en el repositorio original (no se ha podido comprobar desde una
  fuente local; no se ha descargado nada).
- Uso: inspiración de la estructura modular por técnica ATT&CK y del atributo
  `name="technique_id=...,technique_name=..."` en `tangie/resources/sysmon/tangie-sysmon.xml`. No se ha copiado
  texto de ese proyecto.

## Sysinternals Sysmon

Sysmon es software de Microsoft (Sysinternals) y **no** se distribuye con Tangie-EDR. Tangie lo localiza,
verifica y configura, pero nunca lo descarga. El comando `python -I tools\sysmon_cli.py apply` ejecuta Sysmon con
`-accepteula`, es decir, acepta en nombre del usuario el contrato de licencia de Sysinternals para Sysmon.
