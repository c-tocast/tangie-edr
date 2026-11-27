# Registro de Cambios - Tangie-EDR

## [0.2.0-H1g] - 2026-11-24 — Servicio de Windows y canalización
### Añadido
- `tangie/service`: núcleo del servicio (`ServiceCore`: directorios seguros, configuración, registro, almacenamiento, reglas, colectores, latido, retención y parada ordenada), canalización con cuota por origen (una inundación de 4104 no deja sin cupo a Sysmon ni a la manipulación), carcasa `TangieService` del SCM, endurecimiento de DLL y comprobación de confianza del entorno (como servicio solo congelado, dentro de Program Files, sin código cargado de fuera) y los datos de instalación recomendados para H4 (`install_spec.py`). No se instala ni se registra nada.
- `python -I tools\service_cli.py status|debug`: informe de solo lectura y ejecución en primer plano (terminal elevado, con aviso de modo de desarrollo; las reglas se copian antes a un directorio seguro).
- Alertas de arranque (hueco desde el último latido, base dañada y recreada, reglas rechazadas, reglas de manipulación desactivadas) y alertas de salud (presión de espacio, eventos descartados, almacenamiento detenido, colectores degradados o agotados), como mucho una por motivo y hora.
- Un colector muerto se reinicia (máx. 5 cada 10 min); un canal se relee si el escritor perdió un evento Media o superior por presión dura.
- Almacenamiento: `SetServiceState`, `submit_result`, `tainted_channels`, `list_persistence_items`, `device_map`, `get_service_state`.
### Modificado
- Presión de espacio (niveles 1 y 2): solo se descartan los eventos Info y Baja (el marcador avanza); los de severidad Media o superior se guardan siempre y la presión nunca bloquea un canal. Solo un SQLITE_FULL real descarta un Media+ y entonces el canal se marca (sus marcadores no avanzan, `bookmarks_held`) y el servicio lo relee.
- Un colector que no se detiene al reiniciarlo no se duplica; el validador de escritores usa cerrojo; los colectores exponen códigos de degradación (`CollectorHealth.codes`); en caso de fallo el servicio informa el código específico y termina con `os._exit`.
- SeBackupPrivilege ya no se activa en todo el proceso: solo en los hilos de persistencia que lo necesitan (`ImpersonateSelf`).

## [0.2.0-H1f] - 2026-11-24 — Inventario de red y persistencia
### Añadido
- `tangie/collectors/netinventory.py`: dispositivos de las redes privadas conectadas (máx. /22) por tabla de vecinos y sondeo ARP acotado (sin scapy ni Npcap), nombres por PTR con tiempo límite. Aprende en el primer análisis; avisa de dispositivos nuevos, cambios de MAC (la puerta de enlace nunca se limita, TG-DEV-003 crítica), una MAC con muchas IP y dispositivos desaparecidos. Cambio entre MAC aleatorias de un teléfono: TG-DEV-004 (media).
- `tangie/collectors/persistence.py`: línea base de claves de inicio (HKLM y usuarios con sesión, ambas vistas), servicios, tareas programadas (COM y TaskCache: OCULTA confirmada, HUERFANA), carpetas de inicio (sin seguir enlaces, solo dentro del perfil) y suscripciones WMI por espacios de nombres con presupuesto de tiempo. Lee con el privilegio de copia de seguridad; lo que siga ilegible, bloqueado o truncado se convierte en un elemento visible (TG-PER-013 alta; TG-PER-014 media para WMI). Aprende en la primera foto de cada tipo.
- `tangie/collectors/lnkparse.py`: lector propio de accesos directos (sin IShellLink) que marca como ambiguo cualquier destino que no se pueda verificar.
- `win32util`: apertura sin seguir puntos de reanálisis (NtCreateFile con OBJ_DONT_REPARSE) y lectura con oplock cancelado de forma segura.
- Reglas TG-PER-011 (tarea oculta), TG-PER-012 (servicio o inicio automático modificado, alta solo fuera de carpetas de confianza o con lanzadores) y TG-DEV-004.
### Modificado
- La integridad de la instalación calcula la huella de todos los archivos.

## [0.2.0-H1e] - 2026-11-18 — Gestión de Sysmon y monitor de manipulación
### Añadido
- `tangie/resources/sysmon/tangie-sysmon.xml`: configuración propia de Sysmon (esquema 4.91, SHA-256 + IMPHASH, sin MD5, sin archivado ni portapapeles) que registra todo lo relevante y excluye solo lo imprescindible con rutas completas bajo Program Files/System32; cada regla de inclusión lleva su técnica ATT&CK.
- `tangie/sysmon`: localización del servicio por el SCM (ImagePath estricto, sin variables de entorno), verificación del binario (SHA-256 + firma Authenticode en un solo handle, directorio de solo administradores, versión mínima), huella de la configuración activa (`Parameters\Rules`) con línea base, comprobación del registro del proveedor ETW y la orden `python -I tools\sysmon_cli.py status|apply` (el servicio nunca aplica nada; `apply` exige terminal elevado).
- `tangie/collectors/tamper.py`: monitor de manipulación (Sysmon ausente, no fiable, detenido, configuración alterada, integridad de la instalación, interrupción del servicio) con notificaciones del registro y sondeo de respaldo.
- `tangie/collectors/integrity.py`: manifiesto SHA-256 de la instalación (ejecutables de cualquier carpeta, recursos y archivos del manifiesto entregado) y detección de archivos añadidos.
- `THIRD_PARTY_NOTICES.md`: licencias del material de terceros de la configuración de Sysmon.
### Modificado
- `win32util.is_trusted_microsoft_binary` admite un conjunto de firmantes (`allowed_subjects`); por defecto solo "Microsoft Corporation". La verificación de Sysmon añade "Microsoft Windows Publisher" (hoja de Sysmon 15.x) y la de su controlador "Microsoft Windows Hardware Compatibility Publisher".
- Verificación de Sysmon: identidad por recursos de versión (Sysinternals Sysmon) y firma del controlador SysmonDrv. La huella de configuración cubre todos los valores de `SysmonDrv\Parameters` y la altitud: las líneas base antiguas hay que volver a crearlas con `apply`.
- `apply` exige `--expect-sha256` en desarrollo y que Sysmon imprima "Configuration updated".
- Monitor de manipulación: sondeo del estado de Sysmon cada 5 s, línea base eliminada/reemplazada (id 8) y comprobación de integridad interrumpible.
- Configuración de Sysmon: ProcessAccess incluye todo acceso a lsass/winlogon/csrss/Tangie (excluye solo máscaras sin lectura de memoria), FileExecutableDetected activo, más extensiones y claves de registro (COM, UAC, WDigest, Office), extensiones siempre con `end with`.

## [0.2.0-H1d] - 2026-11-18 — Colectores de los registros de Windows
### Añadido
- `tangie/collectors`: lectura de Sysmon, Seguridad, Sistema, Defender y PowerShell con suscripción por marcador (sin perder eventos al reiniciar), contextos de valores de Windows y reserva XML protegida; cada evento se procesa aislado y nunca se descarta en silencio.
- Detección de manipulación: marcador perdido o registros sobrescritos antes de leerse (hueco), canal desactivado, permisos de Seguridad/Sysmon alterados (TG-TMP-013) y eventos falsificados (TG-TMP-012) comprobando el proceso que los escribió (administrador de servicios, servicio EventLog, procesos de Defender) con handles abiertos para evitar la reutilización de PID.
- Las alertas cuyo autor no se pudo verificar se marcan "(escritor sin verificar)"; PowerShell 4104 es siempre no verificable.
- Reensamblado de fragmentos 4104 (TG-PWS-001 detecta marcadores partidos) y enriquecimiento de conexiones de red con el nombre original del binario (TG-NET-002/004 detectan LOLBins renombrados).
- `tools/sample_events.py`: herramienta para revisar eventos reales y su autor con escape de caracteres.
### Modificado
- MITRE ATT&CK v20.1: las reglas de desactivar defensas usan TA0112/T1685.
- Nueva regla TG-PRC-013 (binario de Windows disfrazado con acentos o letras con trazo) y garantía de la primera alerta crítica por origen.

## [0.2.0-H1c] - 2026-11-19 — Motor de detección
### Añadido
- `tangie/detection`: observación normalizada con límites por campo e identificador estable, catálogo de campos por origen (incluido el contrato de los orígenes sintéticos arp, persistence y tamper), carga YAML estricta, esquema de reglas, condiciones sin `eval`, correlación por recuento y "después de", y motor con índice por origen y evento.
- Normalización contra evasiones: vista de línea de comandos como la interpreta Windows (sin comillas ni `^`), plegado Unicode en texto, rutas sin plegado (salvo ı/ſ) para que los disfraces no coincidan con exclusiones, quitado de ofuscación en PowerShell.
- 53 reglas iniciales con severidad, MITRE ATT&CK y recomendación en español, más 3 alertas internas de manipulación (regla desactivada temporalmente, alertas suprimidas, desalojo masivo de la correlación). Exclusiones ancladas a la unidad del sistema y proveedores de evento exigidos por regla.
- Expresiones regulares: análisis estático estricto y lista de patrones aprobados (`regex_manifest.json`) validada en las pruebas con `tools/approve_regexes.py`; el servicio no lanza procesos para probarlas.
- Protección del motor: disyuntor por tiempo de CPU con reactivación (nunca para reglas Alta, Crítica o de manipulación), límites de alertas por regla y por grupo, evidencia compactada con longitud y huella.

## [0.2.0-H1b] - 2026-11-18 — Almacenamiento
### Añadido
- `tangie/storage`: base SQLite (tablas STRICT, WAL, modo defensivo) con eventos, alertas, historial de auditoría inmutable, dispositivos, persistencia, marcadores y estado del servicio.
- Escritor por lotes en un único hilo: cola acotada en elementos y en bytes, marcadores guardados en la misma transacción que sus eventos, reintentos y cuarentena de filas defectuosas, cola de comandos separada con huecos reservados para tareas internas.
- Alertas deduplicadas por la hora de llegada (no por la que declara el evento), solo en alertas nuevas y durante un máximo de 24 h; la primera evidencia nunca se sobrescribe y cada fusión cambia la versión.
- Estados de alerta (nueva, revisada, resuelta, falso positivo) con control de versión y auditoría en la misma transacción.
- Retención por niveles con presupuesto de tiempo; control de tamaño con reserva para alertas: al acercarse al límite se dejan de aceptar eventos poco importantes y después todos, sin borrar historial Medio o superior. También se vigila el espacio libre del disco.
- Consultas de solo lectura para la consola: paginación por cursor, búsqueda protegida, tiempo máximo por consulta y respuestas acotadas.
- La base de datos y sus archivos auxiliares deben ser privados (sin ningún acceso para usuarios no administradores); comprobación de integridad tras un apagado incorrecto y cuarentena de bases dañadas (nunca se borran).

## [0.2.0-H1a] - 2026-11-17 — Base para el servicio
### Añadido
- `common/win32util`: hash SHA-256 y verificación Authenticode (WinVerifyTrust) sobre un único handle; solo rutas locales de disco fijo, sin enlaces en la ruta, sin nombres de dispositivo, solo ejecutables PE y raíz de Microsoft fijada por huella.
- `acl.verify_secure_tree`: verificación recursiva de un árbol de directorios.
- Configuración: secciones `service`, `collectors`, `detection` e `ipc`; retención por niveles (Info 7 días, eventos 30, alertas 365); límites de la base de datos; descubrimiento automático de subredes.
- Prueba que prohíbe desactivar las verificaciones de seguridad (`verify_security`/`secure`).
### Modificado
- El log escapa sustitutos, uso privado y caracteres no asignados, y nunca pierde líneas por codificación.
- `program_files_dir` exige proceso de 64 bits y valida la ruta; las DLL del sistema se cargan solo desde System32.
- Dependencias separadas en `requirements-service`, `requirements-gui` y `requirements-dev`.
### Eliminado
- scapy (y la necesidad de Npcap): el inventario de red usará APIs nativas de Windows.
- La subred fija de la configuración por defecto.

## [0.2.0-H0] - 2026-11-16 — Reconstrucción: base segura
### Eliminado
- Versión monolítica anterior (`Tangie.py`, `modules/`, `Tangie.spec`, `Tangie.exe` de texto, `build/`, `dist/`, bases de datos y almacenamiento Qdrant de prueba). Qdrant, FastEmbed y `requests` dejan de ser dependencias.
- Hook `pre-commit` que añadía entradas automáticas a este registro.
### Añadido
- Paquete `tangie/` con subpaquetes `service`, `collectors`, `detection`, `posture`, `storage`, `ipc`, `gui` y `common`.
- `common/winpaths`: rutas de sistema obtenidas solo por API de Win32, nunca por variables de entorno.
- `common/acl`: creación atómica de directorios con DACL protegida (SYSTEM/Administradores) y verificación por handle de la cadena completa (propietario, DACL, reparse points, hardlinks); falla cerrado ante directorios preexistentes no confiables.
- `common/config`: configuración estricta (pydantic, solo subredes RFC1918, límites, sin claves duplicadas ni coerción) leída por handle verificado; nunca recurre en silencio a valores por defecto ante contenido inválido.
- `common/models`: severidades y categorías en español, `Event` inmutable con texto saneado (control, bidi, surrogates).
- `common/logging_setup`: log rotativo UTF-8 con escape de caracteres de control.
- Dependencias fijadas con hash (`requirements.txt`, `requirements-dev.txt`) y 148 pruebas pytest.

## [Versión anterior, retirada]
### Añadido
- Resolución local de nombres DNS inversos y clasificación heurística de tipo de dispositivo en la ventana y eventos.
- Ventana gráfica de Tangie con estado de Sysmon, escaneo, dispositivos, eventos y salida de la aplicación.
- Cierre ordenado de Tangie desde la ventana, incluyendo vaciado de eventos y liberación de Qdrant.
- Escaneo ARP limitado a subredes privadas locales configuradas y envío de eventos a SQLite y Qdrant.
- Datos de auditoría persistentes en `%ProgramData%\Tangie-EDR\data`, con retención configurable en SQLite y Qdrant.
- Migración inicial del historial SQLite y Qdrant desde la carpeta previa de ejecución, conservando intactos los originales.
- Descarga de Sysmon desde el ZIP oficial de Sysinternals con validación del SHA-256 configurado antes de instalar.
### Modificado
- La instalación de Sysmon requiere un SHA-256 configurado y valida la descarga antes de instalarla.
- La subred de escaneo se ajustó según la interfaz Ethernet activa.
- La relanzada con UAC usa rutas absolutas y registra los errores de inicio para facilitar el diagnóstico.
- El escaneo informa en consola y en SQLite cuántos dispositivos detectó al terminar cada ciclo.
- El escritor SQLite aplica reintentos, contrapresión cuando la cola se llena y vaciado ordenado al cerrar; Qdrant informa errores, elimina registros vencidos y libera su almacenamiento.
- Sysmon valida la ruta del ejecutable registrado en el servicio antes de reconfigurarlo.
- El hook pre-commit registra solo nombres de archivos staged y evita incorporar cambios unstaged del changelog.
- El ejecutable se empaqueta como aplicación gráfica sin consola externa.
- Los resultados ARP repetidos para el mismo par IP/MAC se deduplican; las categorías de tipo se etiquetan como estimadas.
### Correcciones
- Se corrigieron la indentación, la pertenencia de métodos a `TangieSecurityCore`, el bucle principal y la ruta estándar del hook `pre-commit`.