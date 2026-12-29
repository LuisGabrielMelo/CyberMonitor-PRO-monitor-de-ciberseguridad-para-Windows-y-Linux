# CyberMonitor PRO

Monitor defensivo y de auditoría para Windows 10/11 y Linux: usuarios, sesiones, conexiones,
procesos, registros del sistema y alertas. Trabaja en modo solo lectura sobre tu propio equipo.

## Cómo ejecutarlo

**Windows:** instalá Python 3.12+ y hacé doble clic en `run.bat`.

**Manual (Windows o Linux):**

```
python -m venv .venv
.venv\Scripts\activate          # Linux: source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

## Qué necesita permisos de administrador

La app arranca como usuario estándar. En Windows tenés el botón **Reiniciar como admin**.

| Función | Sin admin | Con admin |
|---|---|---|
| Usuarios, sesiones, conexiones, procesos | Sí (algunos procesos sin ruta) | Completo |
| Registro de Seguridad de Windows (logins, fallos, cambios de cuentas) | No | Sí |
| Captura de paquetes (requiere además [Npcap](https://npcap.com)) | No | Sí |

Si no aparecen intentos fallidos aun como administrador, revisá que la directiva de auditoría
de Windows registre los errores de inicio de sesión. La app no la modifica.

Si la vas a usar elevada, guardá la carpeta donde solo un administrador pueda escribir:
así otro programa no puede reemplazar el código que después se ejecuta con privilegios.

## Estructura

| Archivo | Función |
|---|---|
| `main.py` | Ventana principal e hilos de actualización |
| `engine.py` | Conecta monitores, registros y alertas (sin interfaz) |
| `dashboard.py`, `pages.py`, `ui_common.py` | Interfaz |
| `users_monitor.py` | Usuarios y sesiones |
| `network_monitor.py` | Conexiones, reglas, tráfico y captura Scapy |
| `process_monitor.py` | Procesos y heurísticas |
| `logs_manager.py` | Eventos del sistema, auditoría y exportación |
| `alerts_manager.py` | Alertas INFO, WARNING, HIGH y CRITICAL |
| `database.py`, `settings.py` | SQLite y configuración |

Los datos se guardan en `%LOCALAPPDATA%\CyberMonitorPRO` (Linux:
`~/.local/share/cybermonitor_pro`). Con la variable `CYBERMONITOR_HOME` elegís otra carpeta.

## Reglas de conexión

Se editan en **Configuración** en formato JSON. Ejemplo:

```json
{"name": "Base de datos hacia Internet", "severity": "HIGH",
 "ports": [3306, 5432], "direction": "any", "external_only": true}
```

Campos: `name`, `severity`, `ports`, `process` (expresión regular), `cidr`,
`direction` (`any`, `entrante`, `saliente`, `escucha`) y `external_only`.
La lista de bloqueo admite una IP o red por línea y genera alertas CRITICAL.
**No bloquea el tráfico**: solo avisa.

## Privacidad y seguridad

- No lee contraseñas, hashes, líneas de comandos ni variables de entorno.
- No abre puertos, no escanea redes, no mata procesos ni cambia configuraciones.
- La captura se inicia a mano, en modo no promiscuo y no guarda el contenido de los paquetes.
- Las acciones de la propia herramienta quedan en Registros → Acciones de CyberMonitor.
- Los informes contienen nombres de usuario, IP y rutas: compartilos con cuidado.

## Limitaciones

- No es un antivirus ni un EDR: las heurísticas señalan cosas para revisar.
- El sistema operativo no informa bytes por conexión; el tráfico es total, o por IP con Scapy.
- Consulta por intervalos: algo que dure menos que el intervalo puede no verse.
- No verifica firmas digitales ni reputación de IP en línea.
- El estado de bloqueo de cuentas en Linux requiere root.

## Pruebas

```
pip install pytest
python -m pytest -q
```

## Licencias de terceros

Si pensás distribuirla o venderla, revisá antes las licencias: PySide6 es LGPL y Scapy es GPL-2.0.
