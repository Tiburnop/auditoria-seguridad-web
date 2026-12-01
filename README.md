# Auditoría de Seguridad Web, explicada para humanos

Herramienta en Python que analiza la superficie expuesta de una web y genera un **informe PDF que entiende cualquiera**, no solo un técnico.

![Portada del informe generado contra OWASP Juice Shop](docs/img/portada.png)

La mayoría de escáneres devuelven una lista de puertos, cabeceras y códigos CVE que solo entiende un especialista. Esta herramienta da a cada hallazgo cinco partes:

| Campo | Para quién |
|---|---|
| **Qué hay** | Lo que se ha encontrado, en una frase |
| **Qué significa** | Explicación técnica breve |
| **Riesgo** | Qué podría hacer un atacante con ello |
| **Ejemplo sencillo** | Una analogía cotidiana que entiende cualquier dueño de negocio |
| **Recomendación** | Qué hacer para arreglarlo |

![Ejemplo de hallazgo en el informe](docs/img/hallazgo.png)

## Qué comprueba

**Servidor y red**
- Puertos abiertos y servicios expuestos (Nmap), con explicación del riesgo de cada servicio (RDP, bases de datos, FTP, Telnet…)
- Certificado TLS: validez, caducidad, autofirmado y protocolos obsoletos
- Si el sitio ofrece HTTPS

**Aplicación web**
- Cabeceras de seguridad (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Rutas y archivos sensibles expuestos (`.git/`, `.env`, copias de seguridad, paneles de administración…)
- Cookies sin `Secure`, `HttpOnly` o `SameSite`
- Detección de la tecnología usada (servidor, lenguaje, CMS) a partir de cabeceras y HTML

**Vulnerabilidades conocidas**
- Cruce de la tecnología y versión detectadas con la base de datos **NVD** del NIST
- Para productos conocidos se usa coincidencia por **identificador CPE y versión**, y la severidad sale del **CVSS** real del CVE
- Si no hay CPE, se hace una búsqueda por palabras clave, que se marca explícitamente como "por verificar" para no inflar el informe con falsos positivos

**Dominio y correo**
- SPF, DKIM y DMARC: si alguien podría enviar correos haciéndose pasar por la empresa
- WHOIS: fecha de caducidad del dominio
- Subdominios comunes expuestos
- Filtraciones de datos del dominio vía *Have I Been Pwned* (requiere que el dueño verifique el dominio)

**Resultado**
- Puntuación de 0 a 100 y nota de la A a la F
- Informe JSON con todos los datos técnicos
- Informe PDF con resumen ejecutivo, gráfico por severidad y detalle de cada hallazgo; opcionalmente incluye una captura de la web

![Resumen ejecutivo del informe](docs/img/resumen.png)

## Uso legal

> ⚠️ Ejecuta esta herramienta **solo** contra sistemas que sean tuyos, entornos de prueba (OWASP Juice Shop, DVWA, `scanme.nmap.org`) o sistemas para los que tengas **autorización explícita y por escrito** del propietario. Escanear sistemas ajenos sin permiso puede ser delito.

## Instalación

Requisitos:
- **Python 3.10 o superior**
- **[Nmap](https://nmap.org/download)** instalado y en el PATH. En Windows, el instalador oficial lo añade solo; para comprobarlo, ejecuta `nmap --version`. Sin Nmap la herramienta funciona igualmente, pero el informe no incluye el análisis de puertos.
- **Docker** (opcional), solo para levantar OWASP Juice Shop como web de pruebas

```bash
git clone https://github.com/Tiburnop/auditoria-seguridad-web.git
cd auditoria-seguridad-web
python -m venv venv
```

Activa el entorno virtual según tu terminal:

| Terminal | Comando |
|---|---|
| Linux / macOS | `source venv/bin/activate` |
| Windows (Git Bash) | `source venv/Scripts/activate` |
| Windows (PowerShell) | `venv\Scripts\Activate.ps1` |

```bash
pip install -r requirements.txt
```

Opcional, para incluir una captura de la web en el informe:

```bash
pip install -r requirements-captura.txt
playwright install chromium
```

## Prueba rápida (5 minutos)

Para probarlo sin tocar ningún sistema ajeno, levanta una tienda vulnerable a propósito en tu propio ordenador y analízala:

```bash
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop   # espera ~20 s a que arranque
python scripts/recon.py --target 127.0.0.1 --web-port 3000 --port-range 3000 --output informes/reporte.json
python scripts/generar_informe.py --input informes/reporte.json --output informes/informe.pdf --cliente "Prueba Juice Shop"
```

Abre `informes/informe.pdf` y ya tienes tu primer informe. La carpeta `informes/` se crea sola y está excluida de git, así que tus resultados nunca se suben por accidente.

## Uso

### 1. Escanear

```bash
# Objetivo público de pruebas autorizado por Nmap
python scripts/recon.py --target scanme.nmap.org --output informes/reporte.json

# Una web propia o con permiso del dueño
python scripts/recon.py --target ejemplo.com --scheme https --output informes/reporte.json
```

| Opción | Descripción |
|---|---|
| `--target` | Dominio o IP a analizar |
| `--domain` | Dominio real para las comprobaciones de correo/WHOIS/subdominios si `--target` es una IP |
| `--port-range` | Rango de puertos para Nmap (por defecto `1-1000`) |
| `--scheme` | `http` o `https` |
| `--web-port` | Puerto de la web si no es el estándar (p. ej. `3000`) |
| `--hibp-key` | Clave de API de Have I Been Pwned (opcional) |
| `--output` | Archivo JSON de salida |

### 2. Generar el informe PDF

```bash
python scripts/capturar_pantalla.py --url http://127.0.0.1:3000 --output informes/captura.png   # opcional
python scripts/generar_informe.py --input informes/reporte.json --output informes/informe.pdf --cliente "Nombre del cliente" --screenshot informes/captura.png
```

### Con Docker

```bash
docker build -t auditoria-web .
docker run --rm -v "$(pwd)/informes:/app/salida" auditoria-web --target scanme.nmap.org --output /app/salida/reporte.json
```

## Ejemplos

En [`ejemplos/`](ejemplos/) hay informes reales generados contra objetivos de prueba autorizados:

- [`informe-scanme.pdf`](ejemplos/informe-scanme.pdf): análisis de `scanme.nmap.org`. Detecta Apache 2.4.7 y lo cruza con CVEs reales (CVSS 9.8)
- [`informe-juiceshop.pdf`](ejemplos/informe-juiceshop.pdf): análisis de OWASP Juice Shop en local, con captura en la portada

Junto a cada PDF está el JSON con todos los datos técnicos (`reporte-*.json`).

## Estructura

```
scripts/
├── recon.py               # Escáner: todas las comprobaciones y el informe JSON
├── generar_informe.py     # Convierte el JSON en un PDF legible
└── capturar_pantalla.py   # Captura de la web para la portada del informe
ejemplos/                  # Informes de ejemplo
docs/img/                  # Imágenes del README
```

## Hoja de ruta

- [ ] Capa de IA: resumen ejecutivo y plan de acción priorizado, generados por un LLM a partir de los hallazgos
- [ ] Interfaz web para lanzar análisis y consultar informes
- [ ] Verificación de propiedad del dominio (registro DNS TXT) antes de escanear
- [ ] Monitorización periódica con avisos cuando algo cambia (certificado a punto de caducar, puerto nuevo abierto, CVE nuevo)
- [ ] Subdominios por Certificate Transparency

## Autor

**Rafael Galvañ Pomares**: desarrollador de aplicaciones multiplataforma con especialización en ciberseguridad.
[LinkedIn](https://www.linkedin.com/in/rafael-galva%C3%B1-pomares-2876a3346/)

Licencia [MIT](LICENSE).
