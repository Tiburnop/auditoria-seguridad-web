"""
recon.py — Herramienta de reconocimiento para auditorías de seguridad web.

USO LEGAL: ejecuta esto SOLO contra objetivos que sean tuyos, de tu entorno
de pruebas local (ej. OWASP Juice Shop / DVWA en Docker), o para los que
tengas autorización explícita del propietario.

Uso:
    python recon.py --target localhost --port-range 1-1000 --web-port 3000

Requisitos:
    pip install requests
    Nmap instalado y accesible en el PATH del sistema
"""

import argparse
import os
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import uuid
from urllib.parse import quote
from datetime import datetime, timezone

import dns.resolver
import requests
import whois

SEVERIDAD_ORDEN = {"critica": 0, "alta": 1, "media": 2, "baja": 3, "info": 4}


def hallazgo(titulo, severidad, que_hay, que_significa, riesgo, recomendacion, categoria, ejemplo_sencillo):
    return {
        "titulo": titulo,
        "severidad": severidad,
        "categoria": categoria,
        "que_hay": que_hay,
        "que_significa": que_significa,
        "riesgo": riesgo,
        "ejemplo_sencillo": ejemplo_sencillo,
        "recomendacion": recomendacion,
    }


# ---------------------------------------------------------------------------
# PUERTOS: que son, por que importan, y un ejemplo sencillo de cada uno.
# ---------------------------------------------------------------------------

INFO_PUERTOS = {
    21: ("FTP", "Servicio de transferencia de archivos. Muy a menudo transmite usuario y contraseña sin cifrar.", "alta",
         "Es como gritar tu contraseña en voz alta por el pasillo del colegio para que tu amigo la oiga desde lejos: cualquiera que pase por ahí también la escucha."),
    22: ("SSH", "Acceso remoto por terminal, cifrado. Si está abierto a internet, es un objetivo habitual de ataques de fuerza bruta.", "media",
         "Es como tener una puerta con una cerradura muy buena, pero visible desde la calle: alguien podría quedarse toda la noche probando llaves a ver si alguna encaja."),
    23: ("Telnet", "Acceso remoto por terminal SIN cifrar. Cualquiera que intercepte el tráfico puede ver usuario y contraseña.", "critica",
         "Es como hablar por un megáfono en vez de al oído: todo el que este cerca escucha exactamente lo que dices, contraseña incluida."),
    25: ("SMTP", "Envío de correo. Mal configurado puede permitir que el servidor se use para enviar spam en tu nombre.", "media",
         "Es como dejar tu buzón de correos sin llave: cualquiera podría meter cartas y firmarlas como si las hubieras escrito tu."),
    80: ("HTTP", "Tráfico web sin cifrar. Los datos viajan en texto plano y pueden ser interceptados.", "media",
         "Es como mandar una postal sin sobre: cualquiera que la toque por el camino puede leer lo que pone."),
    443: ("HTTPS", "Tráfico web cifrado. Es el estado normal y deseable para una web, pero conviene revisar la configuración del certificado.", "info",
          "Es como mandar la carta dentro de un sobre sellado que solo la persona correcta puede abrir. Esto está bien, solo hay que comprobar que el sobre es de buena calidad."),
    3306: ("MySQL", "Base de datos. Si está accesible desde fuera de la red interna, es un objetivo muy valioso para un atacante.", "alta",
           "Es como dejar el armario donde se guardan todos los diarios secretos de la clase abierto de par en par en el patio."),
    3389: ("RDP", "Escritorio remoto de Windows. Expuesto a internet es uno de los vectores de entrada de ransomware más comunes.", "critica",
           "Es como dejar la llave de casa colgada fuera con un cartel que dice 'aquí está la llave'."),
    5432: ("PostgreSQL", "Base de datos. Igual que MySQL, no debería ser accesible desde fuera de la red interna.", "alta",
           "Igual que con el armario de los diarios secretos: si está a la vista de cualquiera en el patio, no es privado."),
    6379: ("Redis", "Base de datos en memoria. Por defecto muchas veces no pide contraseña: si está expuesta, cualquiera puede leer o borrar sus datos.", "alta",
           "Es como un cajón de la clase donde se guardan notas y no hace falta ni pedir permiso para abrirlo: cualquiera puede coger o tirar lo que hay dentro."),
    27017: ("MongoDB", "Base de datos. Históricamente muy atacada cuando queda expuesta sin autenticación.", "alta",
            "Como una caja fuerte sin combinación: parece segura por fuera, pero se abre solo con empujarla."),
}


def interpretar_puertos_nmap(raw_output: str) -> list:
    hallazgos = []
    patron = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)", re.MULTILINE)
    for match in patron.finditer(raw_output):
        puerto = int(match.group(1))
        servicio_detectado = match.group(2)
        nombre, descripcion, severidad, ejemplo = INFO_PUERTOS.get(
            puerto,
            (servicio_detectado, "Servicio no catalogado todavía en esta herramienta.", "info",
             "Es un servicio nuevo para esta herramienta: como un juguete que nadie ha etiquetado todavía si es seguro o no."),
        )
        hallazgos.append(hallazgo(
            titulo=f"Puerto {puerto} ({nombre}) abierto",
            severidad=severidad,
            que_hay=f"El puerto {puerto}/tcp está abierto y respondiendo como {nombre}.",
            que_significa=descripcion,
            riesgo="Cualquier servicio expuesto es una posible puerta de entrada. Cuanto más crítico el servicio, mayor el impacto si se compromete.",
            ejemplo_sencillo=ejemplo,
            recomendacion="Si este servicio no necesita ser público, ciérralo o restríngelo por firewall solo a las IPs necesarias.",
            categoria="red",
        ))
    return hallazgos


def run_nmap(target: str, port_range: str) -> dict:
    print(f"[*] Escaneando puertos {port_range} en {target} con Nmap...")
    try:
        result = subprocess.run(
            ["nmap", "-sV", "-p", port_range, target],
            capture_output=True,
            text=True,
            timeout=300,
        )
        hallazgos = interpretar_puertos_nmap(result.stdout)
        return {"raw_output": result.stdout, "errors": result.stderr, "hallazgos": hallazgos}
    except FileNotFoundError:
        return {"error": "Nmap no está instalado o no está en el PATH.", "hallazgos": []}
    except subprocess.TimeoutExpired:
        return {"error": "El escaneo de Nmap ha superado el tiempo límite.", "hallazgos": []}


# ---------------------------------------------------------------------------
# CABECERAS HTTP
# ---------------------------------------------------------------------------

INFO_CABECERAS = {
    "Content-Security-Policy": (
        "Le dice al navegador qué recursos (scripts, imágenes, estilos) tiene permitido cargar la página.",
        "Sin ella, si un atacante consigue inyectar código (por ejemplo vía un formulario mal validado), el navegador lo ejecutará sin restricciones. Esto se conoce como Cross-Site Scripting (XSS) y puede usarse para robar sesiones de usuarios.",
        "Configura una política CSP restrictiva que solo permita cargar recursos desde tu propio dominio.",
        "alta",
        "Imagina un patio de recreo donde cualquiera puede repartir chuches a los niños sin que el profesor lo compruebe: un desconocido podría dar 'chuches trampa' y los niños las cogerían sin darse cuenta de que son peligrosas.",
    ),
    "Strict-Transport-Security": (
        "Obliga al navegador a usar siempre HTTPS con este sitio, incluso si el usuario escribe la dirección en http://.",
        "Sin ella, un atacante en la misma red (ej. un wifi público) podría forzar una conexión sin cifrar e interceptar los datos (ataque de downgrade).",
        "Añade la cabecera HSTS con una duración de al menos 6 meses una vez confirmes que todo tu sitio funciona correctamente en HTTPS.",
        "media",
        "Es como enviar una carta importante sin cerrar el sobre: cualquiera que la vea de camino al buzón puede leerla o incluso cambiar lo que pone antes de que llegue.",
    ),
    "X-Frame-Options": (
        "Controla si tu web puede mostrarse dentro de un iframe en otra página.",
        "Sin ella, un atacante podría incrustar tu web dentro de una página falsa y engañar a los usuarios para que hagan clic en botones sin darse cuenta (ataque de clickjacking).",
        "Añade X-Frame-Options: SAMEORIGIN salvo que necesites explícitamente permitir iframes externos.",
        "media",
        "Es como poner un cristal con dibujos falsos delante de una ventana: crees que estás apretando un botón, pero en realidad estás tocando otra cosa escondida detrás.",
    ),
    "X-Content-Type-Options": (
        "Evita que el navegador intente adivinar el tipo de un archivo distinto al declarado por el servidor.",
        "Sin ella, un archivo subido como imagen podría ser interpretado como script por el navegador en ciertos escenarios, abriendo la puerta a ataques XSS.",
        "Añade X-Content-Type-Options: nosniff, es una cabecera sencilla y sin efectos secundarios.",
        "baja",
        "Es como si en clase un cuaderno etiquetado 'dibujo' se leyera de repente como si fueran instrucciones: el profesor (el navegador) se confunde sobre qué es cada cosa.",
    ),
    "Referrer-Policy": (
        "Controla cuánta información de la URL de origen se envía cuando un usuario hace clic en un enlace hacia otro sitio.",
        "Sin restricción, URLs con datos sensibles (tokens, IDs de sesión en la propia URL) podrían filtrarse a sitios externos a través de la cabecera Referer.",
        "Añade Referrer-Policy: strict-origin-when-cross-origin como valor razonable por defecto.",
        "baja",
        "Es como si cada vez que vas a casa de un amigo le contaras también de dónde vienes exactamente y tu dirección completa, aunque no hiciera falta para nada.",
    ),
    "Permissions-Policy": (
        "Controla qué funciones del navegador (cámara, micrófono, geolocalización...) puede usar la página y sus iframes.",
        "Sin ella, contenido de terceros incrustado en tu página podría intentar acceder a cámara/micrófono/ubicación del usuario sin que lo esperes.",
        "Define explícitamente qué funciones necesitas realmente y desactiva el resto.",
        "baja",
        "Es como dejar que cualquier visita en tu casa pueda encender la cámara o el micrófono de tu habitación sin preguntar antes.",
    ),
}


def check_security_headers(url: str):
    print(f"[*] Comprobando cabeceras de seguridad en {url}...")
    try:
        response = requests.get(url, timeout=10)
        hallazgos = []
        encontradas = {}
        for header, (que_significa, riesgo, recomendacion, severidad, ejemplo) in INFO_CABECERAS.items():
            valor = response.headers.get(header)
            encontradas[header] = valor if valor else "AUSENTE"
            if not valor:
                hallazgos.append(hallazgo(
                    titulo=f"Cabecera {header} ausente",
                    severidad=severidad,
                    que_hay=f"El servidor no envía la cabecera {header} en sus respuestas.",
                    que_significa=que_significa,
                    riesgo=riesgo,
                    ejemplo_sencillo=ejemplo,
                    recomendacion=recomendacion,
                    categoria="web",
                ))
        return {
            "status_code": response.status_code,
            "server": response.headers.get("Server", "desconocido"),
            "headers_checked": encontradas,
            "hallazgos": hallazgos,
        }, response
    except requests.RequestException as exc:
        return {"error": f"No se ha podido conectar: {exc}", "hallazgos": []}, None


# ---------------------------------------------------------------------------
# RUTAS Y ARCHIVOS SENSIBLES EXPUESTOS
# ---------------------------------------------------------------------------

RUTAS_SENSIBLES = [
    ("/.git/config", "Repositorio Git expuesto", "critica",
     "La carpeta .git de un proyecto contiene todo el historial del código fuente, incluidas versiones antiguas que a veces tienen contraseñas olvidadas.",
     "Un atacante puede descargar el repositorio entero y leer el código fuente completo de tu web, incluyendo secretos que se borraron pero siguen en el historial.",
     "Es como tirar a la basura un cuaderno entero con todos tus borradores en vez de solo la página que no querías, y dejarlo justo en la puerta de tu casa para que cualquiera lo coja.",
     "Elimina la carpeta .git del servidor de producción o bloquea el acceso a ella desde el servidor web."),
    ("/.env", "Archivo de variables de entorno expuesto", "critica",
     "El archivo .env suele contener contraseñas de bases de datos, claves de API y otros secretos de configuración.",
     "Si un atacante descarga este archivo, obtiene directamente las llaves de acceso a tus sistemas más importantes.",
     "Es como dejar un post-it con todas tus contraseñas pegado en el cristal de la puerta de entrada, a la vista de cualquiera que pase por la calle.",
     "Mueve el archivo .env fuera de la carpeta pública del servidor web y comprueba que el servidor está configurado para no servir archivos que empiecen por punto."),
    ("/phpmyadmin/", "Panel de administración de base de datos accesible", "alta",
     "phpMyAdmin permite gestionar la base de datos completa desde el navegador.",
     "Si está accesible públicamente y con contraseñas débiles o por defecto, un atacante podría entrar directamente a toda tu base de datos.",
     "Es como dejar la puerta de la sala de profesores abierta de par en par: cualquiera que la encuentre puede entrar a mirar las notas de todos.",
     "Restringe el acceso a este panel solo desde tu propia red (VPN o IP fija), no lo dejes abierto a todo internet."),
    ("/backup.zip", "Posible copia de seguridad expuesta", "alta",
     "Un archivo de backup accesible públicamente puede contener una copia completa de la web, base de datos incluida.",
     "Un atacante puede descargar el backup y tener acceso offline a todo el contenido y estructura de tu sistema.",
     "Es como guardar una copia de la llave de tu casa debajo del felpudo de la entrada: parece escondida, pero es el primer sitio donde alguien mira.",
     "No guardes copias de seguridad dentro de carpetas accesibles públicamente por el servidor web."),
    ("/.DS_Store", "Archivo de sistema expuesto", "baja",
     "Este archivo (típico de Mac) lista los nombres de otros archivos y carpetas del directorio, aunque no estén enlazados desde la web.",
     "Un atacante puede usarlo para descubrir nombres de archivos o carpetas que no pretendías que se vieran.",
     "Es como dejar el índice de un libro secreto a la vista, aunque las páginas en si estén guardadas.",
     "Configura tu servidor para bloquear el acceso a archivos que empiecen por punto."),
]


def check_exposed_paths(base_url: str) -> list:
    print(f"[*] Comprobando rutas y archivos sensibles en {base_url}...")
    hallazgos = []
    base_url = base_url.rstrip("/")

    # Muchas apps modernas (SPA: Angular/React/Vue) devuelven código 200 con
    # la MISMA página principal para cualquier ruta que no reconocen (su
    # propio sistema de navegacion interno). Para no generar falsos positivos,
    # primero pedimos una ruta inventada como referencia y comparamos contra
    # ella antes de dar nada por válido.
    ruta_inventada = "/esto-no-deberia-existir-" + uuid.uuid4().hex[:8]
    try:
        baseline = requests.get(base_url + ruta_inventada, timeout=6)
        baseline_len = len(baseline.content)
        baseline_status = baseline.status_code
        baseline_type = baseline.headers.get("Content-Type", "")
    except requests.RequestException:
        baseline_len, baseline_status, baseline_type = None, None, None

    for ruta, titulo, severidad, que_significa, riesgo, ejemplo, recomendacion in RUTAS_SENSIBLES:
        try:
            resp = requests.get(base_url + ruta, timeout=6)
        except requests.RequestException:
            continue

        if resp.status_code != 200:
            continue

        parece_ser_el_catch_all_de_una_spa = (
            baseline_len is not None
            and baseline_status == resp.status_code
            and baseline_type == resp.headers.get("Content-Type", "")
            and abs(len(resp.content) - baseline_len) < 20
        )
        if parece_ser_el_catch_all_de_una_spa:
            continue

        hallazgos.append(hallazgo(
            titulo=titulo,
            severidad=severidad,
            que_hay=f"La ruta {ruta} responde con código 200 y contenido distinto al de una ruta genérica (existe de verdad, no es un falso positivo de enrutado).",
            que_significa=que_significa,
            riesgo=riesgo,
            ejemplo_sencillo=ejemplo,
            recomendacion=recomendacion,
            categoria="exposicion",
        ))
    return hallazgos


# ---------------------------------------------------------------------------
# SEGURIDAD DE COOKIES
# ---------------------------------------------------------------------------

INFO_FLAGS_COOKIE = {
    "Secure": (
        "Indica al navegador que esta cookie solo debe enviarse por conexiones HTTPS cifradas.",
        "Sin este flag, la cookie (que a menudo identifica tu sesión iniciada) podría viajar sin cifrar y ser interceptada en una red insegura.",
        "Es como enviar la llave de tu taquilla del gimnasio por una postal abierta en vez de en un sobre cerrado.",
    ),
    "HttpOnly": (
        "Impide que el código JavaScript de la propia página pueda leer esta cookie.",
        "Sin este flag, si un atacante consigue inyectar código en la página (XSS), podría leer directamente la cookie de sesión y suplantar al usuario.",
        "Es como dejar la nota con tu contraseña encima de la mesa en vez de guardarla en un cajón: cualquiera que entre en la habitación (el código de la página) puede leerla.",
    ),
    "SameSite": (
        "Controla si la cookie se envía cuando la petición viene desde otra web distinta.",
        "Sin esta protección, otra web podría hacer que tu navegador envíe acciones no deseadas usando tu sesión ya iniciada (ataque CSRF).",
        "Es como si cualquier desconocido pudiera usar tu carnet del colegio para entrar en tu nombre solo con enseñarlo, sin comprobar que realmente eres tu.",
    ),
}


def check_cookie_security(response) -> list:
    if response is None:
        return []
    print("[*] Comprobando seguridad de las cookies...")
    hallazgos = []
    try:
        set_cookie_headers = response.raw.headers.getlist("Set-Cookie")
    except Exception:
        set_cookie_headers = []

    for cookie_str in set_cookie_headers:
        nombre_cookie = cookie_str.split("=")[0].strip()
        partes = cookie_str.lower()
        for flag, (que_significa, riesgo, ejemplo) in INFO_FLAGS_COOKIE.items():
            if flag.lower() not in partes:
                hallazgos.append(hallazgo(
                    titulo=f"Cookie '{nombre_cookie}' sin flag {flag}",
                    severidad="media",
                    que_hay=f"La cookie '{nombre_cookie}' se establece sin el atributo {flag}.",
                    que_significa=que_significa,
                    riesgo=riesgo,
                    ejemplo_sencillo=ejemplo,
                    recomendacion=f"Añade el atributo {flag} a esta cookie al configurarla en el servidor.",
                    categoria="web",
                ))
    return hallazgos


# ---------------------------------------------------------------------------
# TLS / SSL
# ---------------------------------------------------------------------------

def check_tls(target: str, scheme_usado: str) -> list:
    """Comprueba el certificado y el protocolo TLS del puerto 443, sea o no
    el esquema que se está usando para el resto del escaneo."""
    print(f"[*] Comprobando TLS/SSL en {target}:443...")
    hallazgos = []
    protocolo = None
    cert = None
    error_certificado = None

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((target, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                protocolo = ssock.version()
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        error_certificado = str(exc)
        try:
            ctx_sin_validar = ssl.create_default_context()
            ctx_sin_validar.check_hostname = False
            ctx_sin_validar.verify_mode = ssl.CERT_NONE
            with socket.create_connection((target, 443), timeout=6) as sock:
                with ctx_sin_validar.wrap_socket(sock, server_hostname=target) as ssock:
                    protocolo = ssock.version()
        except Exception:
            pass
    except (ConnectionRefusedError, OSError, TimeoutError):
        if scheme_usado == "http":
            hallazgos.append(hallazgo(
                titulo="El sitio no ofrece HTTPS",
                severidad="alta",
                que_hay="No se ha podido establecer una conexión TLS en el puerto 443.",
                que_significa="El sitio parece funcionar únicamente sobre HTTP sin cifrar, sin alternativa segura en HTTPS.",
                riesgo="Todos los datos (incluidos formularios de login si los hay) viajan sin cifrar y pueden ser leídos o modificados por cualquiera en el camino.",
                ejemplo_sencillo="Es como mandar todas tus cartas sin sobre, siempre: cualquiera que las toque de camino puede leerlas o cambiarlas.",
                recomendacion="Configura un certificado TLS (por ejemplo gratuito con Let's Encrypt) y fuerza HTTPS en todo el sitio.",
                categoria="tls",
            ))
        return hallazgos

    if error_certificado:
        hallazgos.append(hallazgo(
            titulo="Certificado TLS no válido o autofirmado",
            severidad="media",
            que_hay=f"La conexión TLS no se pudo validar correctamente: {error_certificado}",
            que_significa="El certificado presentado no está firmado por una autoridad de confianza reconocida por defecto, o no coincide con el dominio.",
            riesgo="Los navegadores mostrarán una advertencia de seguridad a los visitantes, y un atacante podría más fácilmente hacerse pasar por el servidor real sin que se note.",
            ejemplo_sencillo="Es como presentar un carnet de identidad hecho a mano en vez de uno oficial: podría ser tuyo de verdad, pero nadie puede confiar en el a simple vista.",
            recomendacion="Usa un certificado emitido por una autoridad reconocida (ej. Let's Encrypt, gratuito) en vez de uno autofirmado.",
            categoria="tls",
        ))

    if protocolo in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        hallazgos.append(hallazgo(
            titulo=f"Protocolo TLS obsoleto en uso: {protocolo}",
            severidad="alta",
            que_hay=f"El servidor acepta conexiones usando {protocolo}, una versión antigua del protocolo.",
            que_significa="Las versiones antiguas de TLS/SSL tienen fallos de seguridad conocidos y ya no se consideran seguras.",
            riesgo="Un atacante con herramientas conocidas podría forzar el uso de esta versión antigua y romper el cifrado de la conexión.",
            ejemplo_sencillo="Es como seguir usando una cerradura antigua de la que ya circulan copias de la llave por internet, en vez de cambiarla por una nueva.",
            recomendacion="Desactiva TLS 1.0/1.1 y SSLv3 en la configuración del servidor, dejando activo solo TLS 1.2 y TLS 1.3.",
            categoria="tls",
        ))

    if cert:
        try:
            fecha_exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            dias_restantes = (fecha_exp - datetime.utcnow()).days
            if dias_restantes < 0:
                hallazgos.append(hallazgo(
                    titulo="Certificado TLS caducado",
                    severidad="alta",
                    que_hay=f"El certificado caduco el {cert['notAfter']}.",
                    que_significa="El certificado que presenta el servidor ya no es válido según su fecha de caducidad.",
                    riesgo="Los navegadores bloquearán o avisarán fuertemente a los usuarios, y técnicamente la conexión ya no ofrece garantias de identidad.",
                    ejemplo_sencillo="Es como seguir usando un carnet de identidad caducado: aunque la foto se parezca, ya no debería servir para identificarte.",
                    recomendacion="Renueva el certificado cuanto antes; si usas Let's Encrypt, comprueba que la renovación automática está funcionando.",
                    categoria="tls",
                ))
            elif dias_restantes < 15:
                hallazgos.append(hallazgo(
                    titulo=f"Certificado TLS a punto de caducar ({dias_restantes} días)",
                    severidad="media",
                    que_hay=f"El certificado caduca el {cert['notAfter']}.",
                    que_significa="Quedan menos de 15 días para que el certificado deje de ser válido.",
                    riesgo="Si caduca sin renovarse, el sitio empezara a mostrar avisos de seguridad a todos los visitantes.",
                    ejemplo_sencillo="Es como un carnet que caduca la semana que viene: todavía sirve, pero hay que renovarlo ya para no quedarte sin el de golpe.",
                    recomendacion="Renueva el certificado o revisa que la renovación automática está configurada correctamente.",
                    categoria="tls",
                ))
        except Exception:
            pass

    return hallazgos


# ---------------------------------------------------------------------------
# FINGERPRINTING: que tecnología usa la web
# ---------------------------------------------------------------------------

PISTAS_HTML = {
    "WordPress": r"wp-content|wp-includes",
    "Angular": r'ng-version="([\d\.]+)"',
    "jQuery": r'jquery[-.]([\d\.]+)\.js',
    "React": r"data-reactroot|react-dom",
}


def detectar_tecnologia(response) -> list:
    """Devuelve una lista de dicts {nombre, versión, fuente} a partir de
    cabeceras y pistas sencillas en el HTML. Es detección básica, no exhaustiva."""
    tecnologias = []
    if response is None:
        return tecnologias

    for cabecera in ("Server", "X-Powered-By"):
        valor = response.headers.get(cabecera, "")
        if not valor:
            continue
        match = re.match(r"([A-Za-z][A-Za-z0-9\-\.]*)/?([\d][\d\.]*)?", valor)
        if match and match.group(1):
            tecnologias.append({"nombre": match.group(1), "version": match.group(2), "fuente": f"cabecera {cabecera}"})

    texto = getattr(response, "text", "") or ""
    for nombre, patron in PISTAS_HTML.items():
        m = re.search(patron, texto, re.IGNORECASE)
        if m:
            version = m.group(1) if m.groups() else None
            tecnologias.append({"nombre": nombre, "version": version, "fuente": "contenido HTML"})

    return tecnologias


def tecnologia_a_hallazgos(tecnologias: list) -> list:
    if not tecnologias:
        return [hallazgo(
            titulo="No se ha podido identificar la tecnología del sitio",
            severidad="info",
            que_hay="Ni las cabeceras (Server, X-Powered-By) ni el contenido HTML han revelado pistas claras sobre el stack tecnológico usado.",
            que_significa="Esto puede deberse a que el servidor oculta deliberadamente esta información (buena práctica), o a que esta herramienta aún no reconoce las pistas concretas de esta tecnología.",
            riesgo="Sin riesgo asociado: de hecho, ocultar esta información dificulta el trabajo de un atacante que buscará vulnerabilidades específicas de una versión conocida.",
            ejemplo_sencillo="Es como no llevar ninguna etiqueta visible con la marca de tu cerradura: a un ladrón le cuesta más saber qué llave maestra probar.",
            recomendacion="Ninguna acción necesaria por este punto. Si en el futuro se añaden más técnicas de detección, se podrá profundizar más aquí.",
            categoria="fingerprint",
        )]
    lista_texto = ", ".join(f"{t['nombre']} {t['version'] or ''}".strip() for t in tecnologias)
    return [hallazgo(
        titulo="Tecnologías detectadas",
        severidad="info",
        que_hay=f"Se ha identificado el siguiente stack tecnológico: {lista_texto}.",
        que_significa="Saber qué tecnología y versión usa una web permite después buscar vulnerabilidades conocidas específicas de esa versión.",
        riesgo="Cuanta más información tenga un atacante sobre tu stack exacto, más fácil le resulta buscar exploits específicos en vez de probar a ciegas.",
        ejemplo_sencillo="Es como llevar puesta una camiseta que dice la marca y el modelo exacto de la cerradura de tu casa: no es peligroso por sí solo, pero le ahorra trabajo a quien quiera intentar abrirla.",
        recomendacion="Considera ocultar cabeceras que revelen la versión exacta (Server, X-Powered-By) y mantén todo el stack actualizado a la última versión estable.",
        categoria="fingerprint",
    )]


# ---------------------------------------------------------------------------
# CVE: cruzar tecnología detectada con vulnerabilidades públicas conocidas
#
# Si conocemos el identificador CPE del producto (tabla CPE_CONOCIDOS), se
# consulta el NVD por CPE exacto + versión (cpeName + isVulnerable): el NVD
# devuelve solo CVEs cuya configuración vulnerable incluye esa versión.
# Si no, se cae a una búsqueda por PALABRAS CLAVE, que es solo una pista y
# puede dar falsos positivos: esos hallazgos se marcan como tal.
# ---------------------------------------------------------------------------

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# nombre detectado (en minúsculas) -> "vendor:producto" en el diccionario CPE del NVD
CPE_CONOCIDOS = {
    "apache": "apache:http_server",
    "nginx": "f5:nginx",
    "php": "php:php",
    "microsoft-iis": "microsoft:internet_information_services",
    "openssh": "openbsd:openssh",
    "wordpress": "wordpress:wordpress",
    "jquery": "jquery:jquery",
    "express": "expressjs:express",
    "drupal": "drupal:drupal",
    "joomla": "joomla:joomla\\!",
}


def _severidad_desde_cvss(cve: dict) -> tuple:
    """Devuelve (puntuación CVSS, severidad interna) usando la métrica más moderna disponible."""
    metricas = cve.get("metrics", {})
    for clave in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metricas.get(clave):
            datos = metricas[clave][0].get("cvssData", {})
            score = datos.get("baseScore")
            if score is None:
                continue
            if score >= 9.0:
                return score, "critica"
            if score >= 7.0:
                return score, "alta"
            if score >= 4.0:
                return score, "media"
            return score, "baja"
    return None, "media"


def buscar_cves(producto: str, version: str, maximo: int = 3) -> tuple:
    """Devuelve (lista de CVEs, metodo) donde metodo es 'cpe' (fiable) o 'palabras_clave' (pista)."""
    cpe_base = CPE_CONOCIDOS.get(producto.lower())
    metodo = "palabras_clave"
    data = None

    if cpe_base:
        cpe = f"cpe:2.3:a:{cpe_base}:{version}:*:*:*:*:*:*:*"
        try:
            # isVulnerable va sin valor, tal y como lo pide la API del NVD
            resp = requests.get(f"{NVD_URL}?cpeName={quote(cpe, safe=':*')}&isVulnerable", timeout=20)
            if resp.status_code == 200:
                data = resp.json()
                metodo = "cpe"
        except Exception:
            data = None

    if data is None:
        try:
            resp = requests.get(NVD_URL, params={"keywordSearch": f"{producto} {version}", "resultsPerPage": 20}, timeout=20)
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            return [], metodo

    resultados = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        descripciones = cve.get("descriptions", [])
        desc_en = next((d["value"] for d in descripciones if d.get("lang") == "en"), "")
        score, severidad = _severidad_desde_cvss(cve)
        resultados.append({"id": cve.get("id", "desconocido"), "descripcion": desc_en, "cvss": score, "severidad": severidad})

    # Los más graves primero
    resultados.sort(key=lambda r: r["cvss"] or 0, reverse=True)
    return resultados[:maximo], metodo


def check_known_cves(tecnologias: list) -> list:
    hallazgos = []
    for tech in tecnologias:
        if not tech.get("version"):
            continue  # sin versión no tiene sentido buscar, daría demasiado ruido
        print(f"[*] Buscando vulnerabilidades conocidas para {tech['nombre']} {tech['version']}...")
        cves, metodo = buscar_cves(tech["nombre"], tech["version"])
        fiable = metodo == "cpe"
        for cve in cves:
            nombre_version = f"{tech['nombre']} {tech['version']}"
            cvss_texto = f" (CVSS {cve['cvss']})" if cve["cvss"] is not None else ""
            if fiable:
                titulo = f"Vulnerabilidad conocida: {cve['id']}{cvss_texto} afecta a {nombre_version}"
                que_hay = f"Según el NVD, {cve['id']} afecta a la versión detectada ({nombre_version})."
                severidad = cve["severidad"]
                nota = "Coincidencia por identificador CPE y versión en el NVD."
            else:
                titulo = f"Posible vulnerabilidad (por verificar): {cve['id']} relacionada con {nombre_version}"
                que_hay = f"Existe una vulnerabilidad pública registrada como {cve['id']} que menciona un software similar al detectado ({nombre_version})."
                # Una pista por palabras clave nunca debe pesar como un hallazgo confirmado
                severidad = "baja" if cve["severidad"] in ("critica", "alta", "media") else cve["severidad"]
                nota = "Este resultado es una pista por palabras clave, no una confirmación: puede ser un falso positivo."
            hallazgos.append(hallazgo(
                titulo=titulo,
                severidad=severidad,
                que_hay=que_hay,
                que_significa=(cve["descripcion"][:350] + "...") if len(cve["descripcion"]) > 350 else cve["descripcion"],
                riesgo="Si la versión detectada es realmente la que está en producción, un atacante podría explotar este fallo usando herramientas o exploits ya publicados en internet.",
                ejemplo_sencillo="Es como enterarte de que hay una llave maestra publicada en internet que abre exactamente el modelo de cerradura que tienes puesto en la puerta.",
                recomendacion=f"Actualiza {tech['nombre']} a la última versión estable y revisa la ficha de {cve['id']} en nvd.nist.gov. {nota}",
                categoria="vulnerabilidad",
            ))
    return hallazgos


def es_direccion_ip(valor: str) -> bool:
    try:
        ipaddress.ip_address(valor)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# SEGURIDAD DEL CORREO: SPF, DKIM, DMARC
#
# Estas comprobaciones solo tienen sentido sobre un DOMINIO real (no una IP
# como 127.0.0.1), y son consultas DNS publicas y pasivas: no se conecta a
# ningún servidor de correo, solo se lee información publica del DNS.
# ---------------------------------------------------------------------------

SELECTORES_DKIM_COMUNES = ["default", "google", "selector1", "selector2", "mail", "dkim", "k1"]


def _buscar_txt(nombre_dns: str) -> list:
    try:
        respuestas = dns.resolver.resolve(nombre_dns, "TXT", lifetime=6)
        return [b"".join(r.strings).decode(errors="ignore") for r in respuestas]
    except Exception:
        return []


def check_email_security(domain: str) -> list:
    print(f"[*] Comprobando seguridad de correo (SPF/DKIM/DMARC) en {domain}...")
    hallazgos = []

    registros_spf = [t for t in _buscar_txt(domain) if t.lower().startswith("v=spf1")]
    if not registros_spf:
        hallazgos.append(hallazgo(
            titulo="Registro SPF ausente en el dominio",
            severidad="alta",
            que_hay=f"El dominio {domain} no tiene ningún registro TXT que empiece por 'v=spf1'.",
            que_significa="SPF (Sender Policy Framework) dice a otros servidores de correo qué máquinas tienen permiso para enviar emails en nombre de tu dominio.",
            riesgo="Sin SPF, cualquiera puede enviar correos fingiendo ser tu empresa (phishing/suplantación), y esos correos falsos tienen más probabilidad de parecer legítimos.",
            ejemplo_sencillo="Es como si cualquiera pudiera firmar cartas con el membrete de tu empresa sin que nadie compruebe si de verdad trabaja allí.",
            recomendacion="Añade un registro TXT tipo 'v=spf1 include:_tuproveedor.com -all' en el DNS del dominio.",
            categoria="email",
        ))

    registros_dmarc = _buscar_txt(f"_dmarc.{domain}")
    if not registros_dmarc:
        hallazgos.append(hallazgo(
            titulo="Registro DMARC ausente en el dominio",
            severidad="alta",
            que_hay=f"No existe un registro TXT en _dmarc.{domain}.",
            que_significa="DMARC le dice a los servidores de correo receptores qué hacer con los emails que fallan las comprobaciones SPF/DKIM (rechazarlos, ponerlos en spam, o nada).",
            riesgo="Sin DMARC, aunque tengas SPF, los correos falsos que no lo cumplan podrían igualmente llegar a la bandeja de entrada de las víctimas.",
            ejemplo_sencillo="Es como tener una lista de invitados a la fiesta pero no decirle nada al portero sobre qué hacer con quien no está en la lista.",
            recomendacion="Añade un registro TXT en _dmarc.tudominio.com, por ejemplo: 'v=DMARC1; p=quarantine; rua=mailto:reportes@tudominio.com'.",
            categoria="email",
        ))

    dkim_encontrado = False
    for selector in SELECTORES_DKIM_COMUNES:
        if _buscar_txt(f"{selector}._domainkey.{domain}"):
            dkim_encontrado = True
            break
    if not dkim_encontrado:
        hallazgos.append(hallazgo(
            titulo="No se ha encontrado registro DKIM (con selectores comunes)",
            severidad="media",
            que_hay=f"No se ha encontrado un registro DKIM probando los selectores más habituales ({', '.join(SELECTORES_DKIM_COMUNES)}).",
            que_significa="DKIM añade una firma digital a los correos salientes para demostrar que no han sido modificados y que salieron de un servidor autorizado.",
            riesgo="Sin DKIM, es más difícil demostrar que un correo es auténtico, aunque SPF/DMARC ayuden por otro lado.",
            ejemplo_sencillo="Es como enviar una carta importante sin firma ni sello: probablemente sea tuya, pero no hay forma fácil de comprobarlo.",
            recomendacion="Configura DKIM en tu proveedor de correo (Google Workspace, Microsoft 365, etc.) y publica su registro TXT correspondiente. Nota: puede que SÍ tengas DKIM con un selector distinto a los probados aquí, comprueba con tu proveedor cuál usa.",
            categoria="email",
        ))

    return hallazgos


# ---------------------------------------------------------------------------
# WHOIS: información publica del registro del dominio
# ---------------------------------------------------------------------------

def check_whois(domain: str) -> list:
    print(f"[*] Consultando WHOIS de {domain}...")
    hallazgos = []
    try:
        datos = whois.whois(domain)
    except Exception as exc:
        return [hallazgo(
            titulo="No se ha podido consultar el WHOIS del dominio",
            severidad="info",
            que_hay=f"La consulta WHOIS ha fallado: {exc}",
            que_significa="Puede deberse a un límite de peticiones del servidor WHOIS o a que el dominio usa un registro privado no estándar.",
            riesgo="Sin impacto de seguridad directo, es solo información no disponible en este intento.",
            ejemplo_sencillo="Es como llamar a una oficina de registros y que no te cojan el teléfono: no significa que pase nada malo, solo que no has podido preguntar.",
            recomendacion="Reintenta más tarde o consulta manualmente en una web de WHOIS.",
            categoria="dominio",
        )]

    expiracion = datos.expiration_date
    if isinstance(expiracion, list):
        expiracion = expiracion[0] if expiracion else None

    if expiracion:
        if expiracion.tzinfo is not None:
            expiracion = expiracion.replace(tzinfo=None)
        dias_restantes = (expiracion - datetime.now()).days
        if dias_restantes < 30:
            hallazgos.append(hallazgo(
                titulo=f"El dominio caduca pronto ({dias_restantes} días)",
                severidad="alta" if dias_restantes < 10 else "media",
                que_hay=f"El dominio {domain} caduca el {expiracion}.",
                que_significa="Si el dominio no se renueva a tiempo, deja de pertenecer al propietario y cualquiera podría registrarlo después.",
                riesgo="Perder el dominio significa perder la web, el correo corporativo, y posibilitar que alguien malintencionado lo registre y lo use para suplantar a la empresa.",
                ejemplo_sencillo="Es como olvidarte de pagar el alquiler de tu propio nombre: si no pagas a tiempo, otra persona puede quedarse con el.",
                recomendacion="Renueva el dominio cuanto antes y activa la renovación automática si tu registrador lo permite.",
                categoria="dominio",
            ))

    registrador = datos.registrar or "desconocido"
    hallazgos.append(hallazgo(
        titulo="Información de registro del dominio",
        severidad="info",
        que_hay=f"Registrador: {registrador}. Fecha de caducidad: {expiracion or 'no disponible'}.",
        que_significa="Datos públicos básicos sobre quién gestiona el registro del dominio y cuándo vence.",
        riesgo="Sin riesgo directo; es información de referencia útil para el cliente.",
        ejemplo_sencillo="Es como comprobar en qué notaría está registrada la escritura de una casa y hasta cuándo es válida.",
        recomendacion="Ninguna acción necesaria salvo que la fecha de caducidad esté próxima (ver hallazgo anterior si aplica).",
        categoria="dominio",
    ))

    return hallazgos


# ---------------------------------------------------------------------------
# SUBDOMINIOS OCULTOS
#
# Solo resolucion DNS pasiva (no se conecta por HTTP a lo encontrado), para
# mantenerse dentro de un reconocimiento no intrusivo.
# ---------------------------------------------------------------------------

SUBDOMINIOS_COMUNES = [
    "www", "mail", "ftp", "dev", "test", "staging", "admin", "api", "portal",
    "vpn", "webmail", "blog", "shop", "m", "cpanel", "autodiscover", "ns1",
    "ns2", "remote", "support", "intranet", "old", "beta",
]


def check_subdomains(domain: str) -> list:
    print(f"[*] Buscando subdominios comunes de {domain}...")
    encontrados = []
    for sub in SUBDOMINIOS_COMUNES:
        nombre_completo = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(nombre_completo)
            encontrados.append((nombre_completo, ip))
        except socket.gaierror:
            continue

    if not encontrados:
        return [hallazgo(
            titulo="No se han encontrado subdominios adicionales (lista básica)",
            severidad="info",
            que_hay="Ninguno de los subdominios comunes probados ha respondido.",
            que_significa="Esto no descarta que existan otros subdominios con nombres menos habituales.",
            riesgo="Sin hallazgo de riesgo en esta comprobación básica.",
            ejemplo_sencillo="Es como llamar a las puertas más obvias de un edificio y que ninguna responda: puede que haya más puertas, pero estas no están.",
            recomendacion="Para una búsqueda más exhaustiva, se puede ampliar la lista de subdominios probados o usar herramientas especializadas.",
            categoria="dominio",
        )]

    lista_texto = ", ".join(nombre for nombre, _ in encontrados)
    return [hallazgo(
        titulo=f"Se han encontrado {len(encontrados)} subdominio(s)",
        severidad="baja",
        que_hay=f"Subdominios activos encontrados: {lista_texto}.",
        que_significa="Cada subdominio es una web o servicio adicional que probablemente no se haya revisado en esta auditoría, además del dominio principal.",
        riesgo="Los subdominios de prueba, antiguos u olvidados (dev, test, staging, old...) suelen tener menos seguridad que la web principal y son un objetivo habitual para atacantes.",
        ejemplo_sencillo="Es como descubrir que tu casa tiene una puerta trasera que nadie recordaba que existía, y que nunca se ha revisado si tiene buena cerradura.",
        recomendacion="Revisa cada subdominio encontrado: si alguno ya no se usa, dalo de baja; si sigue en uso, inclúyelo en futuras auditorías.",
        categoria="dominio",
    )]


# ---------------------------------------------------------------------------
# FILTRACIONES DE DATOS CONOCIDAS (Have I Been Pwned)
#
# LIMITACION IMPORTANTE: desde 2021, la API de búsqueda por DOMINIO de HIBP
# solo funciona para dominios que el propietario ha verificado directamente
# ante HIBP (con un registro TXT de verificacion en su propio panel). No es
# posible consultar el dominio de un tercero (por ejemplo, un futuro cliente)
# sin que ese cliente lo verifique el mismo. Por eso, sin una clave de API
# vinculada a un dominio ya verificado, esta comprobación se limita a avisar
# de la limitacion en vez de fingir un resultado.
# ---------------------------------------------------------------------------

def check_data_breaches(domain: str, hibp_api_key: str = None) -> list:
    if not hibp_api_key:
        return [hallazgo(
            titulo="Comprobación de filtraciones de datos no realizada",
            severidad="info",
            que_hay="No se ha proporcionado una clave de API de Have I Been Pwned (--hibp-key).",
            que_significa="HIBP solo permite buscar filtraciones por dominio si el propio dueño del dominio lo ha verificado antes en su panel de HIBP; no es una comprobación abierta a terceros.",
            riesgo="Sin esta comprobación, no se sabe si hay credenciales del dominio filtradas en brechas de seguridad conocidas.",
            ejemplo_sencillo="Es como querer comprobar si han robado las llaves de la casa de un vecino sin que el vecino te deje entrar a revisar su cerrojo.",
            recomendacion=f"Si el cliente quiere esta comprobación, debe verificar la propiedad de {domain} en https://haveibeenpwned.com/DomainSearch y compartir contigo una clave de API con acceso a ese dominio verificado.",
            categoria="filtraciones",
        )]

    print(f"[*] Comprobando filtraciones conocidas para {domain}...")
    try:
        resp = requests.get(
            f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}",
            headers={"hibp-api-key": hibp_api_key},
            timeout=15,
        )
        if resp.status_code == 200:
            datos = resp.json()
            if not datos:
                return [hallazgo(
                    titulo="Sin filtraciones conocidas encontradas",
                    severidad="info",
                    que_hay=f"No se han encontrado direcciones de {domain} en las brechas registradas en HIBP.",
                    que_significa="Buena señal: no hay constancia pública de credenciales de este dominio filtradas.",
                    riesgo="Sin riesgo detectado en esta comprobación concreta.",
                    ejemplo_sencillo="Es como comprobar en la lista de casas robadas del barrio y no encontrar la tuya.",
                    recomendacion="Mantener buenas practicas (contraseñas únicas, 2FA) para seguir así.",
                    categoria="filtraciones",
                )]
            total_cuentas = sum(v for v in datos.values() if isinstance(v, int))
            return [hallazgo(
                titulo=f"Se han encontrado cuentas de {domain} en filtraciones conocidas",
                severidad="alta",
                que_hay=f"HIBP registra {total_cuentas} cuenta(s) de este dominio en brechas de seguridad conocidas.",
                que_significa="Direcciones de correo de este dominio aparecen en alguna filtración de datos pública (contraseñas, datos personales, etc. robados de otro servicio).",
                riesgo="Si algún empleado reutiliza esa contraseña filtrada en otros sistemas (incluidos los tuyos), un atacante podría acceder directamente sin necesidad de 'hackear' nada.",
                ejemplo_sencillo="Es como enterarte de que una copia de la llave de tu casa se le cayó a alguien en la calle hace tiempo: quizás nadie la ha usado todavía, pero mejor cambiar la cerradura.",
                recomendacion="Notifica a los empleados afectados para que cambien contraseñas reutilizadas y activa autenticación en dos pasos en todos los sistemas importantes.",
                categoria="filtraciones",
            )]
        return []
    except requests.RequestException:
        return []


# ---------------------------------------------------------------------------
# PUNTUACIÓN GLOBAL DE SEGURIDAD
# ---------------------------------------------------------------------------

PESO_SEVERIDAD = {"critica": 25, "alta": 12, "media": 5, "baja": 2, "info": 0}


def calcular_puntuacion(resumen: dict) -> dict:
    penalizacion = sum(PESO_SEVERIDAD.get(sev, 0) * cantidad for sev, cantidad in resumen.items())
    puntuacion = max(0, 100 - penalizacion)

    if puntuacion >= 90:
        nota = "A"
    elif puntuacion >= 75:
        nota = "B"
    elif puntuacion >= 60:
        nota = "C"
    elif puntuacion >= 40:
        nota = "D"
    else:
        nota = "F"

    return {"puntuacion": puntuacion, "nota": nota}


def build_report(target: str, nmap_data: dict, headers_data: dict, rutas_hallazgos: list, cookie_hallazgos: list, tls_hallazgos: list, tech_hallazgos: list, cve_hallazgos: list, dominio_hallazgos: list) -> dict:
    todos_los_hallazgos = (
        nmap_data.get("hallazgos", [])
        + headers_data.get("hallazgos", [])
        + rutas_hallazgos
        + cookie_hallazgos
        + tls_hallazgos
        + tech_hallazgos
        + cve_hallazgos
        + dominio_hallazgos
    )
    todos_los_hallazgos.sort(key=lambda h: SEVERIDAD_ORDEN.get(h["severidad"], 99))

    resumen = {"critica": 0, "alta": 0, "media": 0, "baja": 0, "info": 0}
    for h in todos_los_hallazgos:
        resumen[h["severidad"]] = resumen.get(h["severidad"], 0) + 1

    puntuacion = calcular_puntuacion(resumen)

    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "resumen_hallazgos": resumen,
        "puntuacion": puntuacion["puntuacion"],
        "nota": puntuacion["nota"],
        "hallazgos": todos_los_hallazgos,
        "detalle_tecnico": {
            "nmap": {k: v for k, v in nmap_data.items() if k != "hallazgos"},
            "security_headers": {k: v for k, v in headers_data.items() if k != "hallazgos"},
        },
    }


def main():
    parser = argparse.ArgumentParser(description="Recon para auditoría de seguridad web, con hallazgos explicados")
    parser.add_argument("--target", required=True, help="Dominio o IP objetivo, ej. localhost")
    parser.add_argument("--domain", default=None, help="Dominio real para comprobaciones de email/WHOIS/subdominios, si --target es una IP (ej. --target 127.0.0.1 --domain miempresa.com)")
    parser.add_argument("--port-range", default="1-1000", help="Rango de puertos para Nmap")
    parser.add_argument("--scheme", default="http", choices=["http", "https"], help="Esquema para la comprobación web")
    parser.add_argument("--web-port", type=int, default=None, help="Puerto donde comprobar cabeceras/rutas/cookies (ej. 3000 para Juice Shop)")
    parser.add_argument("--hibp-key", default=None, help="Clave de API de Have I Been Pwned (solo funciona sobre dominios ya verificados por su dueño ante HIBP)")
    parser.add_argument("--output", default="reporte.json", help="Archivo de salida JSON")
    args = parser.parse_args()

    if args.web_port:
        url = f"{args.scheme}://{args.target}:{args.web_port}"
    else:
        url = f"{args.scheme}://{args.target}"

    dominio = args.domain or (args.target if not es_direccion_ip(args.target) else None)

    nmap_data = run_nmap(args.target, args.port_range)
    if nmap_data.get("error"):
        print(f"[!] AVISO: {nmap_data['error']} El informe NO incluirá el análisis de puertos.")
    headers_data, response = check_security_headers(url)
    rutas_hallazgos = check_exposed_paths(url)
    cookie_hallazgos = check_cookie_security(response)
    tls_hallazgos = check_tls(args.target, args.scheme)
    tecnologias = detectar_tecnologia(response)
    tech_hallazgos = tecnologia_a_hallazgos(tecnologias)
    cve_hallazgos = check_known_cves(tecnologias)

    dominio_hallazgos = []
    if dominio:
        dominio_hallazgos += check_email_security(dominio)
        dominio_hallazgos += check_whois(dominio)
        dominio_hallazgos += check_subdomains(dominio)
        dominio_hallazgos += check_data_breaches(dominio, args.hibp_key)
    else:
        print("[*] --target es una IP y no se ha indicado --domain: se omiten las comprobaciones de email/WHOIS/subdominios/filtraciones.")

    report = build_report(
        args.target, nmap_data, headers_data, rutas_hallazgos, cookie_hallazgos,
        tls_hallazgos, tech_hallazgos, cve_hallazgos, dominio_hallazgos,
    )

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)  # crea la carpeta de salida si no existe
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"\n[+] Reconocimiento completado. {len(report['hallazgos'])} hallazgos encontrados.")
    print(f"    Puntuación de seguridad: {report['puntuacion']}/100 (nota {report['nota']})")
    print(f"    Resumen: {report['resumen_hallazgos']}")
    print(f"    Resultados guardados en {args.output}")


if __name__ == "__main__":
    main()
