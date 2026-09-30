"""
recon.py — Herramienta de reconocimiento para auditorias de seguridad web.

USO LEGAL: ejecuta esto SOLO contra objetivos que sean tuyos, de tu entorno
de pruebas local (ej. OWASP Juice Shop / DVWA en Docker), o para los que
tengas autorizacion explicita del propietario.

Uso:
    python recon.py --target localhost --port-range 1-1000 --web-port 3000

Requisitos:
    pip install requests
    Nmap instalado y accesible en el PATH del sistema
"""

import argparse
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import uuid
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
    21: ("FTP", "Servicio de transferencia de archivos. Muy a menudo transmite usuario y contrasena sin cifrar.", "alta",
         "Es como gritar tu contrasena en voz alta por el pasillo del colegio para que tu amigo la oiga desde lejos: cualquiera que pase por ahi tambien la escucha."),
    22: ("SSH", "Acceso remoto por terminal, cifrado. Si esta abierto a internet, es un objetivo habitual de ataques de fuerza bruta.", "media",
         "Es como tener una puerta con una cerradura muy buena, pero visible desde la calle: alguien podria quedarse toda la noche probando llaves a ver si alguna encaja."),
    23: ("Telnet", "Acceso remoto por terminal SIN cifrar. Cualquiera que intercepte el trafico puede ver usuario y contrasena.", "critica",
         "Es como hablar por un megafono en vez de al oido: todo el que este cerca escucha exactamente lo que dices, contrasena incluida."),
    25: ("SMTP", "Envio de correo. Mal configurado puede permitir que el servidor se use para enviar spam en tu nombre.", "media",
         "Es como dejar tu buzon de correos sin llave: cualquiera podria meter cartas y firmarlas como si las hubieras escrito tu."),
    80: ("HTTP", "Trafico web sin cifrar. Los datos viajan en texto plano y pueden ser interceptados.", "media",
         "Es como mandar una postal sin sobre: cualquiera que la toque por el camino puede leer lo que pone."),
    443: ("HTTPS", "Trafico web cifrado. Es el estado normal y deseable para una web, pero conviene revisar la configuracion del certificado.", "info",
          "Es como mandar la carta dentro de un sobre sellado que solo la persona correcta puede abrir. Esto esta bien, solo hay que comprobar que el sobre es de buena calidad."),
    3306: ("MySQL", "Base de datos. Si esta accesible desde fuera de la red interna, es un objetivo muy valioso para un atacante.", "alta",
           "Es como dejar el armario donde se guardan todos los diarios secretos de la clase abierto de par en par en el patio."),
    3389: ("RDP", "Escritorio remoto de Windows. Expuesto a internet es uno de los vectores de entrada de ransomware mas comunes.", "critica",
           "Es como dejar la llave de casa colgada fuera con un cartel que dice 'aqui esta la llave'."),
    5432: ("PostgreSQL", "Base de datos. Igual que MySQL, no deberia ser accesible desde fuera de la red interna.", "alta",
           "Igual que con el armario de los diarios secretos: si esta a la vista de cualquiera en el patio, no es privado."),
    6379: ("Redis", "Base de datos en memoria. Por defecto muchas veces no pide contrasena: si esta expuesta, cualquiera puede leer o borrar sus datos.", "alta",
           "Es como un cajon de la clase donde se guardan notas y no hace falta ni pedir permiso para abrirlo: cualquiera puede coger o tirar lo que hay dentro."),
    27017: ("MongoDB", "Base de datos. Historicamente muy atacada cuando queda expuesta sin autenticacion.", "alta",
            "Como una caja fuerte sin combinacion: parece segura por fuera, pero se abre solo con empujarla."),
}


def interpretar_puertos_nmap(raw_output: str) -> list:
    hallazgos = []
    patron = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)", re.MULTILINE)
    for match in patron.finditer(raw_output):
        puerto = int(match.group(1))
        servicio_detectado = match.group(2)
        nombre, descripcion, severidad, ejemplo = INFO_PUERTOS.get(
            puerto,
            (servicio_detectado, "Servicio no catalogado todavia en esta herramienta.", "info",
             "Es un servicio nuevo para esta herramienta: como un juguete que nadie ha etiquetado todavia si es seguro o no."),
        )
        hallazgos.append(hallazgo(
            titulo=f"Puerto {puerto} ({nombre}) abierto",
            severidad=severidad,
            que_hay=f"El puerto {puerto}/tcp esta abierto y respondiendo como {nombre}.",
            que_significa=descripcion,
            riesgo="Cualquier servicio expuesto es una posible puerta de entrada. Cuanto mas critico el servicio, mayor el impacto si se compromete.",
            ejemplo_sencillo=ejemplo,
            recomendacion="Si este servicio no necesita ser publico, cierralo o restringelo por firewall solo a las IPs necesarias.",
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
        return {"error": "Nmap no esta instalado o no esta en el PATH.", "hallazgos": []}
    except subprocess.TimeoutExpired:
        return {"error": "El escaneo de Nmap ha superado el tiempo limite.", "hallazgos": []}


# ---------------------------------------------------------------------------
# CABECERAS HTTP
# ---------------------------------------------------------------------------

INFO_CABECERAS = {
    "Content-Security-Policy": (
        "Le dice al navegador que recursos (scripts, imagenes, estilos) tiene permitido cargar la pagina.",
        "Sin ella, si un atacante consigue inyectar codigo (por ejemplo via un formulario mal validado), el navegador lo ejecutara sin restricciones. Esto se conoce como Cross-Site Scripting (XSS) y puede usarse para robar sesiones de usuarios.",
        "Configura una politica CSP restrictiva que solo permita cargar recursos desde tu propio dominio.",
        "alta",
        "Imagina un patio de recreo donde cualquiera puede repartir chuches a los ninos sin que el profesor lo compruebe: un desconocido podria dar 'chuches trampa' y los ninos las cogerian sin darse cuenta de que son peligrosas.",
    ),
    "Strict-Transport-Security": (
        "Obliga al navegador a usar siempre HTTPS con este sitio, incluso si el usuario escribe la direccion en http://.",
        "Sin ella, un atacante en la misma red (ej. un wifi publico) podria forzar una conexion sin cifrar e interceptar los datos (ataque de downgrade).",
        "Anade la cabecera HSTS con una duracion de al menos 6 meses una vez confirmes que todo tu sitio funciona correctamente en HTTPS.",
        "media",
        "Es como enviar una carta importante sin cerrar el sobre: cualquiera que la vea de camino al buzon puede leerla o incluso cambiar lo que pone antes de que llegue.",
    ),
    "X-Frame-Options": (
        "Controla si tu web puede mostrarse dentro de un iframe en otra pagina.",
        "Sin ella, un atacante podria incrustar tu web dentro de una pagina falsa y enganar a los usuarios para que hagan clic en botones sin darse cuenta (ataque de clickjacking).",
        "Anade X-Frame-Options: SAMEORIGIN salvo que necesites explicitamente permitir iframes externos.",
        "media",
        "Es como poner un cristal con dibujos falsos delante de una ventana: crees que estas apretando un boton, pero en realidad estas tocando otra cosa escondida detras.",
    ),
    "X-Content-Type-Options": (
        "Evita que el navegador intente adivinar el tipo de un archivo distinto al declarado por el servidor.",
        "Sin ella, un archivo subido como imagen podria ser interpretado como script por el navegador en ciertos escenarios, abriendo la puerta a ataques XSS.",
        "Anade X-Content-Type-Options: nosniff, es una cabecera sencilla y sin efectos secundarios.",
        "baja",
        "Es como si en clase un cuaderno etiquetado 'dibujo' se leyera de repente como si fueran instrucciones: el profesor (el navegador) se confunde sobre que es cada cosa.",
    ),
    "Referrer-Policy": (
        "Controla cuanta informacion de la URL de origen se envia cuando un usuario hace clic en un enlace hacia otro sitio.",
        "Sin restriccion, URLs con datos sensibles (tokens, IDs de sesion en la propia URL) podrian filtrarse a sitios externos a traves de la cabecera Referer.",
        "Anade Referrer-Policy: strict-origin-when-cross-origin como valor razonable por defecto.",
        "baja",
        "Es como si cada vez que vas a casa de un amigo le contaras tambien de donde vienes exactamente y tu direccion completa, aunque no hiciera falta para nada.",
    ),
    "Permissions-Policy": (
        "Controla que funciones del navegador (camara, microfono, geolocalizacion...) puede usar la pagina y sus iframes.",
        "Sin ella, contenido de terceros incrustado en tu pagina podria intentar acceder a camara/microfono/ubicacion del usuario sin que lo esperes.",
        "Define explicitamente que funciones necesitas realmente y desactiva el resto.",
        "baja",
        "Es como dejar que cualquier visita en tu casa pueda encender la camara o el microfono de tu habitacion sin preguntar antes.",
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
                    que_hay=f"El servidor no envia la cabecera {header} en sus respuestas.",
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
     "La carpeta .git de un proyecto contiene todo el historial del codigo fuente, incluidas versiones antiguas que a veces tienen contrasenas olvidadas.",
     "Un atacante puede descargar el repositorio entero y leer el codigo fuente completo de tu web, incluyendo secretos que se borraron pero siguen en el historial.",
     "Es como tirar a la basura un cuaderno entero con todos tus borradores en vez de solo la pagina que no querias, y dejarlo justo en la puerta de tu casa para que cualquiera lo coja.",
     "Elimina la carpeta .git del servidor de produccion o bloquea el acceso a ella desde el servidor web."),
    ("/.env", "Archivo de variables de entorno expuesto", "critica",
     "El archivo .env suele contener contrasenas de bases de datos, claves de API y otros secretos de configuracion.",
     "Si un atacante descarga este archivo, obtiene directamente las llaves de acceso a tus sistemas mas importantes.",
     "Es como dejar un post-it con todas tus contrasenas pegado en el cristal de la puerta de entrada, a la vista de cualquiera que pase por la calle.",
     "Mueve el archivo .env fuera de la carpeta publica del servidor web y comprueba que el servidor esta configurado para no servir archivos que empiecen por punto."),
    ("/phpmyadmin/", "Panel de administracion de base de datos accesible", "alta",
     "phpMyAdmin permite gestionar la base de datos completa desde el navegador.",
     "Si esta accesible publicamente y con contrasenas debiles o por defecto, un atacante podria entrar directamente a toda tu base de datos.",
     "Es como dejar la puerta de la sala de profesores abierta de par en par: cualquiera que la encuentre puede entrar a mirar las notas de todos.",
     "Restringe el acceso a este panel solo desde tu propia red (VPN o IP fija), no lo dejes abierto a todo internet."),
    ("/backup.zip", "Posible copia de seguridad expuesta", "alta",
     "Un archivo de backup accesible publicamente puede contener una copia completa de la web, base de datos incluida.",
     "Un atacante puede descargar el backup y tener acceso offline a todo el contenido y estructura de tu sistema.",
     "Es como guardar una copia de la llave de tu casa debajo del felpudo de la entrada: parece escondida, pero es el primer sitio donde alguien mira.",
     "No guardes copias de seguridad dentro de carpetas accesibles publicamente por el servidor web."),
    ("/.DS_Store", "Archivo de sistema expuesto", "baja",
     "Este archivo (tipico de Mac) lista los nombres de otros archivos y carpetas del directorio, aunque no esten enlazados desde la web.",
     "Un atacante puede usarlo para descubrir nombres de archivos o carpetas que no pretendias que se vieran.",
     "Es como dejar el indice de un libro secreto a la vista, aunque las paginas en si esten guardadas.",
     "Configura tu servidor para bloquear el acceso a archivos que empiecen por punto."),
]


def check_exposed_paths(base_url: str) -> list:
    print(f"[*] Comprobando rutas y archivos sensibles en {base_url}...")
    hallazgos = []
    base_url = base_url.rstrip("/")

    # Muchas apps modernas (SPA: Angular/React/Vue) devuelven codigo 200 con
    # la MISMA pagina principal para cualquier ruta que no reconocen (su
    # propio sistema de navegacion interno). Para no generar falsos positivos,
    # primero pedimos una ruta inventada como referencia y comparamos contra
    # ella antes de dar nada por valido.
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
            que_hay=f"La ruta {ruta} responde con codigo 200 y contenido distinto al de una ruta generica (existe de verdad, no es un falso positivo de enrutado).",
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
        "Sin este flag, la cookie (que a menudo identifica tu sesion iniciada) podria viajar sin cifrar y ser interceptada en una red insegura.",
        "Es como enviar la llave de tu taquilla del gimnasio por una postal abierta en vez de en un sobre cerrado.",
    ),
    "HttpOnly": (
        "Impide que el codigo JavaScript de la propia pagina pueda leer esta cookie.",
        "Sin este flag, si un atacante consigue inyectar codigo en la pagina (XSS), podria leer directamente la cookie de sesion y suplantar al usuario.",
        "Es como dejar la nota con tu contrasena encima de la mesa en vez de guardarla en un cajon: cualquiera que entre en la habitacion (el codigo de la pagina) puede leerla.",
    ),
    "SameSite": (
        "Controla si la cookie se envia cuando la peticion viene desde otra web distinta.",
        "Sin esta proteccion, otra web podria hacer que tu navegador envie acciones no deseadas usando tu sesion ya iniciada (ataque CSRF).",
        "Es como si cualquier desconocido pudiera usar tu carnet del colegio para entrar en tu nombre solo con ensenarlo, sin comprobar que realmente eres tu.",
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
                    recomendacion=f"Anade el atributo {flag} a esta cookie al configurarla en el servidor.",
                    categoria="web",
                ))
    return hallazgos


# ---------------------------------------------------------------------------
# TLS / SSL
# ---------------------------------------------------------------------------

def check_tls(target: str, scheme_usado: str) -> list:
    """Comprueba el certificado y el protocolo TLS del puerto 443, sea o no
    el esquema que se esta usando para el resto del escaneo."""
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
                que_hay="No se ha podido establecer una conexion TLS en el puerto 443.",
                que_significa="El sitio parece funcionar unicamente sobre HTTP sin cifrar, sin alternativa segura en HTTPS.",
                riesgo="Todos los datos (incluidos formularios de login si los hay) viajan sin cifrar y pueden ser leidos o modificados por cualquiera en el camino.",
                ejemplo_sencillo="Es como mandar todas tus cartas sin sobre, siempre: cualquiera que las toque de camino puede leerlas o cambiarlas.",
                recomendacion="Configura un certificado TLS (por ejemplo gratuito con Let's Encrypt) y fuerza HTTPS en todo el sitio.",
                categoria="tls",
            ))
        return hallazgos

    if error_certificado:
        hallazgos.append(hallazgo(
            titulo="Certificado TLS no valido o autofirmado",
            severidad="media",
            que_hay=f"La conexion TLS no se pudo validar correctamente: {error_certificado}",
            que_significa="El certificado presentado no esta firmado por una autoridad de confianza reconocida por defecto, o no coincide con el dominio.",
            riesgo="Los navegadores mostraran una advertencia de seguridad a los visitantes, y un atacante podria mas facilmente hacerse pasar por el servidor real sin que se note.",
            ejemplo_sencillo="Es como presentar un carnet de identidad hecho a mano en vez de uno oficial: podria ser tuyo de verdad, pero nadie puede confiar en el a simple vista.",
            recomendacion="Usa un certificado emitido por una autoridad reconocida (ej. Let's Encrypt, gratuito) en vez de uno autofirmado.",
            categoria="tls",
        ))

    if protocolo in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        hallazgos.append(hallazgo(
            titulo=f"Protocolo TLS obsoleto en uso: {protocolo}",
            severidad="alta",
            que_hay=f"El servidor acepta conexiones usando {protocolo}, una version antigua del protocolo.",
            que_significa="Las versiones antiguas de TLS/SSL tienen fallos de seguridad conocidos y ya no se consideran seguras.",
            riesgo="Un atacante con herramientas conocidas podria forzar el uso de esta version antigua y romper el cifrado de la conexion.",
            ejemplo_sencillo="Es como seguir usando una cerradura antigua de la que ya circulan copias de la llave por internet, en vez de cambiarla por una nueva.",
            recomendacion="Desactiva TLS 1.0/1.1 y SSLv3 en la configuracion del servidor, dejando activo solo TLS 1.2 y TLS 1.3.",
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
                    que_significa="El certificado que presenta el servidor ya no es valido segun su fecha de caducidad.",
                    riesgo="Los navegadores bloquearan o avisaran fuertemente a los usuarios, y tecnicamente la conexion ya no ofrece garantias de identidad.",
                    ejemplo_sencillo="Es como seguir usando un carnet de identidad caducado: aunque la foto se parezca, ya no deberia servir para identificarte.",
                    recomendacion="Renueva el certificado cuanto antes; si usas Let's Encrypt, comprueba que la renovacion automatica esta funcionando.",
                    categoria="tls",
                ))
            elif dias_restantes < 15:
                hallazgos.append(hallazgo(
                    titulo=f"Certificado TLS a punto de caducar ({dias_restantes} dias)",
                    severidad="media",
                    que_hay=f"El certificado caduca el {cert['notAfter']}.",
                    que_significa="Quedan menos de 15 dias para que el certificado deje de ser valido.",
                    riesgo="Si caduca sin renovarse, el sitio empezara a mostrar avisos de seguridad a todos los visitantes.",
                    ejemplo_sencillo="Es como un carnet que caduca la semana que viene: todavia sirve, pero hay que renovarlo ya para no quedarte sin el de golpe.",
                    recomendacion="Renueva el certificado o revisa que la renovacion automatica esta configurada correctamente.",
                    categoria="tls",
                ))
        except Exception:
            pass

    return hallazgos


# ---------------------------------------------------------------------------
# FINGERPRINTING: que tecnologia usa la web
# ---------------------------------------------------------------------------

PISTAS_HTML = {
    "WordPress": r"wp-content|wp-includes",
    "Angular": r'ng-version="([\d\.]+)"',
    "jQuery": r'jquery[-.]([\d\.]+)\.js',
    "React": r"data-reactroot|react-dom",
}


def detectar_tecnologia(response) -> list:
    """Devuelve una lista de dicts {nombre, version, fuente} a partir de
    cabeceras y pistas sencillas en el HTML. Es deteccion basica, no exhaustiva."""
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
            titulo="No se ha podido identificar la tecnologia del sitio",
            severidad="info",
            que_hay="Ni las cabeceras (Server, X-Powered-By) ni el contenido HTML han revelado pistas claras sobre el stack tecnologico usado.",
            que_significa="Esto puede deberse a que el servidor oculta deliberadamente esta informacion (buena practica), o a que esta herramienta aun no reconoce las pistas concretas de esta tecnologia.",
            riesgo="Sin riesgo asociado: de hecho, ocultar esta informacion dificulta el trabajo de un atacante que buscara vulnerabilidades especificas de una version conocida.",
            ejemplo_sencillo="Es como no llevar ninguna etiqueta visible con la marca de tu cerradura: a un ladron le cuesta mas saber que llave maestra probar.",
            recomendacion="Ninguna accion necesaria por este punto. Si en el futuro se anaden mas tecnicas de deteccion, se podra profundizar mas aqui.",
            categoria="fingerprint",
        )]
    lista_texto = ", ".join(f"{t['nombre']} {t['version'] or ''}".strip() for t in tecnologias)
    return [hallazgo(
        titulo="Tecnologias detectadas",
        severidad="info",
        que_hay=f"Se ha identificado el siguiente stack tecnologico: {lista_texto}.",
        que_significa="Saber que tecnologia y version usa una web permite despues buscar vulnerabilidades conocidas especificas de esa version.",
        riesgo="Cuanta mas informacion tenga un atacante sobre tu stack exacto, mas facil le resulta buscar exploits especificos en vez de probar a ciegas.",
        ejemplo_sencillo="Es como llevar puesta una camiseta que dice la marca y el modelo exacto de la cerradura de tu casa: no es peligroso por si solo, pero le ahorra trabajo a quien quiera intentar abrirla.",
        recomendacion="Considera ocultar cabeceras que revelen la version exacta (Server, X-Powered-By) y manten todo el stack actualizado a la ultima version estable.",
        categoria="fingerprint",
    )]


# ---------------------------------------------------------------------------
# CVE: cruzar tecnologia detectada con vulnerabilidades publicas conocidas
#
# IMPORTANTE: esta busqueda es por PALABRAS CLAVE contra la API publica del
# NVD, no una comprobacion exacta de version (eso se llama matching CPE y es
# bastante mas complejo). Trata estos resultados como una PISTA a verificar
# a mano, no como una confirmacion definitiva de que el sitio es vulnerable.
# ---------------------------------------------------------------------------

def buscar_cves(producto: str, version: str) -> list:
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {"keywordSearch": f"{producto} {version}", "resultsPerPage": 3}
    try:
        resp = requests.get(url, params=params, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return []

    resultados = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "desconocido")
        descripciones = cve.get("descriptions", [])
        desc_en = next((d["value"] for d in descripciones if d.get("lang") == "en"), "")
        resultados.append({"id": cve_id, "descripcion": desc_en})
    return resultados


def check_known_cves(tecnologias: list) -> list:
    hallazgos = []
    for tech in tecnologias:
        if not tech.get("version"):
            continue  # sin version no tiene sentido buscar, daria demasiado ruido
        print(f"[*] Buscando vulnerabilidades conocidas para {tech['nombre']} {tech['version']}...")
        for cve in buscar_cves(tech["nombre"], tech["version"]):
            hallazgos.append(hallazgo(
                titulo=f"Posible vulnerabilidad conocida: {cve['id']} relacionada con {tech['nombre']} {tech['version']}",
                severidad="alta",
                que_hay=f"Existe una vulnerabilidad publica registrada como {cve['id']} que menciona un software similar al detectado ({tech['nombre']} {tech['version']}).",
                que_significa=(cve["descripcion"][:350] + "...") if len(cve["descripcion"]) > 350 else cve["descripcion"],
                riesgo="Si la version detectada coincide realmente con la afectada por esta CVE, un atacante podria explotarla usando herramientas o exploits ya publicados en internet.",
                ejemplo_sencillo="Es como enterarte de que hay una llave maestra publicada en internet que abre exactamente el modelo de cerradura que tienes puesto en la puerta.",
                recomendacion=f"Verifica manualmente en la ficha de {cve['id']} si tu version exacta esta afectada, y actualiza {tech['nombre']} a la ultima version estable si es asi. Este resultado es una pista por palabras clave, no una confirmacion exacta.",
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
# ningun servidor de correo, solo se lee informacion publica del DNS.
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
            que_hay=f"El dominio {domain} no tiene ningun registro TXT que empiece por 'v=spf1'.",
            que_significa="SPF (Sender Policy Framework) dice a otros servidores de correo que maquinas tienen permiso para enviar emails en nombre de tu dominio.",
            riesgo="Sin SPF, cualquiera puede enviar correos fingiendo ser tu empresa (phishing/suplantacion), y esos correos falsos tienen mas probabilidad de parecer legitimos.",
            ejemplo_sencillo="Es como si cualquiera pudiera firmar cartas con el membrete de tu empresa sin que nadie compruebe si de verdad trabaja alli.",
            recomendacion="Anade un registro TXT tipo 'v=spf1 include:_tuproveedor.com -all' en el DNS del dominio.",
            categoria="email",
        ))

    registros_dmarc = _buscar_txt(f"_dmarc.{domain}")
    if not registros_dmarc:
        hallazgos.append(hallazgo(
            titulo="Registro DMARC ausente en el dominio",
            severidad="alta",
            que_hay=f"No existe un registro TXT en _dmarc.{domain}.",
            que_significa="DMARC le dice a los servidores de correo receptores que hacer con los emails que fallan las comprobaciones SPF/DKIM (rechazarlos, ponerlos en spam, o nada).",
            riesgo="Sin DMARC, aunque tengas SPF, los correos falsos que no lo cumplan podrian igualmente llegar a la bandeja de entrada de las victimas.",
            ejemplo_sencillo="Es como tener una lista de invitados a la fiesta pero no decirle nada al portero sobre que hacer con quien no esta en la lista.",
            recomendacion="Anade un registro TXT en _dmarc.tudominio.com, por ejemplo: 'v=DMARC1; p=quarantine; rua=mailto:reportes@tudominio.com'.",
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
            que_hay=f"No se ha encontrado un registro DKIM probando los selectores mas habituales ({', '.join(SELECTORES_DKIM_COMUNES)}).",
            que_significa="DKIM anade una firma digital a los correos salientes para demostrar que no han sido modificados y que salieron de un servidor autorizado.",
            riesgo="Sin DKIM, es mas dificil demostrar que un correo es autentico, aunque SPF/DMARC ayuden por otro lado.",
            ejemplo_sencillo="Es como enviar una carta importante sin firma ni sello: probablemente sea tuya, pero no hay forma facil de comprobarlo.",
            recomendacion="Configura DKIM en tu proveedor de correo (Google Workspace, Microsoft 365, etc.) y publica su registro TXT correspondiente. Nota: puede que SI tengas DKIM con un selector distinto a los probados aqui, comprueba con tu proveedor cual usa.",
            categoria="email",
        ))

    return hallazgos


# ---------------------------------------------------------------------------
# WHOIS: informacion publica del registro del dominio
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
            que_significa="Puede deberse a un limite de peticiones del servidor WHOIS o a que el dominio usa un registro privado no estandar.",
            riesgo="Sin impacto de seguridad directo, es solo informacion no disponible en este intento.",
            ejemplo_sencillo="Es como llamar a una oficina de registros y que no te cojan el telefono: no significa que pase nada malo, solo que no has podido preguntar.",
            recomendacion="Reintenta mas tarde o consulta manualmente en una web de WHOIS.",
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
                titulo=f"El dominio caduca pronto ({dias_restantes} dias)",
                severidad="alta" if dias_restantes < 10 else "media",
                que_hay=f"El dominio {domain} caduca el {expiracion}.",
                que_significa="Si el dominio no se renueva a tiempo, deja de pertenecer al propietario y cualquiera podria registrarlo despues.",
                riesgo="Perder el dominio significa perder la web, el correo corporativo, y posibilitar que alguien malintencionado lo registre y lo use para suplantar a la empresa.",
                ejemplo_sencillo="Es como olvidarte de pagar el alquiler de tu propio nombre: si no pagas a tiempo, otra persona puede quedarse con el.",
                recomendacion="Renueva el dominio cuanto antes y activa la renovacion automatica si tu registrador lo permite.",
                categoria="dominio",
            ))

    registrador = datos.registrar or "desconocido"
    hallazgos.append(hallazgo(
        titulo="Informacion de registro del dominio",
        severidad="info",
        que_hay=f"Registrador: {registrador}. Fecha de caducidad: {expiracion or 'no disponible'}.",
        que_significa="Datos publicos basicos sobre quien gestiona el registro del dominio y cuando vence.",
        riesgo="Sin riesgo directo; es informacion de referencia util para el cliente.",
        ejemplo_sencillo="Es como comprobar en que notaria esta registrada la escritura de una casa y hasta cuando es valida.",
        recomendacion="Ninguna accion necesaria salvo que la fecha de caducidad este proxima (ver hallazgo anterior si aplica).",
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
            titulo="No se han encontrado subdominios adicionales (lista basica)",
            severidad="info",
            que_hay="Ninguno de los subdominios comunes probados ha respondido.",
            que_significa="Esto no descarta que existan otros subdominios con nombres menos habituales.",
            riesgo="Sin hallazgo de riesgo en esta comprobacion basica.",
            ejemplo_sencillo="Es como llamar a las puertas mas obvias de un edificio y que ninguna responda: puede que haya mas puertas, pero estas no estan.",
            recomendacion="Para una busqueda mas exhaustiva, se puede ampliar la lista de subdominios probados o usar herramientas especializadas.",
            categoria="dominio",
        )]

    lista_texto = ", ".join(nombre for nombre, _ in encontrados)
    return [hallazgo(
        titulo=f"Se han encontrado {len(encontrados)} subdominio(s)",
        severidad="baja",
        que_hay=f"Subdominios activos encontrados: {lista_texto}.",
        que_significa="Cada subdominio es una web o servicio adicional que probablemente no se haya revisado en esta auditoria, ademas del dominio principal.",
        riesgo="Los subdominios de prueba, antiguos u olvidados (dev, test, staging, old...) suelen tener menos seguridad que la web principal y son un objetivo habitual para atacantes.",
        ejemplo_sencillo="Es como descubrir que tu casa tiene una puerta trasera que nadie recordaba que existia, y que nunca se ha revisado si tiene buena cerradura.",
        recomendacion="Revisa cada subdominio encontrado: si alguno ya no se usa, dalo de baja; si sigue en uso, incluyelo en futuras auditorias.",
        categoria="dominio",
    )]


# ---------------------------------------------------------------------------
# FILTRACIONES DE DATOS CONOCIDAS (Have I Been Pwned)
#
# LIMITACION IMPORTANTE: desde 2021, la API de busqueda por DOMINIO de HIBP
# solo funciona para dominios que el propietario ha verificado directamente
# ante HIBP (con un registro TXT de verificacion en su propio panel). No es
# posible consultar el dominio de un tercero (por ejemplo, un futuro cliente)
# sin que ese cliente lo verifique el mismo. Por eso, sin una clave de API
# vinculada a un dominio ya verificado, esta comprobacion se limita a avisar
# de la limitacion en vez de fingir un resultado.
# ---------------------------------------------------------------------------

def check_data_breaches(domain: str, hibp_api_key: str = None) -> list:
    if not hibp_api_key:
        return [hallazgo(
            titulo="Comprobacion de filtraciones de datos no realizada",
            severidad="info",
            que_hay="No se ha proporcionado una clave de API de Have I Been Pwned (--hibp-key).",
            que_significa="HIBP solo permite buscar filtraciones por dominio si el propio dueno del dominio lo ha verificado antes en su panel de HIBP; no es una comprobacion abierta a terceros.",
            riesgo="Sin esta comprobacion, no se sabe si hay credenciales del dominio filtradas en brechas de seguridad conocidas.",
            ejemplo_sencillo="Es como querer comprobar si han robado las llaves de la casa de un vecino sin que el vecino te deje entrar a revisar su cerrojo.",
            recomendacion=f"Si el cliente quiere esta comprobacion, debe verificar la propiedad de {domain} en https://haveibeenpwned.com/DomainSearch y compartir contigo una clave de API con acceso a ese dominio verificado.",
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
                    que_significa="Buena senal: no hay constancia publica de credenciales de este dominio filtradas.",
                    riesgo="Sin riesgo detectado en esta comprobacion concreta.",
                    ejemplo_sencillo="Es como comprobar en la lista de casas robadas del barrio y no encontrar la tuya.",
                    recomendacion="Mantener buenas practicas (contrasenas unicas, 2FA) para seguir asi.",
                    categoria="filtraciones",
                )]
            total_cuentas = sum(v for v in datos.values() if isinstance(v, int))
            return [hallazgo(
                titulo=f"Se han encontrado cuentas de {domain} en filtraciones conocidas",
                severidad="alta",
                que_hay=f"HIBP registra {total_cuentas} cuenta(s) de este dominio en brechas de seguridad conocidas.",
                que_significa="Direcciones de correo de este dominio aparecen en alguna filtracion de datos publica (contrasenas, datos personales, etc. robados de otro servicio).",
                riesgo="Si algun empleado reutiliza esa contrasena filtrada en otros sistemas (incluidos los tuyos), un atacante podria acceder directamente sin necesidad de 'hackear' nada.",
                ejemplo_sencillo="Es como enterarte de que una copia de la llave de tu casa se le cayo a alguien en la calle hace tiempo: quizas nadie la ha usado todavia, pero mejor cambiar la cerradura.",
                recomendacion="Notifica a los empleados afectados para que cambien contrasenas reutilizadas y activa autenticacion en dos pasos en todos los sistemas importantes.",
                categoria="filtraciones",
            )]
        return []
    except requests.RequestException:
        return []


# ---------------------------------------------------------------------------
# PUNTUACION GLOBAL DE SEGURIDAD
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
    parser = argparse.ArgumentParser(description="Recon para auditoria de seguridad web, con hallazgos explicados")
    parser.add_argument("--target", required=True, help="Dominio o IP objetivo, ej. localhost")
    parser.add_argument("--domain", default=None, help="Dominio real para comprobaciones de email/WHOIS/subdominios, si --target es una IP (ej. --target 127.0.0.1 --domain miempresa.com)")
    parser.add_argument("--port-range", default="1-1000", help="Rango de puertos para Nmap")
    parser.add_argument("--scheme", default="http", choices=["http", "https"], help="Esquema para la comprobacion web")
    parser.add_argument("--web-port", type=int, default=None, help="Puerto donde comprobar cabeceras/rutas/cookies (ej. 3000 para Juice Shop)")
    parser.add_argument("--hibp-key", default=None, help="Clave de API de Have I Been Pwned (solo funciona sobre dominios ya verificados por su dueno ante HIBP)")
    parser.add_argument("--output", default="reporte.json", help="Archivo de salida JSON")
    args = parser.parse_args()

    if args.web_port:
        url = f"{args.scheme}://{args.target}:{args.web_port}"
    else:
        url = f"{args.scheme}://{args.target}"

    dominio = args.domain or (args.target if not es_direccion_ip(args.target) else None)

    nmap_data = run_nmap(args.target, args.port_range)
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

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"\n[+] Reconocimiento completado. {len(report['hallazgos'])} hallazgos encontrados.")
    print(f"    Puntuacion de seguridad: {report['puntuacion']}/100 (nota {report['nota']})")
    print(f"    Resumen: {report['resumen_hallazgos']}")
    print(f"    Resultados guardados en {args.output}")


if __name__ == "__main__":
    main()
