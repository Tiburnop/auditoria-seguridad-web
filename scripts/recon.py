"""
recon.py — Script base de reconocimiento para auditorias de seguridad web.

USO LEGAL: ejecuta esto SOLO contra objetivos que sean tuyos, de tu entorno
de pruebas local (ej. OWASP Juice Shop / DVWA en Docker), o para los que
tengas autorizacion explicita del propietario.

Uso:
    python recon.py --target localhost --port-range 1-1000

Requisitos:
    pip install requests
    Nmap instalado y accesible en el PATH del sistema
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone

import requests


def run_nmap(target: str, port_range: str) -> dict:
    """Lanza un escaneo Nmap basico (TCP connect, deteccion de version)."""
    print(f"[*] Escaneando puertos {port_range} en {target} con Nmap...")
    try:
        result = subprocess.run(
            ["nmap", "-sV", "-p", port_range, target],
            capture_output=True,
            text=True,
            timeout=300,
        )
        return {"raw_output": result.stdout, "errors": result.stderr}
    except FileNotFoundError:
        return {"error": "Nmap no esta instalado o no esta en el PATH."}
    except subprocess.TimeoutExpired:
        return {"error": "El escaneo de Nmap ha superado el tiempo limite."}


def check_security_headers(url: str) -> dict:
    """Comprueba la presencia de cabeceras de seguridad HTTP habituales."""
    print(f"[*] Comprobando cabeceras de seguridad en {url}...")
    important_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    try:
        response = requests.get(url, timeout=10)
        found = {}
        for header in important_headers:
            found[header] = response.headers.get(header, "AUSENTE")
        return {
            "status_code": response.status_code,
            "server": response.headers.get("Server", "desconocido"),
            "headers_checked": found,
        }
    except requests.RequestException as exc:
        return {"error": f"No se ha podido conectar: {exc}"}


def build_report(target: str, nmap_data: dict, headers_data: dict) -> dict:
    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "nmap": nmap_data,
        "security_headers": headers_data,
    }


def main():
    parser = argparse.ArgumentParser(description="Recon basico para auditoria de seguridad web")
    parser.add_argument("--target", required=True, help="Dominio o IP objetivo, ej. localhost")
    parser.add_argument("--port-range", default="1-1000", help="Rango de puertos para Nmap")
    parser.add_argument("--scheme", default="http", choices=["http", "https"], help="Esquema para la comprobacion de cabeceras")
    parser.add_argument("--web-port", type=int, default=None, help="Puerto donde comprobar las cabeceras HTTP (ej. 3000 para Juice Shop). Si no se indica, usa el puerto por defecto del esquema (80/443).")
    parser.add_argument("--output", default="reporte.json", help="Archivo de salida JSON")
    args = parser.parse_args()

    if args.web_port:
        url = f"{args.scheme}://{args.target}:{args.web_port}"
    else:
        url = f"{args.scheme}://{args.target}"

    nmap_data = run_nmap(args.target, args.port_range)
    headers_data = check_security_headers(url)

    report = build_report(args.target, nmap_data, headers_data)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"\n[+] Reconocimiento completado. Resultados guardados en {args.output}")


if __name__ == "__main__":
    main()
