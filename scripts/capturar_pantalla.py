"""
capturar_pantalla.py — Hace una captura de pantalla de una web, para incrustar
en el informe PDF (generar_informe.py --screenshot).

Uso:
    python capturar_pantalla.py --url http://127.0.0.1:3000 --output captura.png

Requisitos (solo la primera vez):
    pip install playwright
    playwright install chromium
"""

import argparse
import os

from playwright.sync_api import sync_playwright


def capturar(url: str, output: str, ancho: int = 1280, alto: int = 800):
    print(f"[*] Abriendo {url} en un navegador headless...")
    with sync_playwright() as p:
        navegador = p.chromium.launch()
        pagina = navegador.new_page(viewport={"width": ancho, "height": alto})
        pagina.goto(url, timeout=20000, wait_until="networkidle")
        pagina.screenshot(path=output)
        navegador.close()
    print(f"[+] Captura guardada en {output}")


def main():
    parser = argparse.ArgumentParser(description="Captura de pantalla de una web para el informe PDF")
    parser.add_argument("--url", required=True, help="URL completa a capturar, ej. http://127.0.0.1:3000")
    parser.add_argument("--output", default="captura.png", help="Archivo de imagen de salida")
    args = parser.parse_args()
    try:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)  # crea la carpeta de salida si no existe
        capturar(args.url, args.output)
    except Exception as e:
        if "ERR_CONNECTION_REFUSED" in str(e):
            print(f"[!] No hay ninguna web respondiendo en {args.url}. ¿Está arrancado el contenedor (docker ps)?")
        else:
            print(f"[!] No se pudo hacer la captura: {e}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
