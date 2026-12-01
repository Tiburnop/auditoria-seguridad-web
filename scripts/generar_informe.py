"""
generar_informe.py — Genera un informe PDF legible a partir del reporte.json
producido por recon.py. Incluye puntuación global, gráfico de severidades y,
opcionalmente, una captura de pantalla del sitio (ver capturar_pantalla.py).

Uso:
    python generar_informe.py --input reporte.json --output informe.pdf --cliente "Nombre" [--screenshot captura.png]

Requisitos:
    pip install reportlab
"""

import argparse
import json
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable, Image
)
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.barcharts import VerticalBarChart

COLOR_SEVERIDAD = {
    "critica": colors.HexColor("#B30000"),
    "alta": colors.HexColor("#E06C00"),
    "media": colors.HexColor("#C9A400"),
    "baja": colors.HexColor("#2E6DA4"),
    "info": colors.HexColor("#6C757D"),
}

ETIQUETA_SEVERIDAD = {
    "critica": "CRÍTICA",
    "alta": "ALTA",
    "media": "MEDIA",
    "baja": "BAJA",
    "info": "INFORMATIVO",
}

COLOR_NOTA = {
    "A": colors.HexColor("#1E8449"),
    "B": colors.HexColor("#7DAA3B"),
    "C": colors.HexColor("#C9A400"),
    "D": colors.HexColor("#E06C00"),
    "F": colors.HexColor("#B30000"),
}


def construir_estilos():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="TituloInforme", fontSize=22, leading=26, spaceAfter=6, textColor=colors.HexColor("#1A1A2E")))
    styles.add(ParagraphStyle(name="Subtitulo", fontSize=12, leading=16, textColor=colors.HexColor("#555555")))
    styles.add(ParagraphStyle(name="TituloHallazgo", fontSize=13, leading=16, spaceBefore=4, spaceAfter=4, textColor=colors.HexColor("#1A1A2E")))
    styles.add(ParagraphStyle(name="Etiqueta", fontSize=9, leading=12, textColor=colors.HexColor("#888888"), spaceBefore=6))
    styles.add(ParagraphStyle(name="Cuerpo", fontSize=10, leading=14))
    styles.add(ParagraphStyle(name="Ejemplo", fontSize=10, leading=14, backColor=colors.HexColor("#F5F0FF"), borderPadding=6, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#3D2C6E")))
    styles.add(ParagraphStyle(name="NotaGigante", fontSize=54, leading=58, alignment=1))
    return styles


def portada(story, styles, data, cliente, screenshot_path):
    story.append(Spacer(1, 1.2 * cm))
    story.append(Paragraph("Informe de Auditoría de Seguridad Web", styles["TituloInforme"]))
    if cliente:
        story.append(Paragraph(f"Cliente: {cliente}", styles["Subtitulo"]))
    story.append(Paragraph(f"Objetivo analizado: {data['target']}", styles["Subtitulo"]))
    fecha = datetime.fromisoformat(data["generated_at"].replace("Z", "+00:00"))
    story.append(Paragraph(f"Fecha del análisis: {fecha.strftime('%d/%m/%Y %H:%M')} UTC", styles["Subtitulo"]))
    story.append(Spacer(1, 0.8 * cm))

    if screenshot_path and os.path.isfile(screenshot_path):
        try:
            img = Image(screenshot_path, width=15 * cm, height=9 * cm)
            img.hAlign = "CENTER"
            story.append(img)
            story.append(Spacer(1, 0.6 * cm))
        except Exception:
            pass

    puntuacion = data.get("puntuacion")
    nota = data.get("nota")
    if puntuacion is not None:
        color_nota = COLOR_NOTA.get(nota, colors.grey)
        nota_style = ParagraphStyle("NotaColor", parent=styles["NotaGigante"], textColor=color_nota)
        story.append(Paragraph(f"Puntuación de seguridad: {puntuacion}/100", styles["Subtitulo"]))
        story.append(Paragraph(nota, nota_style))
        story.append(Spacer(1, 0.6 * cm))

    story.append(HRFlowable(width="100%", color=colors.HexColor("#CCCCCC")))
    story.append(PageBreak())


def grafico_severidades(resumen: dict) -> Drawing:
    orden = ["critica", "alta", "media", "baja", "info"]
    valores = [resumen.get(s, 0) for s in orden]

    drawing = Drawing(400, 180)
    chart = VerticalBarChart()
    chart.x = 30
    chart.y = 20
    chart.height = 130
    chart.width = 340
    chart.data = [valores]
    chart.categoryAxis.categoryNames = [ETIQUETA_SEVERIDAD[s] for s in orden]
    chart.valueAxis.valueMin = 0
    for i, sev in enumerate(orden):
        chart.bars[(0, i)].fillColor = COLOR_SEVERIDAD[sev]
    chart.barLabels.nudge = 7
    chart.barLabelFormat = "%d"
    chart.categoryAxis.labels.fontSize = 8
    chart.valueAxis.labels.fontSize = 8

    drawing.add(chart)
    return drawing


def resumen_ejecutivo(story, styles, data):
    resumen = data["resumen_hallazgos"]
    total = sum(resumen.values())
    story.append(Paragraph("Resumen ejecutivo", styles["Heading1"]))

    texto = (
        f"Se han encontrado <b>{total} hallazgos</b> en total durante este análisis. "
        f"A continuación se muestra el desglose por nivel de severidad. "
        f"Se recomienda priorizar la resolución de los hallazgos críticos y altos antes que el resto."
    )
    story.append(Paragraph(texto, styles["Cuerpo"]))
    story.append(Spacer(1, 0.4 * cm))

    story.append(grafico_severidades(resumen))
    story.append(Spacer(1, 0.4 * cm))

    filas = [["Severidad", "Cantidad"]]
    for sev in ["critica", "alta", "media", "baja", "info"]:
        filas.append([ETIQUETA_SEVERIDAD[sev], str(resumen.get(sev, 0))])

    tabla = Table(filas, colWidths=[8 * cm, 4 * cm])
    estilo_tabla = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A1A2E")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
    ]
    for i, sev in enumerate(["critica", "alta", "media", "baja", "info"], start=1):
        estilo_tabla.append(("TEXTCOLOR", (0, i), (0, i), COLOR_SEVERIDAD[sev]))
        estilo_tabla.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    tabla.setStyle(TableStyle(estilo_tabla))
    story.append(tabla)
    story.append(Spacer(1, 0.8 * cm))


def seccion_hallazgos(story, styles, data):
    story.append(Paragraph("Detalle de hallazgos", styles["Heading1"]))
    story.append(Spacer(1, 0.2 * cm))

    for h in data["hallazgos"]:
        color = COLOR_SEVERIDAD.get(h["severidad"], colors.grey)
        etiqueta = ETIQUETA_SEVERIDAD.get(h["severidad"], h["severidad"].upper())

        titulo_style = ParagraphStyle("TituloHallazgoColor", parent=styles["TituloHallazgo"], textColor=color)
        story.append(Paragraph(f"[{etiqueta}] {h['titulo']}", titulo_style))

        story.append(Paragraph("Qué hay", styles["Etiqueta"]))
        story.append(Paragraph(h["que_hay"], styles["Cuerpo"]))

        story.append(Paragraph("Qué significa", styles["Etiqueta"]))
        story.append(Paragraph(h["que_significa"], styles["Cuerpo"]))

        story.append(Paragraph("Riesgo", styles["Etiqueta"]))
        story.append(Paragraph(h["riesgo"], styles["Cuerpo"]))

        if h.get("ejemplo_sencillo"):
            story.append(Paragraph("Ejemplo sencillo", styles["Etiqueta"]))
            story.append(Paragraph(h["ejemplo_sencillo"], styles["Ejemplo"]))

        story.append(Paragraph("Recomendación", styles["Etiqueta"]))
        story.append(Paragraph(f"<b>{h['recomendacion']}</b>", styles["Cuerpo"]))

        story.append(Spacer(1, 0.3 * cm))
        story.append(HRFlowable(width="100%", color=colors.HexColor("#EEEEEE")))
        story.append(Spacer(1, 0.3 * cm))


def generar_pdf(data: dict, output_path: str, cliente: str, screenshot_path: str):
    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        topMargin=2 * cm, bottomMargin=2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
    )
    styles = construir_estilos()
    story = []

    portada(story, styles, data, cliente, screenshot_path)
    resumen_ejecutivo(story, styles, data)
    seccion_hallazgos(story, styles, data)

    doc.build(story)


def main():
    parser = argparse.ArgumentParser(description="Genera un informe PDF a partir de reporte.json")
    parser.add_argument("--input", default="reporte.json", help="Archivo JSON generado por recon.py")
    parser.add_argument("--output", default="informe.pdf", help="Nombre del PDF de salida")
    parser.add_argument("--cliente", default="", help="Nombre del cliente/negocio auditado, para la portada")
    parser.add_argument("--screenshot", default=None, help="Ruta a una captura de pantalla (PNG/JPG) del sitio, generada por ejemplo con capturar_pantalla.py")
    args = parser.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        data = json.load(f)

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)  # crea la carpeta de salida si no existe
    generar_pdf(data, args.output, args.cliente, args.screenshot)
    print(f"[+] Informe generado en {args.output}")


if __name__ == "__main__":
    main()
