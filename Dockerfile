FROM python:3.12-slim

# Nmap es necesario para el escaneo de puertos
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scripts/ scripts/

# Los resultados se escriben en /app/salida (monta una carpeta ahí con -v)
RUN mkdir -p /app/salida
ENTRYPOINT ["python", "scripts/recon.py"]
CMD ["--help"]
