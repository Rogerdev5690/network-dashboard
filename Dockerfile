# Dashboard de Diagnóstico de Rede — imagem Docker
FROM python:3.11-slim

# Dependências de sistema:
# - libpcap-dev: necessário para o Scapy (varredura ARP / sniffing)
# - iputils-ping: comando "ping"
# - traceroute: comando "traceroute"
# - iproute2: comando "ip route" (usado no fallback de detecção de rede)
# - gcc: a imagem "slim" não traz compilador C, necessário para compilar a
#   extensão nativa do pacote netifaces (não há wheel pré-compilada p/ este SO)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    iputils-ping \
    traceroute \
    iproute2 \
    gcc \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 8501

# --server.address=0.0.0.0 é obrigatório: sem isso o Streamlit só escuta em
# localhost DENTRO do container e fica inacessível de fora.
CMD ["streamlit", "run", "app.py", \
     "--server.address=0.0.0.0", \
     "--server.port=8501", \
     "--server.headless=true"]
