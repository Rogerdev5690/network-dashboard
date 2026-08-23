# Dashboard de Diagnóstico de Rede

Dashboard interativo em Streamlit para diagnóstico completo de rede local: detecção de
configuração de rede, varredura ARP, conflitos de IP, indícios de loop de rede, ping,
traceroute e teste de velocidade.

## Arquivos

- `app.py` — aplicativo Streamlit (arquivo único).
- `requirements.txt` — dependências Python.
- `Dockerfile` / `docker-compose.yml` — para rodar em container (veja seção Docker abaixo).

## Pré-requisitos de sistema

A varredura ARP e a detecção de loop usam **Scapy** para enviar/capturar pacotes brutos na
rede. Isso exige:

1. **Privilégios de Administrador (Windows) / root (Linux/macOS).**
   Sem isso, essas duas etapas falham silenciosamente e o dashboard mostra um aviso
   (⚠️ Varredura ARP indisponível / Detecção de loop indisponível), mas o restante do
   diagnóstico (rede, ping, traceroute, velocidade) continua funcionando normalmente.

2. **Driver de captura de pacotes:**
   - **Windows:** instale o [Npcap](https://npcap.com/#download) (marque a opção
     "Install Npcap in WinPcap API-compatible Mode" durante a instalação).
   - **Linux:** `libpcap` (`sudo apt install libpcap-dev` em Debian/Ubuntu) e execute com
     `sudo`, ou dê a capability ao Python: `sudo setcap cap_net_raw+eip $(readlink -f $(which python3))`.
   - **macOS:** `libpcap` já vem no sistema; execute com `sudo`.

## Instalação

```bash
pip install -r requirements.txt
```

> No Windows, o `requirements.txt` já usa `netifaces-plus` (fork mantido, com wheels
> pré-compiladas e suporte funcional a `gateways()` no Windows) em vez do `netifaces`
> original, que está sem manutenção e frequentemente falha ao compilar em Python recentes.

## Execução

**Windows (PowerShell como Administrador):**

```powershell
streamlit run app.py
```

Abra o PowerShell/Prompt de Comando como **Administrador** antes de rodar o comando acima —
caso contrário, a varredura ARP e a checagem de loop não funcionarão.

**Linux/macOS:**

```bash
sudo -E env "PATH=$PATH" streamlit run app.py
```

(`sudo -E env "PATH=$PATH"` preserva o ambiente virtual/PATH do usuário ao rodar como root.)

Em seguida, acesse `http://localhost:8501` no navegador (o Streamlit normalmente abre
automaticamente) e clique em **"🚀 Iniciar Diagnóstico"**.

## Rodando com Docker

Alternativa que não depende de instalar Python/Streamlit/Npcap manualmente na sua máquina.

**Pré-requisito:** Docker Desktop instalado e rodando (WSL2 habilitado, no Windows).

```powershell
cd "C:\Users\Roger\Desktop\Nova pasta"
docker compose up --build
```

Depois abra manualmente no navegador: **http://localhost:8501**
(containers nunca abrem o navegador sozinhos, então esse passo é sempre manual).

Para parar: `Ctrl+C` no terminal, ou `docker compose down` em outro terminal.

### ⚠️ Limitação importante no Windows/Mac (Docker Desktop) — TESTADO NA PRÁTICA

Confirmamos isso rodando de verdade: em uma tentativa anterior, mesmo com
`network_mode: host` no `docker-compose.yml`, o container só enxergava a rede virtual
interna da VM do Docker Desktop (algo como `172.x`/`192.168.65.x`) — nunca a LAN física
Wi-Fi/Ethernet real da máquina. Isso acontece porque, no **Docker Desktop para
Windows/Mac**, tudo roda dentro de uma VM (WSL2/HyperKit); "host" ali é a rede dessa VM,
não a placa de rede física. Isso é uma limitação de arquitetura do Docker Desktop, sem
solução por configuração.

Por isso o `docker-compose.yml` deste projeto usa `bridge` + `ports: ["8501:8501"]` (não
`network_mode: host`). Na prática, rodando via Docker no Windows/Mac:

- ✅ Dashboard acessível, ping, traceroute e teste de velocidade funcionam normalmente.
- ⚠️ IP Local/Gateway/Sub-rede detectados serão os do Docker (não os da sua LAN real), e a
  varredura ARP / detecção de loop não vão listar os dispositivos reais da rede.

**Para diagnóstico de LAN real e completo no Windows**, rode o app **nativamente** (fora
do Docker), conforme a seção "Execução" acima, como Administrador com o Npcap instalado —
foi assim que validamos IP local, gateway e varredura ARP corretos nesta máquina.

Em um host **Linux nativo** (não Docker Desktop), `network_mode: host` funciona de
verdade e dá acesso completo à LAN física de dentro do container.

## Distribuição para a equipe (imagem no Docker Hub)

A imagem está publicada em **[`roger5690/network-dashboard`](https://hub.docker.com/r/roger5690/network-dashboard)**.
Qualquer colega com Docker instalado roda com um único comando, sem precisar do código-fonte:

```bash
docker run --rm -p 8501:8501 --cap-add NET_ADMIN --cap-add NET_RAW roger5690/network-dashboard:latest
```

Depois é só abrir `http://localhost:8501` no navegador.

**Importante para quem for usar em campo/na rede de um cliente:** a limitação do Docker
Desktop no Windows/Mac descrita acima **vale para todo mundo**, não só para esta máquina —
qualquer colega no Windows/Mac que rodar via Docker vai ver a rede virtual do Docker, não
a rede real que ele quer diagnosticar. Para diagnóstico de LAN de verdade (IP real,
varredura ARP, loop), o colega precisa:
- Rodar nativamente (`pip install -r requirements.txt` + `streamlit run app.py`, como
  Administrador, com Npcap instalado) — funciona em qualquer Windows sem depender do
  Docker; ou
- Rodar o container num host **Linux nativo** (não Docker Desktop) com
  `docker run --network host ...`.

Para atualizar a imagem depois de mudanças no código: `docker build -t roger5690/network-dashboard:latest .`
seguido de `docker push roger5690/network-dashboard:latest`.

### Por que não um .exe único?

Chegamos a empacotar um executável standalone (PyInstaller) para distribuir sem exigir
Docker nem Python instalado. Na prática ele foi bloqueado pelo **Smart App Control** do
Windows 11 (ativado por padrão em instalações novas) por não ser assinado digitalmente —
o mesmo bloqueio tende a acontecer em qualquer máquina com Smart App Control ou com
política de AppLocker/WDAC corporativa, comum em ambientes de TI de operadora. Resolver
isso de verdade exigiria um certificado de assinatura de código pago (~R$500-2000/ano) ou
liberação específica pelo time de TI — por isso ficamos com Docker Hub + execução nativa,
que não esbarram nesse tipo de política.

## Observações importantes

- **Teste de velocidade** pode levar até ~1 minuto; pode ser desabilitado na barra lateral
  para diagnósticos mais rápidos.
- **Sub-redes muito grandes** (mais de 1024 hosts, ex.: `/16` ou maior) são
  automaticamente puladas na varredura ARP por segurança/performance — reduza a
  configuração de rede/VPN para uma sub-rede `/24` típica se necessário.
- A **detecção de loop** é heurística (conta taxa de pacotes broadcast/multicast em uma
  janela de tempo) — sinaliza um *indício* de tempestade de broadcast, não uma análise
  completa de topologia/STP.
- Sem privilégios elevados ou sem Npcap/libpcap instalado, o app continua funcional: as
  seções que dependem de Scapy mostram avisos, e as demais (rede básica, ping, traceroute,
  velocidade) funcionam normalmente com permissões de usuário comum.
