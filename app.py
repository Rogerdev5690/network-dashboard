"""
Dashboard de Diagnóstico de Rede
=================================
Aplicativo Streamlit que executa um diagnóstico completo de rede local:
detecção de configuração de rede, varredura ARP, checagem de conflitos de IP,
checagem heurística de loop/broadcast storm, testes de ping, traceroute e
teste de velocidade (download/upload/latência).

IMPORTANTE: a varredura ARP e a detecção de loop usam Scapy e exigem
privilégios de administrador/root, além de Npcap (Windows) ou libpcap
(Linux/macOS) instalados. Veja o README.md para instruções de execução.
"""

import ipaddress
import platform
import re
import socket
import subprocess
from datetime import datetime

import streamlit as st

# ---------------------------------------------------------------------------
# Dependências opcionais: o app degrada graciosamente se alguma não estiver
# disponível, avisando o usuário na interface em vez de quebrar a aplicação.
# ---------------------------------------------------------------------------
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

try:
    import netifaces
    NETIFACES_AVAILABLE = True
except ImportError:
    NETIFACES_AVAILABLE = False

try:
    from scapy.all import ARP, Ether, conf, srp, sniff
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def _resolve_scapy_iface(hint_ip: str):
    """Resolve o identificador de interface que o Scapy/Npcap reconhece.

    No Windows, netifaces retorna o nome da interface como um GUID
    (ex.: '{411A430A-...}'), que o Scapy NÃO aceita — ele usa sua própria
    tabela de rotas/nomenclatura (via Npcap). Por isso, em vez de repassar
    o nome do netifaces direto pro Scapy, resolvemos a interface correta
    perguntando ao Scapy qual ele usaria para alcançar `hint_ip`.

    IMPORTANTE: `hint_ip` deve ser um IP de OUTRO host na sub-rede (ex.: o
    gateway) — NUNCA o próprio IP local da máquina. Rotear para o próprio
    IP local resolve para a interface de loopback (o SO trata como
    "destino é eu mesmo"), o que faz a varredura sair pelo lugar errado e
    nunca receber respostas reais da rede.
    """
    try:
        return conf.route.route(hint_ip)[0]
    except Exception:
        return conf.iface

try:
    import speedtest
    SPEEDTEST_AVAILABLE = True
except ImportError:
    SPEEDTEST_AVAILABLE = False


# ---------------------------------------------------------------------------
# 1. Detecção automática de rede
# ---------------------------------------------------------------------------
def _get_network_info_fallback() -> dict:
    """Fallback usado quando netifaces está indisponível ou falha: usa
    psutil + socket para IP/máscara e comandos nativos do SO para o gateway."""
    # Truque clássico para descobrir o IP local: abre um socket UDP "fake"
    # para um IP externo (nenhum pacote é realmente enviado).
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
    finally:
        sock.close()

    iface_name, netmask = None, "255.255.255.0"
    if PSUTIL_AVAILABLE:
        for name, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address == local_ip:
                    iface_name, netmask = name, addr.netmask or netmask
                    break
            if iface_name:
                break

    gateway = None
    system = platform.system().lower()
    try:
        if "windows" in system:
            raw = subprocess.run(["ipconfig"], capture_output=True, timeout=10).stdout
            output = _decode_console_output(raw)
            # "Gateway" sozinho (sem exigir "Default") cobre tanto o Windows em
            # inglês ("Default Gateway") quanto em português ("Gateway Padrão").
            match = re.search(r"Gateway[^:\n]*:\s*([\d.]+)", output)
        else:
            output = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True, text=True, timeout=10,
            ).stdout
            match = re.search(r"default via ([\d.]+)", output)
        gateway = match.group(1) if match else None
    except Exception:
        gateway = None

    network = ipaddress.ip_network(f"{local_ip}/{netmask}", strict=False)
    return {
        "local_ip": local_ip,
        "gateway": gateway or "N/D",
        "subnet": str(network),
        "interface": iface_name or "N/D",
        "netmask": netmask,
    }


def get_network_info() -> dict:
    """Detecta IP local, gateway padrão, sub-rede (CIDR) e interface ativa.
    Tenta netifaces primeiro (mais confiável para gateway); se indisponível
    ou sem resultado, cai para o fallback baseado em psutil/socket/SO."""
    if NETIFACES_AVAILABLE:
        try:
            gateways = netifaces.gateways()
            default_gw = gateways.get("default", {}).get(netifaces.AF_INET)
            if default_gw:
                gateway_ip, iface = default_gw
                addrs = netifaces.ifaddresses(iface).get(netifaces.AF_INET)
                if addrs:
                    local_ip = addrs[0]["addr"]
                    netmask = addrs[0].get("netmask", "255.255.255.0")
                    network = ipaddress.ip_network(f"{local_ip}/{netmask}", strict=False)
                    return {
                        "local_ip": local_ip,
                        "gateway": gateway_ip,
                        "subnet": str(network),
                        "interface": iface,
                        "netmask": netmask,
                    }
        except Exception:
            pass  # cai para o fallback
    return _get_network_info_fallback()


# ---------------------------------------------------------------------------
# 2. Varredura ARP + detecção de conflito de IP e loop de rede
# ---------------------------------------------------------------------------
def _ping_sweep(subnet: str, per_host_timeout_ms: int = 300, max_workers: int = 64) -> None:
    """Envia 1 ping raso e paralelo para cada host da sub-rede, só para forçar o
    SO a popular a própria tabela ARP nativa. Não requer privilégios — serve de
    reforço para `_os_arp_table`, contornando a injeção de pacote bruto via
    Npcap, que é pouco confiável em adaptadores Wi-Fi (ver `arp_scan`)."""
    import concurrent.futures

    network = ipaddress.ip_network(subnet, strict=False)
    is_windows = "windows" in platform.system().lower()

    def _ping_one(ip):
        cmd = (
            ["ping", "-n", "1", "-w", str(per_host_timeout_ms), str(ip)]
            if is_windows
            else ["ping", "-c", "1", "-W", "1", str(ip)]
        )
        try:
            subprocess.run(cmd, capture_output=True, timeout=2)
        except Exception:
            pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        list(pool.map(_ping_one, network.hosts()))


def _os_arp_table(subnet: str) -> list:
    """Lê a tabela ARP nativa do SO (`arp -a`/`arp -an`) filtrada pela sub-rede."""
    network = ipaddress.ip_network(subnet, strict=False)
    is_windows = "windows" in platform.system().lower()
    try:
        if is_windows:
            output = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10).stdout
            pattern = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+din", re.IGNORECASE)
        else:
            output = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=10).stdout
            pattern = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})")
    except Exception:
        return []

    devices = []
    for ip_str, mac in pattern.findall(output):
        try:
            if ipaddress.ip_address(ip_str) in network:
                devices.append({"IP": ip_str, "MAC": mac.replace("-", ":").lower()})
        except ValueError:
            continue
    return devices


def arp_scan(subnet: str, hint_ip: str, timeout: int = 3):
    """Varre a sub-rede e retorna (lista de dispositivos, conflitos de IP).

    Combina duas técnicas complementares:
    1. Broadcast ARP via Scapy/Npcap — rápido e capaz de detectar conflito de
       IP (mesmo IP respondendo com MACs diferentes), mas a injeção de pacote
       bruto é conhecidamente pouco confiável em adaptadores Wi-Fi no Windows
       (o pacote muitas vezes não chega aos outros clientes da rede sem fio).
    2. Ping sweep + leitura da tabela ARP nativa do SO — mais lento, não
       detecta conflito de IP, mas não depende de injeção de pacote bruto,
       então funciona de forma confiável mesmo quando (1) falha silenciosamente
       no Wi-Fi.

    `hint_ip` é um IP de OUTRO host na sub-rede (ex.: o gateway) usado para o
    Scapy resolver a interface física correta — ver `_resolve_scapy_iface`.

    Um conflito de IP é registrado quando o MESMO IP responde com MAIS DE UM
    MAC Address distinto dentro da mesma janela de varredura via Scapy (a
    técnica de ping sweep não consegue detectar isso).
    """
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy não está instalado (pip install scapy).")

    iface = _resolve_scapy_iface(hint_ip)
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
    answered = srp(request, timeout=timeout, iface=iface, verbose=0)[0]

    ip_to_macs = {}
    for _sent, received in answered:
        ip_to_macs.setdefault(received.psrc, set()).add(received.hwsrc)
    conflicts = {ip: macs for ip, macs in ip_to_macs.items() if len(macs) > 1}

    # Reforço: ping sweep + tabela ARP nativa, para pegar dispositivos que o
    # Scapy não alcançou (comum em Wi-Fi) — mescla sem sobrescrever conflitos
    # já detectados acima.
    _ping_sweep(subnet)
    for dev in _os_arp_table(subnet):
        ip_to_macs.setdefault(dev["IP"], set()).add(dev["MAC"])

    seen, unique_devices = set(), []
    for ip, macs in ip_to_macs.items():
        for mac in macs:
            key = (ip, mac)
            if key not in seen:
                seen.add(key)
                unique_devices.append({"IP": ip, "MAC": mac})

    return unique_devices, conflicts


def detect_network_loop(hint_ip: str, duration: int = 5, broadcast_threshold: float = 50.0) -> dict:
    """Checagem heurística de loop de rede: conta pacotes broadcast/multicast
    capturados em uma janela de tempo. Uma taxa muito acima do normal sugere
    tempestade de broadcast (broadcast storm), sintoma clássico de loop físico
    em redes sem STP ativo/funcionando corretamente.

    `hint_ip` é um IP dentro da sub-rede (ex.: o IP local) usado para o Scapy
    resolver a interface física correta — ver `_resolve_scapy_iface`.

    NOTA: esta é uma heurística de sniffing passivo, não uma implementação de
    detecção de STP/BPDU — serve como sinal de alerta, não como diagnóstico
    definitivo de topologia.
    """
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy não está instalado (pip install scapy).")

    iface = _resolve_scapy_iface(hint_ip)
    # "broadcast or multicast" usa o keyword pcap-filter "broadcast", que o
    # Npcap rejeita em alguns adaptadores Windows ("not a broadcast link").
    # "ether[0] & 1 != 0" testa diretamente o bit de multicast/broadcast do
    # primeiro octeto do MAC de destino — cobre os dois casos e funciona em
    # qualquer adaptador.
    packets = sniff(iface=iface, timeout=duration, filter="ether[0] & 1 != 0")
    count = len(packets)
    rate = count / duration if duration > 0 else 0.0
    return {
        "packet_count": count,
        "duration": duration,
        "rate_per_sec": rate,
        "loop_suspected": rate > broadcast_threshold,
    }


# ---------------------------------------------------------------------------
# 3. Testes de conectividade (ping e traceroute via utilitários do SO)
# ---------------------------------------------------------------------------
def _decode_console_output(raw: bytes) -> str:
    """Decodifica a saída de um comando de console do Windows.

    ping.exe/tracert.exe escrevem no codepage OEM do console (ex.: cp850/cp860
    em Windows em português), que quase nunca é UTF-8. Decodificar direto como
    UTF-8/cp1252 corrompe acentos (ex.: "Estatísticas" vira "Estat¡sticas").
    Por isso perguntamos ao Windows qual é o codepage OEM real antes de decodificar.
    """
    if platform.system().lower() == "windows":
        try:
            import ctypes
            codepage = ctypes.windll.kernel32.GetOEMCP()
            return raw.decode(f"cp{codepage}", errors="replace")
        except Exception:
            return raw.decode("cp850", errors="replace")
    return raw.decode("utf-8", errors="replace")


def ping_host(host: str, count: int = 4):
    """Executa ping nativo do SO (não requer privilégios elevados)."""
    is_windows = "windows" in platform.system().lower()
    cmd = ["ping", "-n" if is_windows else "-c", str(count), host]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=count * 3 + 5)
        output = _decode_console_output(result.stdout or result.stderr)
        return result.returncode == 0, output
    except Exception as exc:
        return False, str(exc)


def traceroute_host(host: str, max_hops: int = 30):
    """Executa tracert (Windows) ou traceroute (Linux/macOS)."""
    is_windows = "windows" in platform.system().lower()
    cmd = (
        ["tracert", "-h", str(max_hops), "-w", "1000", host]
        if is_windows
        else ["traceroute", "-m", str(max_hops), host]
    )
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        output = _decode_console_output(result.stdout or result.stderr)
        return result.returncode == 0, output
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# 4. Teste de velocidade
# ---------------------------------------------------------------------------
def run_speedtest() -> dict:
    """Mede download/upload (Mbps) e latência (ms) até o melhor servidor disponível."""
    if not SPEEDTEST_AVAILABLE:
        raise RuntimeError("speedtest-cli não está instalado (pip install speedtest-cli).")
    client = speedtest.Speedtest()
    client.get_best_server()
    download_mbps = client.download() / 1_000_000
    upload_mbps = client.upload() / 1_000_000
    return {"download": download_mbps, "upload": upload_mbps, "ping": client.results.ping}


# ---------------------------------------------------------------------------
# Interface Streamlit
# ---------------------------------------------------------------------------
st.set_page_config(page_title="Dashboard de Diagnóstico de Rede", page_icon="🌐", layout="wide")

if "diagnostics" not in st.session_state:
    st.session_state.diagnostics = None

st.title("🌐 Dashboard de Diagnóstico de Rede")
st.caption("Detecção de rede, varredura ARP, conectividade e velocidade — tudo em um clique.")

with st.sidebar:
    st.header("⚙️ Configurações")
    tracert_target = st.text_input("Destino do Traceroute", value="8.8.8.8")
    arp_timeout = st.slider("Timeout da varredura ARP (s)", 1, 10, 3)
    loop_duration = st.slider("Duração da checagem de loop (s)", 2, 15, 5)
    run_speed = st.checkbox("Incluir teste de velocidade (mais lento)", value=True)
    st.divider()
    st.caption(
        "⚠️ A varredura ARP e a detecção de loop usam Scapy e exigem privilégios "
        "de administrador/root, além de Npcap (Windows) ou libpcap (Linux/macOS)."
    )

run_clicked = st.button("🚀 Iniciar Diagnóstico", type="primary", use_container_width=True)

if run_clicked:
    results = {}
    with st.status("Executando diagnóstico completo de rede...", expanded=True) as status:
        # --- Etapa 1: informações de rede ---
        st.write("🔍 Detectando informações de rede...")
        try:
            info = get_network_info()
            results["network_info"] = info
            st.write(f"✅ IP Local: {info['local_ip']} | Gateway: {info['gateway']}")
        except Exception as exc:
            info = None
            results["network_info"] = None
            results["network_info_error"] = str(exc)
            st.write(f"❌ Erro ao detectar rede: {exc}")

        # --- Etapa 2: varredura ARP + conflito de IP ---
        if info:
            network_obj = ipaddress.ip_network(info["subnet"], strict=False)
            if network_obj.num_addresses > 1024:
                results["arp_error"] = (
                    f"Sub-rede {info['subnet']} é grande demais "
                    f"({network_obj.num_addresses} hosts) para varredura automática segura."
                )
                results["devices"], results["ip_conflicts"] = [], {}
                st.write(f"⚠️ {results['arp_error']}")
            else:
                st.write("📡 Realizando varredura ARP na sub-rede...")
                try:
                    devices, conflicts = arp_scan(info["subnet"], info["gateway"], timeout=arp_timeout)
                    results["devices"], results["ip_conflicts"] = devices, conflicts
                    st.write(f"✅ {len(devices)} dispositivo(s) encontrados.")
                except Exception as exc:
                    results["devices"], results["ip_conflicts"] = [], {}
                    results["arp_error"] = str(exc)
                    st.write(f"⚠️ Varredura ARP falhou: {exc}")

            # --- Etapa 3: checagem de loop de rede ---
            st.write("🔁 Verificando indícios de loop de rede (broadcast storm)...")
            try:
                results["loop_info"] = detect_network_loop(info["gateway"], duration=loop_duration)
                st.write("✅ Checagem de loop concluída.")
            except Exception as exc:
                results["loop_info"] = None
                results["loop_error"] = str(exc)
                st.write(f"⚠️ Detecção de loop falhou: {exc}")

        # --- Etapa 4: ping ---
        st.write("📶 Testando conectividade (ping)...")
        if info and info["gateway"] != "N/D":
            results["ping_gateway"] = dict(zip(("ok", "output"), ping_host(info["gateway"])))
        results["ping_dns"] = dict(zip(("ok", "output"), ping_host("8.8.8.8")))

        # --- Etapa 5: traceroute ---
        st.write(f"🛣️ Executando traceroute para {tracert_target}...")
        results["tracert"] = dict(zip(("ok", "output"), traceroute_host(tracert_target)))

        # --- Etapa 6: teste de velocidade ---
        if run_speed:
            st.write("⚡ Medindo velocidade da internet (pode levar até 1 minuto)...")
            try:
                results["speedtest"] = run_speedtest()
                st.write("✅ Teste de velocidade concluído.")
            except Exception as exc:
                results["speedtest"] = None
                results["speedtest_error"] = str(exc)
                st.write(f"⚠️ Teste de velocidade falhou: {exc}")
        else:
            results["speedtest"] = None

        status.update(label="Diagnóstico concluído!", state="complete", expanded=False)

    results["timestamp"] = datetime.now()
    results["tracert_target"] = tracert_target
    st.session_state.diagnostics = results

# ---------------------------------------------------------------------------
# Renderização dos resultados (persiste entre reruns via session_state)
# ---------------------------------------------------------------------------
if st.session_state.diagnostics:
    data = st.session_state.diagnostics
    info = data.get("network_info")

    st.divider()
    st.subheader("📊 Visão Geral da Rede")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("IP Local", info["local_ip"] if info else "N/D")
    c2.metric("Gateway", info["gateway"] if info else "N/D")
    c3.metric("Sub-rede", info["subnet"] if info else "N/D")
    c4.metric("Interface Ativa", info["interface"] if info else "N/D")
    if not info:
        st.error(f"Falha na detecção de rede: {data.get('network_info_error')}")

    st.divider()
    st.subheader("🚨 Alertas de Rede")
    a1, a2 = st.columns(2)
    with a1:
        conflicts = data.get("ip_conflicts") or {}
        if data.get("arp_error"):
            st.warning(f"Varredura ARP indisponível: {data['arp_error']}")
        elif conflicts:
            st.error(f"⚠️ Conflito de IP detectado em {len(conflicts)} endereço(s)!")
            for ip, macs in conflicts.items():
                st.code(f"{ip}  ->  {', '.join(macs)}")
        else:
            st.success("✅ Nenhum conflito de IP detectado.")
    with a2:
        loop_info = data.get("loop_info")
        if data.get("loop_error"):
            st.warning(f"Detecção de loop indisponível: {data['loop_error']}")
        elif loop_info:
            if loop_info["loop_suspected"]:
                st.error(
                    f"⚠️ Possível loop de rede / broadcast storm! "
                    f"{loop_info['packet_count']} pacotes broadcast em "
                    f"{loop_info['duration']}s ({loop_info['rate_per_sec']:.1f} pkt/s)"
                )
            else:
                st.success(
                    f"✅ Nenhum indício de loop de rede "
                    f"({loop_info['packet_count']} pacotes broadcast em {loop_info['duration']}s)."
                )

    st.divider()
    st.subheader("💻 Dispositivos Encontrados na Rede")
    devices = data.get("devices") or []
    if devices:
        st.dataframe(devices, use_container_width=True, hide_index=True)
    else:
        st.info("Nenhum dispositivo encontrado (a varredura ARP pode requerer privilégios de administrador).")

    st.divider()
    st.subheader("🌐 Testes de Conectividade")
    tab_ping, tab_trace = st.tabs(["📶 Ping", "🛣️ Traceroute"])
    with tab_ping:
        ping_gw = data.get("ping_gateway")
        if ping_gw:
            status_label = "✅ Sucesso" if ping_gw["ok"] else "❌ Falhou"
            st.markdown(f"**Ping para o Gateway ({info['gateway']})** — {status_label}")
            st.code(ping_gw["output"])
        ping_dns = data.get("ping_dns")
        if ping_dns:
            status_label = "✅ Sucesso" if ping_dns["ok"] else "❌ Falhou"
            st.markdown(f"**Ping para DNS Externo (8.8.8.8)** — {status_label}")
            st.code(ping_dns["output"])
    with tab_trace:
        tracert = data.get("tracert")
        if tracert:
            status_label = "✅ Sucesso" if tracert["ok"] else "❌ Falhou"
            st.markdown(f"**Traceroute para {data.get('tracert_target')}** — {status_label}")
            st.code(tracert["output"])

    st.divider()
    st.subheader("⚡ Teste de Velocidade")
    speed = data.get("speedtest")
    if speed:
        s1, s2, s3 = st.columns(3)
        s1.metric("⬇️ Download", f"{speed['download']:.2f} Mbps")
        s2.metric("⬆️ Upload", f"{speed['upload']:.2f} Mbps")
        s3.metric("📡 Latência", f"{speed['ping']:.1f} ms")
    elif data.get("speedtest_error"):
        st.warning(f"Teste de velocidade não realizado: {data['speedtest_error']}")
    else:
        st.info("Teste de velocidade não foi executado (desabilitado nas configurações).")

    st.divider()
    st.caption(f"Última atualização: {data['timestamp'].strftime('%d/%m/%Y %H:%M:%S')}")
else:
    st.info("Clique em **Iniciar Diagnóstico** para começar a análise da sua rede.")
