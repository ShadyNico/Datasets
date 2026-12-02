import os
import sys
import csv
import glob
import time
from concurrent.futures import ProcessPoolExecutor, as_completed

# En Windows, Python no siempre encuentra las DLL de Npcap al cargar el
# motor nativo de NFStream. Registrar el directorio antes de importar NFStream
# también permite que los procesos secundarios de ProcessPoolExecutor lo usen.
_npcap_dll_directory = None
if os.name == "nt":
    _npcap_path = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "Npcap")
    if os.path.isdir(_npcap_path):
        _npcap_dll_directory = os.add_dll_directory(_npcap_path)

from nfstream import NFStreamer

# Uso: python pcap_to_csv.py <carpeta_con_pcaps> <carpeta_salida> [procesos]
CARPETA_PCAP = sys.argv[1] if len(sys.argv) > 1 else "../iot_23_datasets_full"
CARPETA_SALIDA = sys.argv[2] if len(sys.argv) > 2 else "./csv_nfstream"
PROCESOS = int(sys.argv[3]) if len(sys.argv) > 3 else 4

# Las 29 columnas de NFStream, en el mismo esquema que los CSV completos
# existentes en csv_ice_multifamilia.
CAMPOS_NFSTREAM = [
    "id", "expiration_id", "src_ip", "src_mac", "src_oui", "src_port",
    "dst_ip", "dst_mac", "dst_oui", "dst_port", "protocol", "ip_version",
    "vlan_id", "tunnel_id", "bidirectional_first_seen_ms",
    "bidirectional_last_seen_ms", "bidirectional_duration_ms",
    "bidirectional_packets", "bidirectional_bytes", "src2dst_first_seen_ms",
    "src2dst_last_seen_ms", "src2dst_duration_ms", "src2dst_packets",
    "src2dst_bytes", "dst2src_first_seen_ms", "dst2src_last_seen_ms",
    "dst2src_duration_ms", "dst2src_packets", "dst2src_bytes"
]


def nombre_csv(archivo):
    # <escenario>__<pcap>.csv para que no choquen nombres entre escenarios
    relativo = os.path.relpath(archivo, CARPETA_PCAP)
    partes = relativo.replace("\\", "/").split("/")
    escenario = next((p for p in partes if p.startswith("CTU-")), partes[0])
    sub = "_".join(partes[partes.index(escenario) + 1:-1]) if escenario in partes else ""
    base = os.path.splitext(partes[-1])[0]
    return "__".join(x for x in (escenario, sub, base) if x) + ".csv"


def procesar_pcap(archivo, destino):
    # Misma configuración que el IPS en producción (ips.py)
    streamer = NFStreamer(
        source=archivo,
        decode_tunnels=True,    
        idle_timeout=15,      # Regla CICFlowMeter
        active_timeout=120,   # Regla CICFlowMeter (Ventanas de 2 min)
        accounting_mode=0,
        n_dissections=0,      # Sin nDPI; se exportan los campos de flujo base
        n_meters=2,           # Varios pcaps en paralelo, pocos meters por pcap
    )

    temporal = destino + ".tmp"
    flujos = 0
    with open(temporal, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(CAMPOS_NFSTREAM)
        # Escritura flujo a flujo para no cargar pcaps de GBs en memoria
        for flow in streamer:
            writer.writerow([getattr(flow, c) for c in CAMPOS_NFSTREAM])
            flujos += 1
    os.replace(temporal, destino)
    return flujos


def trabajo(archivo):
    destino = os.path.join(CARPETA_SALIDA, nombre_csv(archivo))
    if os.path.exists(destino):
        return f"Ya existe, se omite: {os.path.basename(destino)}"
    inicio = time.time()
    try:
        flujos = procesar_pcap(archivo, destino)
        return f"{os.path.basename(destino)}: {flujos} flujos en {time.time() - inicio:.0f}s"
    except Exception as e:
        return f"ERROR en {archivo}: {e}"


def main():
    os.makedirs(CARPETA_SALIDA, exist_ok=True)
    # Los más grandes primero para repartir mejor la carga entre procesos
    archivos = sorted(
        (archivo for extension in ("*.pcap", "*.pcapng")
         for archivo in glob.iglob(os.path.join(CARPETA_PCAP, "**", extension), recursive=True)),
        key=os.path.getsize, reverse=True,
    )
    print(f"{len(archivos)} capturas encontradas, {PROCESOS} procesos", flush=True)

    with ProcessPoolExecutor(PROCESOS) as pool:
        futuros = [pool.submit(trabajo, a) for a in archivos]
        for i, futuro in enumerate(as_completed(futuros), 1):
            print(f"[{i}/{len(archivos)}] {futuro.result()}", flush=True)


if __name__ == "__main__":
    main()
