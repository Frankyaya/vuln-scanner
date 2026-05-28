import socket
import nmap
import concurrent.futures
from datetime import datetime
from colors import success, warning, info, section


def scan_port(host, port, timeout=1):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        if result == 0:
            banner = ""
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(1024).decode(errors="ignore").strip()
            except:
                pass
            sock.close()
            return {"port": port, "state": "open", "banner": banner}
        sock.close()
        return None
    except socket.error:
        return None


def scan_ports(host, start_port=1, end_port=1024):
    info(f"Scanning ports {start_port}-{end_port} on {host}...")
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        futures = {
            executor.submit(scan_port, host, port): port
            for port in range(start_port, end_port + 1)
        }
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
                success(f"Port {result['port']} OPEN | Banner: {result['banner'][:50] if result['banner'] else 'none'}")

    open_ports.sort(key=lambda x: x["port"])
    return open_ports


def nmap_scan(host, ports):
    info("Running service detection with nmap...")
    nm = nmap.PortScanner()

    if not ports:
        return {}

    port_str = ",".join(str(p["port"]) for p in ports)

    try:
        nm.scan(host, port_str, arguments="-sV --version-intensity 5")
        results = {}
        for port in ports:
            p = port["port"]
            try:
                service_info = nm[host]["tcp"][p]
                results[p] = {
                    "service": service_info.get("name", "unknown"),
                    "version": service_info.get("version", ""),
                    "product": service_info.get("product", ""),
                    "state": service_info.get("state", "open")
                }
            except KeyError:
                results[p] = {"service": "unknown", "version": "", "product": "", "state": "open"}
        return results
    except Exception as e:
        warning(f"nmap error: {e}")
        return {}


def run_network_scan(host, start_port=1, end_port=1024):
    section(f"Network Scan: {host} | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    open_ports = scan_ports(host, start_port, end_port)

    if not open_ports:
        warning("No open ports found.")
        return {"host": host, "open_ports": [], "services": {}}

    services = nmap_scan(host, open_ports)

    info(f"Scan complete. {len(open_ports)} open port(s) found.")
    return {
        "host": host,
        "open_ports": open_ports,
        "services": services
    }