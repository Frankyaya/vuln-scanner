"""
vuln_scanner - main entry point
Orchestrates network and web scanning, then generates PDF report.
Usage: python main.py --target <ip or url>
"""
import argparse
from network_scan import run_network_scan
from web_scan import run_web_scan
from findings import classify_findings
from report import generate_report
from cve_lookup import lookup_service_cves


def parse_args():
    parser = argparse.ArgumentParser(
        description="Vulnerability Scanner — scans a target host and URL then generates a PDF report"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target IP address or hostname (e.g. scanme.nmap.org)"
    )
    parser.add_argument(
        "--url",
        required=True,
        help="Target URL for web scanning (e.g. http://scanme.nmap.org)"
    )
    parser.add_argument(
        "--start-port",
        type=int,
        default=1,
        help="Start of port range to scan (default: 1)"
    )
    parser.add_argument(
        "--end-port",
        type=int,
        default=1024,
        help="End of port range to scan (default: 1024)"
    )
    parser.add_argument(
        "--output",
        default="vuln_report.pdf",
        help="Output PDF filename (default: vuln_report.pdf)"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    print(r"""
 __   ___  __        __   __   __             
 \  \\/ / | |  |  | |  \\ |  | |__  |__/  /\\  |\\ | |\\  | |__ |__) 
  \\  /  | |  |  | |  / |  | |__  |  \\ /--\\ | \\| | \\_| |__ |  \\ 
   \\/   | |__|__|  |_/  |__| |    |    /    \\|   | |    |   |   |
    """)

    print(f"  Target : {args.target}")
    print(f"  URL    : {args.url}")
    print(f"  Ports  : {args.start_port} - {args.end_port}")
    print(f"  Output : {args.output}")
    print()

    # Phase 1 — network scan
    print("[1/5] Running network scan...")
    network_results = run_network_scan(
        args.target,
        start_port=args.start_port,
        end_port=args.end_port
    )

    # Phase 2 — CVE lookup
    print("\n[2/5] Running CVE lookup...")
    cve_findings = lookup_service_cves(
        network_results.get("services", {}),
        open_ports=network_results.get("open_ports", [])
    )
    network_results["cve_findings"] = cve_findings

    # Phase 3 — web scan
    print("\n[3/5] Running web scan...")
    web_results = run_web_scan(args.url)

    # Phase 4 — classify findings
    print("\n[4/5] Classifying findings...")
    classified = classify_findings(network_results, web_results)

    # Phase 5 — generate PDF report
    print("\n[5/5] Generating PDF report...")
    output_path = generate_report(classified, output_path=args.output)

    print(f"\n{'='*50}")
    print(f"  Scan complete!")
    print(f"  Findings : {len(classified['findings'])}")
    print(f"  Critical : {classified['summary']['Critical']}")
    print(f"  High     : {classified['summary']['High']}")
    print(f"  Medium   : {classified['summary']['Medium']}")
    print(f"  Low      : {classified['summary']['Low']}")
    print(f"  Report   : {output_path}")
    print(f"{'='*50}\n")


if __name__ == "__main__":
    main()