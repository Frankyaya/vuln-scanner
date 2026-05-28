"""
cve_lookup.py
Queries the NVD API to find known CVEs for detected services.
"""
import nvdlib
from colors import info, warning, success, error


def search_cves(keyword, limit=5):
    """Search NVD for CVEs matching a keyword."""
    try:
        results = nvdlib.searchCVE(keywordSearch=keyword, limit=limit)
        cves = []

        for cve in results:
            try:
                severity = "Unknown"
                score = "N/A"

                if hasattr(cve, "v31severity"):
                    severity = cve.v31severity
                    score = str(cve.v31score)
                elif hasattr(cve, "v30severity"):
                    severity = cve.v30severity
                    score = str(cve.v30score)
                elif hasattr(cve, "v2severity"):
                    severity = cve.v2severity
                    score = str(cve.v2score)

                description = "No description available"
                if hasattr(cve, "descriptions") and cve.descriptions:
                    for desc in cve.descriptions:
                        if desc.lang == "en":
                            description = desc.value[:200]
                            break

                cves.append({
                    "id": cve.id,
                    "severity": severity,
                    "score": score,
                    "description": description,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve.id}"
                })

            except Exception:
                continue

        return cves

    except Exception as e:
        error(f"CVE lookup failed for '{keyword}': {e}")
        return []


def lookup_service_cves(services, open_ports=None):
    """
    Takes the services dict from network_scan and looks up CVEs
    for each detected service/product. Falls back to banner parsing
    if nmap service detection returns unknown.
    """
    info("Running CVE lookup for detected services...")
    all_cve_findings = []
    searched = set()

    # Build keyword from nmap service info
    targets = {}
    for port, service_info in services.items():
        product = service_info.get("product", "")
        version = service_info.get("version", "")
        service = service_info.get("service", "")

        if product and version:
            targets[port] = f"{product} {version}"
        elif product:
            targets[port] = product
        elif service and service != "unknown":
            targets[port] = service

    # Fall back to banner parsing if nmap returned nothing useful
    if open_ports:
        for port_info in open_ports:
            port = port_info["port"]
            banner = port_info.get("banner", "")

            if port not in targets and banner:
                if "OpenSSH" in banner:
                    version = banner.split("OpenSSH_")[1].split(" ")[0] if "OpenSSH_" in banner else ""
                    targets[port] = f"OpenSSH {version}".strip()
                elif "Apache" in banner:
                    version = banner.split("Apache/")[1].split(" ")[0] if "Apache/" in banner else ""
                    targets[port] = f"Apache {version}".strip()
                elif "nginx" in banner.lower():
                    version = banner.lower().split("nginx/")[1].split(" ")[0] if "nginx/" in banner.lower() else ""
                    targets[port] = f"nginx {version}".strip()

    # Now do CVE lookups
    for port, keyword in targets.items():
        keyword = keyword.strip()
        if not keyword or keyword in searched:
            continue
        searched.add(keyword)

        info(f"Looking up CVEs for: {keyword}")
        cves = search_cves(keyword, limit=5)

        if cves:
            warning(f"Found {len(cves)} CVE(s) for {keyword}")
            for cve in cves:
                print(f"    [{cve['severity']}] {cve['id']} (Score: {cve['score']})")
                print(f"    {cve['description'][:100]}...")

                all_cve_findings.append({
                    "type": "Known CVE",
                    "detail": f"{cve['id']} affects {keyword} — {cve['description'][:150]}",
                    "severity": map_severity(cve["severity"]),
                    "recommendation": f"Review and patch {keyword}. See {cve['url']}",
                    "cve_id": cve["id"],
                    "score": cve["score"]
                })
        else:
            success(f"No CVEs found for {keyword}")

    return all_cve_findings


def map_severity(nvd_severity):
    """Map NVD severity strings to our severity levels."""
    mapping = {
        "CRITICAL": "Critical",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
        "NONE": "Low",
        "Unknown": "Low"
    }
    return mapping.get(nvd_severity.upper() if nvd_severity else "Unknown", "Medium")


if __name__ == "__main__":
    mock_services = {
        22: {"service": "ssh", "product": "OpenSSH", "version": "6.6.1"},
        80: {"service": "http", "product": "Apache", "version": "2.4.7"}
    }

    findings = lookup_service_cves(mock_services)
    print(f"\nTotal CVE findings: {len(findings)}")
    for f in findings:
        print(f"\n  [{f['severity']}] {f['type']}")
        print(f"  {f['detail'][:100]}")