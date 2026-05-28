"""
findings.py
Classifies scan results into findings with severity levels and recommendations.
"""
from datetime import datetime
from colors import info, success, severity_color


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


RECOMMENDATIONS = {
    "Missing Security Header": "Configure the missing HTTP security header on your web server.",
    "Information Disclosure": "Remove or obscure the Server header in your web server config.",
    "SSL Certificate Expiring": "Renew the SSL certificate before it expires to avoid service disruption.",
    "Weak SSL Protocol": "Disable TLSv1.0 and TLSv1.1. Only allow TLSv1.2 and TLSv1.3.",
    "SSL Error": "Investigate SSL configuration and ensure a valid certificate is installed.",
    "SQL Injection": "Use parameterised queries or prepared statements. Never concatenate user input into SQL.",
    "Cross-Site Scripting (XSS)": "Sanitise and encode all user input before rendering it in the browser.",
    "Exposed Directory/File": "Restrict access to sensitive files and directories via server config or .htaccess.",
    "Open Port": "Close unnecessary ports. Restrict access using a firewall.",
    "Known CVE": "Review the CVE details and apply the recommended patch or mitigation immediately.",
}


HEADER_RECOMMENDATIONS = {
    "Missing HSTS header": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to your server response headers.",
    "Missing X-Frame-Options": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking.",
    "Missing X-Content-Type-Options": "Add 'X-Content-Type-Options: nosniff' to prevent MIME sniffing.",
    "Missing CSP": "Define a Content-Security-Policy header to control allowed content sources.",
    "Missing X-XSS-Protection": "Add 'X-XSS-Protection: 1; mode=block' to enable browser XSS filtering.",
    "Missing Referrer-Policy": "Add 'Referrer-Policy: no-referrer' or 'strict-origin-when-cross-origin'.",
}


def get_recommendation(finding):
    detail = finding.get("detail", "")
    ftype = finding.get("type", "")

    for keyword, rec in HEADER_RECOMMENDATIONS.items():
        if keyword.lower() in detail.lower():
            return rec

    return RECOMMENDATIONS.get(ftype, "Review and remediate this finding based on security best practices.")


def classify_findings(network_results, web_results):
    info("Classifying findings...")
    all_findings = []

    # Process open ports
    for port_info in network_results.get("open_ports", []):
        port = port_info["port"]
        service = network_results.get("services", {}).get(port, {})
        service_name = service.get("service", "unknown")
        version = service.get("version", "")

        severity = "Low"
        if port in [21, 23, 445, 3389, 5900]:
            severity = "High"
        elif port in [22, 80, 8080, 8443]:
            severity = "Medium"

        finding = {
            "type": "Open Port",
            "detail": f"Port {port} open — service: {service_name} {version}".strip(),
            "severity": severity,
            "recommendation": "Close unnecessary ports. Restrict access using a firewall."
        }

        if port_info.get("banner"):
            finding["detail"] += f" | Banner: {port_info['banner'][:80]}"

        all_findings.append(finding)

    # Process CVE findings
    for f in network_results.get("cve_findings", []):
        all_findings.append(f)

    # Process web findings
    for f in web_results.get("findings", []):
        f["recommendation"] = get_recommendation(f)
        all_findings.append(f)

    all_findings.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 99))

    summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in all_findings:
        sev = f.get("severity", "Info")
        summary[sev] = summary.get(sev, 0) + 1

    success(f"Total findings: {len(all_findings)}")

    for sev in ["Critical", "High", "Medium", "Low"]:
        col = severity_color(sev)
        print(f"  {col}{sev}: {summary[sev]}")

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "host": network_results.get("host", ""),
        "url": web_results.get("url", ""),
        "findings": all_findings,
        "summary": summary
    }