"""
web_scan.py
Handles HTTP header analysis, SSL checks, SQLi/XSS probing, directory bruteforce.
"""
import requests
import ssl
import socket
from datetime import datetime
from urllib.parse import urljoin
from colors import success, warning, info, error, section
requests.packages.urllib3.disable_warnings()


def check_headers(url):
    info(f"Checking HTTP headers for {url}...")
    findings = []

    security_headers = {
        "Strict-Transport-Security": "Missing HSTS header — site vulnerable to SSL stripping",
        "X-Frame-Options": "Missing X-Frame-Options — site may be vulnerable to clickjacking",
        "X-Content-Type-Options": "Missing X-Content-Type-Options — MIME sniffing attacks possible",
        "Content-Security-Policy": "Missing CSP — cross-site scripting risk increased",
        "X-XSS-Protection": "Missing X-XSS-Protection header",
        "Referrer-Policy": "Missing Referrer-Policy — may leak sensitive URL data",
    }

    try:
        response = requests.get(url, verify=False, timeout=10)
        headers = response.headers

        for header, message in security_headers.items():
            if header not in headers:
                warning(message)
                findings.append({
                    "type": "Missing Security Header",
                    "detail": message,
                    "severity": "Medium"
                })
            else:
                success(f"{header} present")

        if "Server" in headers:
            server = headers["Server"]
            warning(f"Server header exposes: {server}")
            findings.append({
                "type": "Information Disclosure",
                "detail": f"Server header reveals: {server}",
                "severity": "Low"
            })

    except requests.exceptions.RequestException as e:
        error(f"Could not reach {url}: {e}")

    return findings


def check_ssl(host):
    info(f"Checking SSL/TLS for {host}...")
    findings = []

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()

                success(f"Protocol: {protocol}")
                success(f"Issuer: {dict(x[0] for x in cert['issuer'])}")

                expire_date = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                )
                days_left = (expire_date - datetime.utcnow()).days
                success(f"Certificate expires in {days_left} days")

                if days_left < 30:
                    findings.append({
                        "type": "SSL Certificate Expiring",
                        "detail": f"Certificate expires in {days_left} days",
                        "severity": "High"
                    })

                if protocol in ["TLSv1", "TLSv1.1"]:
                    findings.append({
                        "type": "Weak SSL Protocol",
                        "detail": f"Server supports outdated protocol: {protocol}",
                        "severity": "High"
                    })

    except ssl.SSLError as e:
        error(f"SSL Error: {e}")
        findings.append({
            "type": "SSL Error",
            "detail": str(e),
            "severity": "High"
        })
    except Exception as e:
        warning(f"Could not check SSL: {e}")

    return findings


def check_sqli(url):
    info("Testing for SQL injection...")
    findings = []

    get_payloads = [
        "'", "\"", "' OR '1'='1", "' OR 1=1--",
        "\" OR \"\"=\"", "' OR 'x'='x", "1' ORDER BY 1--",
        "1' ORDER BY 2--", "1' ORDER BY 3--",
        "' UNION SELECT NULL--", "' UNION SELECT NULL,NULL--",
        "admin'--", "' OR 1=1#", "\" OR 1=1#",
        "') OR ('1'='1", "1; DROP TABLE users--"
    ]

    post_payloads = [
        {"username": "admin'--", "password": "anything"},
        {"username": "' OR '1'='1", "password": "' OR '1'='1"},
        {"username": "admin", "password": "' OR '1'='1'--"},
    ]

    sql_errors = [
        "sql syntax", "mysql_fetch", "sqlite", "ora-",
        "syntax error", "unclosed quotation", "pg_query",
        "mysql_num_rows", "mysql_result", "supplied argument",
        "invalid query", "sql command", "division by zero",
        "microsoft ole db", "odbc microsoft access",
        "jdbc", "sqlserver", "warning: mysql"
    ]

    info("  Testing GET parameters...")
    for payload in get_payloads:
        try:
            test_url = f"{url}?id={payload}&user={payload}&search={payload}"
            response = requests.get(test_url, verify=False, timeout=10)
            body = response.text.lower()

            for err in sql_errors:
                if err in body:
                    warning(f"Possible SQLi (GET) with payload: {payload}")
                    findings.append({
                        "type": "SQL Injection",
                        "detail": f"SQL error triggered via GET with payload: {payload}",
                        "severity": "Critical"
                    })
                    return findings
        except:
            pass

    info("  Testing POST parameters...")
    for data in post_payloads:
        try:
            response = requests.post(url, data=data, verify=False, timeout=10)
            body = response.text.lower()

            for err in sql_errors:
                if err in body:
                    warning(f"Possible SQLi (POST) with payload: {data}")
                    findings.append({
                        "type": "SQL Injection",
                        "detail": f"SQL error triggered via POST with payload: {data}",
                        "severity": "Critical"
                    })
                    return findings
        except:
            pass

    success("No obvious SQLi detected")
    return findings


def check_xss(url):
    info("Testing for XSS...")
    findings = []

    get_payloads = [
        "<script>alert('xss')</script>",
        "<img src=x onerror=alert(1)>",
        "'><script>alert(1)</script>",
        "<svg onload=alert(1)>",
        "javascript:alert(1)",
        "<body onload=alert(1)>",
        "'\"><img src=x onerror=alert(1)>",
        "<iframe src=javascript:alert(1)>",
        "<input autofocus onfocus=alert(1)>",
        "%-3cscript%3ealert(1)%3c/script%3e",
    ]

    post_payloads = [
        {"comment": "<script>alert('xss')</script>"},
        {"message": "<img src=x onerror=alert(1)>"},
        {"search": "'><script>alert(1)</script>"},
        {"input": "<svg onload=alert(1)>"},
    ]

    info("  Testing GET parameters...")
    for payload in get_payloads:
        try:
            test_url = f"{url}?q={payload}&search={payload}&input={payload}"
            response = requests.get(test_url, verify=False, timeout=10)

            if payload in response.text:
                warning(f"Possible reflected XSS (GET) with payload: {payload[:40]}")
                findings.append({
                    "type": "Cross-Site Scripting (XSS)",
                    "detail": f"Payload reflected in GET response: {payload[:60]}",
                    "severity": "High"
                })
                return findings
        except:
            pass

    info("  Testing POST parameters...")
    for data in post_payloads:
        try:
            response = requests.post(url, data=data, verify=False, timeout=10)
            for payload in data.values():
                if payload in response.text:
                    warning(f"Possible reflected XSS (POST) with payload: {payload[:40]}")
                    findings.append({
                        "type": "Cross-Site Scripting (XSS)",
                        "detail": f"Payload reflected in POST response: {payload[:60]}",
                        "severity": "High"
                    })
                    return findings
        except:
            pass

    success("No obvious XSS detected")
    return findings


def check_directories(url):
    info("Checking common directories...")
    findings = []

    wordlist = [
        "admin", "login", "dashboard", "backup", "config",
        "phpinfo.php", ".env", "wp-admin", "api", "uploads",
        "robots.txt", "sitemap.xml", ".git", "test", "dev"
    ]

    for path in wordlist:
        try:
            test_url = urljoin(url + "/", path)
            response = requests.get(test_url, verify=False, timeout=5)

            if response.status_code in [200, 301, 302, 403]:
                warning(f"Found: {test_url} (Status: {response.status_code})")
                findings.append({
                    "type": "Exposed Directory/File",
                    "detail": f"{test_url} returned HTTP {response.status_code}",
                    "severity": "Medium" if response.status_code != 403 else "Low"
                })
        except:
            pass

    return findings


def run_web_scan(url):
    section(f"Web Scan: {url} | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    all_findings = []

    all_findings += check_headers(url)

    host = url.replace("https://", "").replace("http://", "").split("/")[0]
    all_findings += check_ssl(host)

    all_findings += check_sqli(url)
    all_findings += check_xss(url)
    all_findings += check_directories(url)

    info(f"Web scan complete. {len(all_findings)} finding(s).")
    return {"url": url, "findings": all_findings}