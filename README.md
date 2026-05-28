# Vuln Scanner

A Python-based vulnerability scanner built from scratch. Performs network scanning, web application testing, CVE lookup, and generates a professional PDF report.

## Features

- Port scanning with service banner grabbing
- nmap service and version detection
- HTTP security header analysis
- SSL/TLS certificate checking
- SQL injection probing (GET and POST)
- XSS probing (GET and POST)
- Directory bruteforce
- CVE lookup via NVD API
- Color-coded terminal output
- PDF report generation with findings and recommendations

## Requirements

- Python 3.x
- Nmap — download from [nmap.org](https://nmap.org/download.html)

## Installation

```bash
git clone https://github.com/Frankyaya/vuln-scanner.git
cd vuln-scanner
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Basic scan:
```bash
python main.py --target scanme.nmap.org --url http://scanme.nmap.org
```

Custom port range:
```bash
python main.py --target scanme.nmap.org --url http://scanme.nmap.org --start-port 1 --end-port 500
```

Specific ports:
```bash
python main.py --target scanme.nmap.org --url http://scanme.nmap.org --ports 22,80,443,3306
```

Custom output filename:
```bash
python main.py --target scanme.nmap.org --url http://scanme.nmap.org --output my_report.pdf
```

## Project Structure
