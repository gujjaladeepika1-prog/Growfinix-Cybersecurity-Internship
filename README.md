# OSINT Passive Reconnaissance Tool

This project is a simple Python-based OSINT reconnaissance script for passive domain analysis.

## What it does
- Collects domain registration and DNS information
- Resolves IP addresses
- Checks public pages for visible emails and subdomains
- Uses common subdomain and certificate-transparency discovery methods
- Generates a structured report for internship or lab use

## Requirements
- Python 3.8+
- `requests`
- `python-whois`

Install dependencies:
```bash
pip install requests python-whois
```

## Usage
Run the script for a target domain:
```bash
python osint_recon.py example.com
```

Save the report to a file:
```bash
python osint_recon.py example.com --output report.txt
```

## Notes
- This tool is intended for authorized and ethical security research only.
- It performs passive reconnaissance and does not exploit or disrupt targets.
