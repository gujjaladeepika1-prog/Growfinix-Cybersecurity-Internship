import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from osint_recon import build_report, extract_emails, extract_subdomains, parse_crtsh_subdomains


def test_extract_emails():
    text = "Contact us at admin@example.com or support@corp.example.com"
    assert extract_emails(text) == ["admin@example.com", "support@corp.example.com"]


def test_extract_subdomains():
    text = "https://mail.example.com and https://www.example.com/login"
    assert extract_subdomains(text, "example.com") == ["mail.example.com", "www.example.com"]


def test_parse_crtsh_subdomains():
    payload = [{"name_value": "www.example.com\napi.example.com"}, {"name_value": "mail.example.com"}]
    assert parse_crtsh_subdomains(payload) == ["www.example.com", "api.example.com", "mail.example.com"]


def test_build_report_contains_threat_sections():
    report = build_report({
        "domain": "example.com",
        "whois": {"domain_name": "EXAMPLE.COM", "registrar": "Example Registrar", "creation_date": "2020-01-01", "expiration_date": "2030-01-01"},
        "ips": ["93.184.216.34"],
        "pages": ["https://example.com"],
        "emails": ["admin@example.com"],
        "subdomains": ["www.example.com"],
    })
    assert "1. Domain Information" in report
    assert "2. Surface Reconnaissance" in report
    assert "3. Initial Threat Summary" in report
    assert "4. Recommended Next Steps" in report
