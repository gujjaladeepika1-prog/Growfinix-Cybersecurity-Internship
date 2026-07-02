import argparse
import re
import socket
import sys
from datetime import datetime, timezone
from typing import List, Set
from urllib.parse import urljoin, urlparse

try:
    import requests
except ImportError:  # pragma: no cover - defensive fallback
    requests = None

try:
    import whois
except ImportError:  # pragma: no cover - defensive fallback
    whois = None

EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def normalize_domain(domain: str) -> str:
    domain = domain.strip().lower()
    if domain.startswith(("http://", "https://")):
        domain = domain.split("//", 1)[1]
    domain = domain.split("/", 1)[0]
    domain = domain.strip(". ")
    return domain


def extract_emails(text: str) -> List[str]:
    return list(dict.fromkeys(EMAIL_PATTERN.findall(text)))


def extract_subdomains(text: str, domain: str) -> List[str]:
    pattern = rf"(?<![A-Za-z0-9.-])([A-Za-z0-9.-]+\.{re.escape(domain)})"
    matches = re.findall(pattern, text.lower())
    return list(dict.fromkeys(matches))


def parse_crtsh_subdomains(payload: List[dict]) -> List[str]:
    discovered: List[str] = []
    seen: Set[str] = set()
    for entry in payload:
        values = entry.get("name_value", "")
        if not values:
            continue
        for candidate in re.split(r"\s+|,", values):
            cleaned = candidate.strip().lower()
            if cleaned and cleaned != "*" and not cleaned.startswith("*.") and cleaned not in seen:
                discovered.append(cleaned)
                seen.add(cleaned)
    return discovered


def resolve_ip_addresses(domain: str) -> List[str]:
    try:
        return socket.gethostbyname_ex(domain)[2]
    except socket.gaierror:
        return []


def collect_whois_info(domain: str) -> dict:
    if whois is None:
        return {}

    try:
        data = whois.whois(domain)
        return {
            "domain_name": getattr(data, "domain_name", None),
            "registrar": getattr(data, "registrar", None),
            "creation_date": getattr(data, "creation_date", None),
            "expiration_date": getattr(data, "expiration_date", None),
        }
    except Exception:
        return {}


def fetch_url(url: str) -> tuple[int, str]:
    if requests is None:
        return 0, ""

    try:
        response = requests.get(
            url,
            timeout=5,
            headers={"User-Agent": "Mozilla/5.0"},
            allow_redirects=True,
        )
        return response.status_code, response.text
    except requests.RequestException:
        return 0, ""


def same_domain(url: str, domain: str) -> bool:
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    return host == domain or host.endswith(f".{domain}")


def discover_subdomains_from_crtsh(domain: str) -> List[str]:
    if requests is None:
        return []

    try:
        response = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=8,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if response.status_code != 200:
            return []
        payload = response.json()
        return [subdomain for subdomain in parse_crtsh_subdomains(payload) if subdomain.endswith(domain)]
    except Exception:
        return []


def discover_common_subdomains(domain: str) -> List[str]:
    candidates = [f"www.{domain}", f"mail.{domain}", f"login.{domain}", f"api.{domain}", f"admin.{domain}", f"ftp.{domain}"]
    discovered = []
    for candidate in candidates:
        try:
            socket.gethostbyname(candidate)
            discovered.append(candidate)
        except socket.gaierror:
            continue
    return discovered


def collect_surface_recon(domain: str) -> dict:
    domain = normalize_domain(domain)
    discovered_urls: Set[str] = set()
    discovered_emails: Set[str] = set()
    discovered_subdomains: Set[str] = set()

    seed_urls = [
        f"https://{domain}",
        f"http://{domain}",
        f"https://www.{domain}",
        f"http://www.{domain}",
    ]

    queue = list(seed_urls)
    max_pages = 8

    while queue and len(discovered_urls) < max_pages:
        url = queue.pop(0)
        if url in discovered_urls:
            continue
        discovered_urls.add(url)

        status_code, content = fetch_url(url)
        if status_code == 0:
            continue

        for email in extract_emails(content):
            discovered_emails.add(email)
        for email in re.findall(r"mailto:([^\s\"'>]+)", content, flags=re.I):
            discovered_emails.add(email)
        for subdomain in extract_subdomains(content, domain):
            discovered_subdomains.add(subdomain)

        if status_code == 200:
            for match in re.findall(r"href=[\"']([^\"']+)[\"']", content, flags=re.I):
                absolute = urljoin(url, match)
                if same_domain(absolute, domain) and absolute not in discovered_urls:
                    queue.append(absolute)

        if status_code in {200, 301, 302, 307, 308}:
            for candidate in [
                f"https://{domain}/robots.txt",
                f"https://{domain}/sitemap.xml",
                f"https://{domain}/.well-known/security.txt",
            ]:
                if candidate not in discovered_urls:
                    queue.append(candidate)

    for subdomain in discover_subdomains_from_crtsh(domain):
        discovered_subdomains.add(subdomain)
    for subdomain in discover_common_subdomains(domain):
        discovered_subdomains.add(subdomain)

    return {
        "domain": domain,
        "whois": collect_whois_info(domain),
        "ips": resolve_ip_addresses(domain),
        "pages": sorted(discovered_urls),
        "emails": sorted(discovered_emails),
        "subdomains": sorted(discovered_subdomains),
    }


def build_report(data: dict) -> str:
    whois_data = data["whois"]
    lines = []
    lines.append("========== OSINT PASSIVE RECON REPORT ==========")
    lines.append(f"Target: {data['domain']}")
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append("")
    lines.append("1. Domain Information")
    lines.append(f"- Domain Name: {whois_data.get('domain_name') or data['domain']}")
    lines.append(f"- Registrar: {whois_data.get('registrar') or 'Not available'}")
    lines.append(f"- Creation Date: {whois_data.get('creation_date') or 'Not available'}")
    lines.append(f"- Expiration Date: {whois_data.get('expiration_date') or 'Not available'}")
    lines.append(f"- Resolved IPs: {', '.join(data['ips']) if data['ips'] else 'Not resolved'}")
    lines.append("")
    lines.append("2. Surface Reconnaissance")
    lines.append(f"- Public pages discovered: {len(data['pages'])}")
    lines.append(f"- Emails found: {len(data['emails'])}")
    lines.append(f"- Subdomains found: {len(data['subdomains'])}")

    if data["emails"]:
        lines.append("- Email addresses: " + ", ".join(data["emails"]))
    else:
        lines.append("- Email addresses: None found")

    if data["subdomains"]:
        lines.append("- Discovered subdomains: " + ", ".join(data["subdomains"]))
    else:
        lines.append("- Discovered subdomains: None found")

    lines.append("")
    lines.append("3. Initial Threat Summary")
    lines.append("- Passive reconnaissance completed against a public-facing target.")
    lines.append("- Review discovered email addresses and subdomains for phishing, impersonation, or credential reuse risks.")
    lines.append("- For GitHub credential leakage checks, use a dedicated authorized workflow or a controlled mock target.")
    lines.append("")
    lines.append("4. Recommended Next Steps")
    lines.append("- Verify the discovered hosts and email addresses in a safe environment.")
    lines.append("- Review public code repositories and exposed documentation for leaked secrets.")
    lines.append("- Save this report and continue with deeper validation only on authorized targets.")
    lines.append("")
    lines.append("========== RECON COMPLETE ==========")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Passive OSINT and surface reconnaissance for a target domain")
    parser.add_argument("domain", nargs="?", help="Target domain to assess, for example example.com")
    parser.add_argument("--output", help="Optional file path to save the report")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    domain = args.domain or input("Enter the domain (e.g., example.com): ").strip()
    domain = normalize_domain(domain)

    if not domain:
        print("A domain is required.")
        return 1

    print("\nStarting passive reconnaissance for", domain, "...\n")
    data = collect_surface_recon(domain)
    report = build_report(data)
    print(report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report)
        print(f"Report saved to {args.output}")

    return 0


if __name__ == "__main__":
    sys.exit(main())