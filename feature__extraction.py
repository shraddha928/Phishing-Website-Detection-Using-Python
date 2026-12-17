import re
from urllib.parse import urlparse


# List of common words often found in phishing or fake login URLs
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "bank",
    "free",
    "bonus",
    "confirm",
    "signin",
    "wallet",
    "suspend",
]

# Top-level domains (TLDs) frequently abused in phishing campaigns
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".buzz", ".click"}


def extract_url_features(url: str) -> dict:
    """
    Extract numerical security features from a single URL string.
    Returns a dictionary of feature_name -> numeric value.
    """
    if not isinstance(url, str):
        url = ""

    clean_url = url.strip()

    # Add 'http://' if the user types 'example.com' without a scheme
    if clean_url and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", clean_url):
        url_with_scheme = "http://" + clean_url
    else:
        url_with_scheme = clean_url

    parsed = urlparse(url_with_scheme)
    hostname = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()
    full_lower = clean_url.lower()

    # 1. Total length of the URL (phishing URLs are often unusually long)
    url_length = len(clean_url)

    # 2. Length of the domain / hostname
    hostname_length = len(hostname)

    # 3. Count of dots '.' (many subdomains can hide the real domain)
    count_dots = clean_url.count(".")

    # 4. Count of hyphens '-' (attackers often join fake brand words with hyphens)
    count_hyphens = clean_url.count("-")

    # 5. Presence of '@' symbol (in URLs, anything before '@' can mislead users)
    has_at_symbol = 1 if "@" in clean_url else 0

    # 6. Whether the host is an IP address instead of a domain name (e.g., 192.168.1.1)
    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    has_ip_address = 1 if re.match(ip_pattern, hostname) else 0

    # 7. Whether HTTPS is used (1 = yes, 0 = no)
    uses_https = 1 if parsed.scheme.lower() == "https" else 0

    # 8. Count of suspicious keywords across the URL
    suspicious_keyword_count = sum(1 for word in SUSPICIOUS_KEYWORDS if word in full_lower)

    # 9. Count of digits in the URL
    digit_count = sum(1 for ch in clean_url if ch.isdigit())

    # 10. Count of slashes '/' (deep paths sometimes mimic real pages)
    slash_count = clean_url.count("/")

    # 11. Whether hostname ends with a commonly abused TLD
    has_suspicious_tld = 1 if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0

    # 12. Query string length (long parameters can hide redirect targets)
    query_length = len(query)

    # 13. Path depth (number of folder segments in path)
    path_depth = len([seg for seg in path.split("/") if seg])

    return {
        "url_length": url_length,
        "hostname_length": hostname_length,
        "count_dots": count_dots,
        "count_hyphens": count_hyphens,
        "has_at_symbol": has_at_symbol,
        "has_ip_address": has_ip_address,
        "uses_https": uses_https,
        "suspicious_keyword_count": suspicious_keyword_count,
        "digit_count": digit_count,
        "slash_count": slash_count,
        "has_suspicious_tld": has_suspicious_tld,
        "query_length": query_length,
        "path_depth": path_depth,
    }


def get_feature_names() -> list:
    """Return feature column names in a consistent order for training and prediction."""
    return list(extract_url_features("https://example.com").keys())


# Quick test block so you can run this file by itself to verify it works
if __name__ == "__main__":
    sample_urls = [
        "https://www.wikipedia.org/wiki/Phishing",
        "http://192.168.0.25/bank-login-verify-account.xyz/auth",
    ]
    for sample in sample_urls:
        feats = extract_url_features(sample)
        print("\nURL:", sample)
        for k, v in feats.items():
            print(f"  {k}: {v}")