import re
from urllib.parse import urlparse

# Suspicious keywords often used in credential harvesting
SENSITIVE_KEYWORDS = [
    'login', 'signin', 'account', 'verify', 'banking', 'secure',
    'update', 'wallet', 'password', 'credential', 'support', 'billing', 'auth', 'signin'
]

# Common URL shorteners masking original targets
URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'is.gd', 'buff.ly', 'ow.ly', 't.co', 'cutt.ly', 'rebrand.ly'
]

# TLDs historically associated with high abuse rates or free domains
HIGH_RISK_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.buzz', '.click', '.xyz']


def analyze_url(raw_url: str) -> dict:
    """
    Performs passive heuristic analysis on a submitted URL.
    Returns a dictionary with risk score, risk level, and detected findings.
    """
    if not raw_url or not isinstance(raw_url, str) or not raw_url.strip():
        return {"error": "Please provide a valid URL."}

    raw_url = raw_url.strip()
    
    # Prepend http:// if user omitted scheme for parsing purposes
    url_to_parse = raw_url
    if not re.match(r'^[a-zA-Z]+://', url_to_parse):
        url_to_parse = 'http://' + url_to_parse

    try:
        parsed = urlparse(url_to_parse)
    except Exception:
        return {"error": "Invalid URL format."}

    hostname = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    query = parsed.query.lower()

    findings = []
    risk_score = 0  # 0 to 100

    # 1. Scheme Check
    if parsed.scheme == 'http':
        findings.append({
            "severity": "medium",
            "indicator": "Unencrypted HTTP Protocol",
            "description": "Traffic sent to this site is unencrypted and vulnerable to interception."
        })
        risk_score += 25
    elif parsed.scheme not in ['http', 'https']:
        findings.append({
            "severity": "high",
            "indicator": "Unusual Protocol",
            "description": f"URL uses non-standard web protocol: '{parsed.scheme}:'."
        })
        risk_score += 35

    # 2. IP Address in Hostname
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ip_pattern, hostname):
        findings.append({
            "severity": "high",
            "indicator": "Direct IP Address Hostname",
            "description": "Legitimate services rarely use direct IP addresses. Often indicates malicious hosting."
        })
        risk_score += 40

    # 3. Punycode / IDN Homograph Detection
    if 'xn--' in hostname:
        findings.append({
            "severity": "high",
            "indicator": "Punycode (Homograph Spoofing Risk)",
            "description": "Hostname uses internationalized domain encoding (e.g., lookalike letters to spoof legitimate brands)."
        })
        risk_score += 35

    # 4. Embedded Credentials / '@' Trick
    if '@' in raw_url:
        findings.append({
            "severity": "high",
            "indicator": "Embedded '@' Symbol",
            "description": "The '@' symbol tricks users: browsers ignore text before '@' and route to the host after it."
        })
        risk_score += 45

    # 5. URL Shorteners
    if hostname in URL_SHORTENERS:
        findings.append({
            "severity": "medium",
            "indicator": "URL Shortener Detected",
            "description": "Shortened link masks the real final destination. Expand or preview before visiting."
        })
        risk_score += 20

    # 6. Excessive Subdomains (Domain Spoofing)
    subdomain_parts = hostname.split('.')
    if len(subdomain_parts) > 4:
        findings.append({
            "severity": "medium",
            "indicator": "Excessive Subdomains",
            "description": "Attackers chain subdomains (e.g. paypal.com.evil-host.com) to deceive users on small screens."
        })
        risk_score += 20

    # 7. Sensitive Keywords in Non-standard Domain Context
    found_keywords = [kw for kw in SENSITIVE_KEYWORDS if kw in path or kw in query]
    if found_keywords and not any(trusted in hostname for trusted in ['google.com', 'microsoft.com', 'apple.com', 'github.com']):
        findings.append({
            "severity": "medium",
            "indicator": f"Targeting Keywords Found ({', '.join(found_keywords)})",
            "description": "URL includes sensitive terms often used to lure users into credential harvesting."
        })
        risk_score += 15

    # 8. High-Risk TLDs
    if any(hostname.endswith(tld) for tld in HIGH_RISK_TLDS):
        findings.append({
            "severity": "medium",
            "indicator": "Potentially High-Risk TLD",
            "description": "Domain uses a top-level extension frequently leveraged for transient spam or disposable malicious domains."
        })
        risk_score += 15

    # 9. Abnormal URL Length
    if len(raw_url) > 100:
        findings.append({
            "severity": "low",
            "indicator": "Abnormally Long URL",
            "description": "Unusually long URLs can be used to hide parameters or overflow browser display areas."
        })
        risk_score += 10

    # Determine overall status
    risk_score = min(risk_score, 100)
    if risk_score >= 50:
        status = "High Risk"
        badge_color = "danger"
    elif risk_score >= 20:
        status = "Suspicious"
        badge_color = "warning"
    else:
        status = "Low Risk / Neutral"
        badge_color = "success"

    return {
        "url": raw_url,
        "hostname": hostname,
        "scheme": parsed.scheme or "http",
        "risk_score": risk_score,
        "status": status,
        "badge_color": badge_color,
        "findings": findings
    }
