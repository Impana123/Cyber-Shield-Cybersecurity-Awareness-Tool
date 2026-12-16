import re

URGENCY_KEYWORDS = [
    'immediate action', 'suspended', 'urgent', 'verify your account',
    'click here', 'act now', 'expires today', 'unauthorized access',
    'security alert', 'confirm your identity', 'limited time'
]

def analyze_email_content(email_text: str) -> dict:
    """
    Analyzes email body text for phishing indicators such as artificial urgency,
    request for sensitive actions, and suspicious call-to-actions.
    """
    if not email_text or not isinstance(email_text, str) or not email_text.strip():
        return {"error": "Please provide email text or header content to analyze."}

    text_lower = email_text.lower()
    findings = []
    risk_score = 0

    # 1. Check for urgency keywords
    found_urgency = [kw for kw in URGENCY_KEYWORDS if kw in text_lower]
    if found_urgency:
        findings.append({
            "severity": "high",
            "indicator": f"Urgency / Pressure Tactics ({', '.join(found_urgency)})",
            "description": "Phishing emails often manufacture artificial panic or urgency to bypass critical thinking."
        })
        risk_score += 40

    # 2. Check for password / credential requests
    if any(term in text_lower for term in ['password', 'credential', 'pin', 'ssn', 'social security', 'bank account']):
        findings.append({
            "severity": "high",
            "indicator": "Requests Sensitive Information",
            "description": "Legitimate institutions rarely ask for passwords, PINs, or sensitive credentials via email."
        })
        risk_score += 45

    # 3. Check for raw links or click calls
    link_count = len(re.findall(r'https?://[^\s]+', email_text))
    if link_count > 2:
        findings.append({
            "severity": "medium",
            "indicator": "Multiple External Links",
            "description": f"Contains {link_count} external links. Verify destination domains before clicking."
        })
        risk_score += 20

    risk_score = min(risk_score, 100)
    if risk_score >= 50:
        status = "High Phishing Risk"
        badge_color = "danger"
    elif risk_score >= 20:
        status = "Suspicious Message"
        badge_color = "warning"
    else:
        status = "Low Risk / Normal"
        badge_color = "success"

    return {
        "risk_score": risk_score,
        "status": status,
        "badge_color": badge_color,
        "findings": findings
    }
