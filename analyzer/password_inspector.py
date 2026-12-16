import re
import math

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "password123", 
    "admin", "welcome", "letmein", "monkey", "dragon", "master", "football"
}

def evaluate_password(password: str) -> dict:
    """
    Evaluates password strength based on length, character sets,
    entropy, and known common dictionary words.
    """
    if not password or not isinstance(password, str):
        return {
            "score": 0,
            "strength": "Very Weak",
            "badge_color": "danger",
            "entropy_bits": 0,
            "feedback": ["Please enter a password to analyze."]
        }

    length = len(password)
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))

    feedback = []
    score = 0

    # Length checks
    if length >= 12:
        score += 30
    elif length >= 8:
        score += 15
        feedback.append("Consider increasing length to 12+ characters for robust security.")
    else:
        feedback.append("Password is too short (less than 8 characters).")

    # Character diversity
    char_types = sum([has_lower, has_upper, has_digit, has_symbol])
    if char_types >= 3:
        score += 30
    elif char_types == 2:
        score += 15
        feedback.append("Add more character variety (uppercase, lowercase, numbers, symbols).")
    else:
        feedback.append("Password lacks character diversity.")

    # Dictionary check
    if password.lower() in COMMON_PASSWORDS:
        score = 5
        feedback.insert(0, "CRITICAL: This password appears on known common password breach lists!")

    # Calculate approximate pool size for entropy
    pool_size = 0
    if has_lower: pool_size += 26
    if has_upper: pool_size += 26
    if has_digit: pool_size += 10
    if has_symbol: pool_size += 32

    entropy = length * math.log2(pool_size) if pool_size > 0 else 0

    if entropy >= 64:
        score += 40
    elif entropy >= 40:
        score += 25
    else:
        score += 10

    score = min(max(score, 0), 100)

    if score >= 80:
        strength = "Strong"
        badge_color = "success"
    elif score >= 50:
        strength = "Moderate"
        badge_color = "warning"
    else:
        strength = "Weak"
        badge_color = "danger"

    return {
        "score": score,
        "strength": strength,
        "badge_color": badge_color,
        "entropy_bits": round(entropy, 1),
        "length": length,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "feedback": feedback if feedback else ["Great job! Your password meets robust security guidelines."]
    }
