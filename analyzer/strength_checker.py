import math
import re
import string
from utils.helpers import log

COMMON_PASSWORDS = set([
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "abc123", "monkey", "master", "dragon",
    "111111", "baseball", "iloveyou", "trustno1", "1234567890",
    "sunshine", "princess", "welcome", "shadow", "superman",
    "michael", "football", "charlie", "donald", "password1"
])

def calculate_entropy(password):
    charset_size = 0
    if any(c in string.ascii_lowercase for c in password): charset_size += 26
    if any(c in string.ascii_uppercase for c in password): charset_size += 26
    if any(c in string.digits for c in password):          charset_size += 10
    if any(c in string.punctuation for c in password):     charset_size += 32
    if charset_size == 0:
        return 0
    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)

def detect_patterns(password):
    issues = []
    if re.search(r'(.)\1{2,}', password):
        issues.append("Repeated characters detected (e.g. 'aaa')")
    if re.search(r'(012|123|234|345|456|567|678|789|890)', password):
        issues.append("Sequential numbers detected")
    if re.search(r'(abc|bcd|cde|def|efg|fgh)', password.lower()):
        issues.append("Sequential letters detected")
    if re.search(r'\b(19|20)\d{2}\b', password):
        issues.append("Year pattern detected (e.g. 1999, 2024)")
    if password.lower() in COMMON_PASSWORDS:
        issues.append("Password is in common password list!")
    if re.search(r'^[A-Z][a-z]+\d+[!@#]?$', password):
        issues.append("Predictable pattern: Capital+word+number+symbol")
    return issues

def check_complexity(password):
    checks = {
        "lowercase":  bool(re.search(r'[a-z]', password)),
        "uppercase":  bool(re.search(r'[A-Z]', password)),
        "digits":     bool(re.search(r'\d', password)),
        "special":    bool(re.search(r'[!@#$%^&*(),.?\":{}|<>]', password)),
        "length_ok":  len(password) >= 12,
        "long":       len(password) >= 16,
    }
    score = sum(checks.values())
    return checks, score

def generate_suggestions(complexity, patterns, entropy):
    tips = []
    if not complexity["uppercase"]:  tips.append("Add uppercase letters")
    if not complexity["digits"]:     tips.append("Include numbers")
    if not complexity["special"]:    tips.append("Add special characters (!@#$)")
    if not complexity["length_ok"]:  tips.append("Use at least 12 characters")
    if not complexity["long"]:       tips.append("Ideally use 16+ characters")
    if patterns:                     tips.append("Avoid predictable patterns")
    if entropy < 50:                 tips.append("Increase password complexity")
    return tips

def rate_password(password):
    entropy = calculate_entropy(password)
    patterns = detect_patterns(password)
    complexity, comp_score = check_complexity(password)

    score = 0
    score += min(entropy / 1.28, 50)
    score += comp_score * 5
    score -= len(patterns) * 10
    score = max(0, min(100, score))

    if score >= 80:   rating, level = "STRONG", "SUCCESS"
    elif score >= 60: rating, level = "MODERATE", "INFO"
    elif score >= 40: rating, level = "WEAK", "WARN"
    else:             rating, level = "VERY WEAK", "ERROR"

    log(f"'{password[:3]}***' → Score: {score:.1f}/100 [{rating}]", level)

    return {
        "password":    password,
        "length":      len(password),
        "entropy":     entropy,
        "score":       round(score, 1),
        "rating":      rating,
        "complexity":  complexity,
        "patterns":    patterns,
        "suggestions": generate_suggestions(complexity, patterns, entropy)
    }

def run_analyzer_menu():
    print("\n[1] Analyze single password")
    print("[2] Analyze multiple passwords")
    choice = input("\nSelect option: ").strip()

    if choice == "1":
        pw = input("Enter password: ")
        result = rate_password(pw)
        print(f"\nLength     : {result['length']}")
        print(f"Entropy    : {result['entropy']} bits")
        print(f"Score      : {result['score']}/100")
        print(f"Rating     : {result['rating']}")
        print(f"Issues     : {result['patterns']}")
        print(f"Suggestions: {result['suggestions']}")

    elif choice == "2":
        passwords = []
        print("Enter passwords one by one (type 'done' to finish):")
        while True:
            pw = input("Password: ")
            if pw.lower() == "done":
                break
            passwords.append(pw)
        for pw in passwords:
            rate_password(pw)
