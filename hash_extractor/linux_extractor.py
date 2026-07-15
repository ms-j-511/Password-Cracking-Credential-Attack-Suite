import subprocess
from utils.helpers import log, save_to_file

HASH_TYPES = {
    "$1$":  "MD5",
    "$2a$": "Blowfish",
    "$2b$": "Blowfish",
    "$5$":  "SHA-256",
    "$6$":  "SHA-512",
    "$y$":  "yescrypt (default Kali)",
    "!":    "LOCKED ACCOUNT",
    "*":    "NO PASSWORD",
}

def detect_hash_type(hash_str):
    for prefix, name in HASH_TYPES.items():
        if hash_str.startswith(prefix):
            return name
    return "Unknown"

def extract_linux_hashes(shadow_file="/etc/shadow"):
    results = []
    try:
        with open(shadow_file, "r") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) < 2:
                    continue
                username = parts[0]
                password_field = parts[1]

                if password_field in ("!", "*", "!!"):
                    hash_type = "NO HASH / LOCKED"
                    hash_value = password_field
                else:
                    hash_type = detect_hash_type(password_field)
                    hash_value = password_field

                results.append({
                    "user": username,
                    "hash": hash_value,
                    "type": hash_type
                })

        log(f"Extracted {len(results)} entries from shadow file", "SUCCESS")
        return results

    except PermissionError:
        log("Need root privileges. Run with: sudo python3 main.py", "ERROR")
        return []
    except FileNotFoundError:
        log(f"Shadow file not found at {shadow_file}", "ERROR")
        return []

def save_hashes(results, output_file="output/hashes/linux_hashes.txt"):
    lines = [f"{r['user']}:{r['hash']}  # [{r['type']}]" for r in results]
    save_to_file(output_file, lines)

    jtr_lines = [f"{r['user']}:{r['hash']}" for r in results]
    save_to_file(output_file.replace(".txt", "_jtr.txt"), jtr_lines)
