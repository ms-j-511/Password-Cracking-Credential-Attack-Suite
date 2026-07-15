import os
import hashlib
import datetime

def banner():
    print("""
    ╔══════════════════════════════════════════╗
    ║   Password Cracking & Audit Suite v1.0  ║
    ║         [Educational Use Only]          ║
    ╚══════════════════════════════════════════╝
    """)

def log(msg, level="INFO"):
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    colors = {
        "INFO":    "\033[94m",
        "SUCCESS": "\033[92m",
        "WARN":    "\033[93m",
        "ERROR":   "\033[91m"
    }
    reset = "\033[0m"
    color = colors.get(level, "")
    print(f"{color}[{level}] {timestamp} - {msg}{reset}")

def save_to_file(filepath, lines):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w") as f:
        f.write("\n".join(lines))
    log(f"Saved {len(lines)} lines to {filepath}", "SUCCESS")

def hash_password(password, algorithm="sha256"):
    algos = {
        "md5":    hashlib.md5,
        "sha1":   hashlib.sha1,
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512,
    }
    h = algos.get(algorithm, hashlib.sha256)()
    h.update(password.encode("utf-8"))
    return h.hexdigest()

def hash_with_salt(password, salt, algorithm="sha512"):
    import hashlib
    salted = salt + password
    h = hashlib.new(algorithm)
    h.update(salted.encode("utf-8"))
    return h.hexdigest()
