import os
import sys
import hashlib

sys.path.insert(0, os.path.dirname(__file__))

from brute_force.rule_engine import rule_based_crack, run_rule_engine_menu
from utils.helpers import banner, log
from dictionary.generator import run_generator_menu
from hash_extractor.linux_extractor import extract_linux_hashes, save_hashes
from brute_force.engine import crack_hash, estimate_brute_force_time
from analyzer.strength_checker import rate_password, run_analyzer_menu
from reporter.audit_report import generate_report

def main_menu():
    banner()
    print("    [1] Dictionary Generator")
    print("    [2] Extract Linux Password Hashes")
    print("    [3] Run Brute Force Simulation")
    print("    [4] Password Strength Analyzer")
    print("    [5] Generate Audit Report")
    print("    [6] Full Pipeline (Run All)")
    print("    [7] Rule Based Attack")
    print("    [0] Exit")
    print("")
    return input("    Select option: ").strip()

def option_brute_force():
    print("\n--- Brute Force Simulation ---")
    target = input("Enter target hash: ").strip()
    wordlist = input("Wordlist path [output/wordlists/mutated.txt]: ").strip()
    if not wordlist:
        wordlist = "/usr/share/wordlists/rockyou.txt"
    algo = input("Algorithm [sha256/md5/sha512]: ").strip()
    if not algo:
        algo = "sha256"
    crack_hash(target, wordlist, algo)

def option_time_estimate():
    print("\n--- Brute Force Time Estimator ---")
    charset = int(input("Charset size (26=alpha, 36=alphanum, 72=full): "))
    length = int(input("Password length: "))
    est = estimate_brute_force_time(charset, length)
    print(f"\nTotal combinations : {est['combinations']:,}")
    print(f"Time (seconds)     : {est['seconds']:,}")
    print(f"Time (minutes)     : {est['minutes']:,}")
    print(f"Time (hours)       : {est['hours']:,}")
    print(f"Time (days)        : {est['days']:,}")
    print(f"Time (years)       : {est['years']:,}")

def option_brute_force_menu():
    print("\n[1] Dictionary Attack")
    print("[2] Time Estimator")
    choice = input("\nSelect: ").strip()
    if choice == "1":
        option_brute_force()
    elif choice == "2":
        option_time_estimate()

def full_pipeline():
    log("Starting full pipeline...", "INFO")
    print("\n" + "="*50)
    print("   FULL PASSWORD AUDIT PIPELINE")
    print("="*50)

    # Step 1: Get passwords from user
    print("\nEnter passwords to audit (type 'done' when finished):")
    test_passwords = []
    i = 1
    while True:
        username = input(f"  Username {i}: ").strip()
        if username.lower() == "done":
            break
        password = input(f"  Password {i}: ").strip()
        if password.lower() == "done":
            break
        test_passwords.append({"user": username, "password": password})
        i += 1

    if not test_passwords:
        log("No passwords entered. Exiting pipeline.", "WARN")
        return

    print("\n" + "="*50)

    # Step 2: Show hashed versions
    log("Step 1: Generating hashes...", "INFO")
    print("\n--- PASSWORD HASHES ---")
    for entry in test_passwords:
        md5_hash    = hashlib.md5(entry["password"].encode()).hexdigest()
        sha256_hash = hashlib.sha256(entry["password"].encode()).hexdigest()
        sha512_hash = hashlib.sha512(entry["password"].encode()).hexdigest()
        print(f"\nUser     : {entry['user']}")
        print(f"Password : {entry['password']}")
        print(f"MD5      : {md5_hash}")
        print(f"SHA256   : {sha256_hash}")
        print(f"SHA512   : {sha512_hash[:64]}...")

    print("\n" + "="*50)

    # Step 3: Extract Linux hashes
    log("Step 2: Extracting Linux hashes...", "INFO")
    hashes = extract_linux_hashes()
    save_hashes(hashes)

    print("\n" + "="*50)

    # Step 4: Brute force simulation
    log("Step 3: Running brute force simulation...", "INFO")
    wordlist = input("\nWordlist path [press Enter for default mutated.txt]: ").strip()
    if not wordlist:
        wordlist = "output/wordlists/mutated.txt"
    algo = input("Hash algorithm [press Enter for sha256]: ").strip()
    if not algo:
        algo = "sha256"

    print("\n--- BRUTE FORCE RESULTS ---")
    brute_results = []
    for entry in test_passwords:
        print(f"\nTesting: {entry['user']}")
        h = hashlib.new(algo)
        h.update(entry["password"].encode())
        target_hash = h.hexdigest()
        result = rule_based_crack(target_hash, wordlist, algo)
        brute_results.append(result)

        if result["cracked"]:
            print(f"  Status   : CRACKED ⚠️")
            print(f"  Password : {result['password']}")
            print(f"  Attempts : {result['attempts']}")
            print(f"  Time     : {result['time_taken']}s")
            print(f"  Speed    : {result['rate']} passwords/sec")
        else:
            print(f"  Status   : NOT FOUND in wordlist ✅")
            print(f"  Attempts : {result['attempts']}")

    print("\n" + "="*50)

    # Step 5: Brute force time estimation
    log("Step 4: Estimating brute force times...", "INFO")
    print("\n--- BRUTE FORCE TIME ESTIMATES ---")
    print(f"{'Password':<25} {'Length':<8} {'Entropy':<12} {'Est. Years to Crack'}")
    print("-" * 65)
    for entry in test_passwords:
        pw = entry["password"]
        length = len(pw)
        charset = 0
        import string as st
        if any(c in st.ascii_lowercase for c in pw): charset += 26
        if any(c in st.ascii_uppercase for c in pw): charset += 26
        if any(c in st.digits for c in pw):          charset += 10
        if any(c in st.punctuation for c in pw):     charset += 32
        if charset == 0: charset = 26
        est = estimate_brute_force_time(charset, length)
        print(f"{pw:<25} {length:<8} {charset:<12} {est['years']:,.2f} years")

    print("\n" + "="*50)

    # Step 6: Strength analysis
    log("Step 5: Analyzing password strength...", "INFO")
    print("\n--- PASSWORD STRENGTH ANALYSIS ---")
    strength_results = []
    for entry in test_passwords:
        result = rate_password(entry["password"])
        result["user"] = entry["user"]
        strength_results.append(result)
        print(f"\nUser       : {entry['user']}")
        print(f"Password   : {entry['password']}")
        print(f"Score      : {result['score']}/100")
        print(f"Rating     : {result['rating']}")
        print(f"Entropy    : {result['entropy']} bits")
        print(f"Issues     : {result['patterns'] if result['patterns'] else 'None'}")
        print(f"Suggestions: {result['suggestions'] if result['suggestions'] else 'None'}")

    print("\n" + "="*50)

    # Step 7: Generate report
    log("Step 6: Generating audit report...", "INFO")
    report_name = input("\nReport name [press Enter for audit_report.pdf]: ").strip()
    if not report_name:
        report_name = "audit_report.pdf"
    if not report_name.endswith(".pdf"):
        report_name += ".pdf"

    generate_report(hashes, strength_results, brute_results,
                    f"output/reports/{report_name}")

    print("\n" + "="*50)
    log("Pipeline complete!", "SUCCESS")
    print(f"\n  Wordlists  → output/wordlists/")
    print(f"  Hashes     → output/hashes/")
    print(f"  Report     → output/reports/{report_name}")
    print("="*50 + "\n")

if __name__ == "__main__":
    while True:
        choice = main_menu()

        if choice == "1":
            run_generator_menu()

        elif choice == "2":
            log("Extracting Linux hashes...", "INFO")
            results = extract_linux_hashes()
            save_hashes(results)

        elif choice == "3":
            option_brute_force_menu()

        elif choice == "4":
            run_analyzer_menu()

        elif choice == "5":
            log("Run Full Pipeline first to collect data (option 6)", "WARN")

        elif choice == "6":
            full_pipeline()

        elif choice == "7":
            run_rule_engine_menu()

        elif choice == "0":
            log("Goodbye!", "INFO")
            break

        else:
            log("Invalid option. Please try again.", "WARN")

        print("\n" + "="*50 + "\n")
