import hashlib
import time
from utils.helpers import log

def crack_hash(target_hash, wordlist_path, algorithm="sha256",
               max_attempts=None):
    results = {
        "cracked": False,
        "password": None,
        "attempts": 0,
        "time_taken": 0,
        "rate": 0
    }

    start_time = time.time()

    try:
        with open(wordlist_path, "r", errors="ignore") as f:
            for i, line in enumerate(f):
                if max_attempts and i >= max_attempts:
                    break

                candidate = line.strip()
                if not candidate:
                    continue

                h = hashlib.new(algorithm)
                h.update(candidate.encode("utf-8"))
                candidate_hash = h.hexdigest()

                results["attempts"] += 1

                if candidate_hash == target_hash:
                    results["cracked"] = True
                    results["password"] = candidate
                    break

                if i % 10000 == 0 and i > 0:
                    elapsed = time.time() - start_time
                    rate = i / elapsed if elapsed > 0 else 0
                    log(f"Tried {i} passwords... ({rate:.0f}/sec)", "INFO")

    except FileNotFoundError:
        log(f"Wordlist not found: {wordlist_path}", "ERROR")
        return results

    elapsed = time.time() - start_time
    results["time_taken"] = round(elapsed, 2)
    results["rate"] = round(results["attempts"] / elapsed if elapsed > 0 else 0)

    if results["cracked"]:
        log(f"CRACKED! Password: {results['password']} "
            f"(after {results['attempts']} attempts in {elapsed:.2f}s)",
            "SUCCESS")
    else:
        log(f"Not found in wordlist. Tried {results['attempts']} "
            f"in {elapsed:.2f}s", "WARN")

    return results

def estimate_brute_force_time(charset_size, password_length,
                               attempts_per_second=1000000):
    total_combinations = charset_size ** password_length
    seconds = total_combinations / attempts_per_second

    return {
        "combinations": total_combinations,
        "seconds":      round(seconds, 2),
        "minutes":      round(seconds / 60, 2),
        "hours":        round(seconds / 3600, 2),
        "days":         round(seconds / 86400, 2),
        "years":        round(seconds / (86400 * 365), 2)
    }

def run_brute_force_menu():
    print("\n[1] Dictionary Attack")
    print("[2] Estimate Brute Force Time")
    choice = input("\nSelect option: ").strip()

    if choice == "1":
        target = input("Enter target hash: ").strip()
        wordlist = input("Wordlist path: ").strip()
        algo = input("Algorithm [sha256/md5/sha512]: ").strip() or "sha256"
        crack_hash(target, wordlist, algo)

    elif choice == "2":
        charset = int(input("Charset size (26=alpha, 36=alphanum, 72=full): "))
        length = int(input("Password length: "))
        speed = int(input("Attempts per second [default 1000000]: ") or 1000000)
        est = estimate_brute_force_time(charset, length, speed)
        print(f"\nTotal combinations : {est['combinations']:,}")
        print(f"Time (seconds)     : {est['seconds']:,}")
        print(f"Time (minutes)     : {est['minutes']:,}")
        print(f"Time (hours)       : {est['hours']:,}")
        print(f"Time (days)        : {est['days']:,}")
        print(f"Time (years)       : {est['years']:,}")
