import hashlib
import time
from utils.helpers import log

def apply_rules(word):
    """Apply all 70 rules to a single word - memory efficient generator"""
    w = word.strip()
    if not w:
        return

    # Category 1 - Case Rules (6)
    yield w
    yield w.upper()
    yield w.capitalize()
    yield w.lower()
    yield w[:-1] + w[-1].upper() if w else w
    yield w[0].lower() + w[1:].upper() if len(w) > 1 else w

    # Category 2 - Number Suffix Rules (10)
    for num in ["1", "12", "123", "1234", "12345",
                "2022", "2023", "2024", "2025", "2026"]:
        yield w + num

    # Category 3 - Symbol Rules (8)
    for sym in ["!", "@", "#", "$", "!@#", "!!", "@"]:
        yield w + sym
    yield "!" + w

    # Category 4 - Leet Speak Rules (8)
    leet_map = {
        'a': '@', 'e': '3', 'i': '1',
        'o': '0', 's': '$', 't': '7',
        'l': '1', 'g': '9'
    }
    # Basic leet
    leet1 = "".join(leet_map.get(c.lower(), c) for c in w)
    yield leet1
    yield leet1.capitalize()

    # Partial leet variations
    leet2 = w.replace('a', '@').replace('s', '$')
    leet3 = w.replace('o', '0').replace('e', '3')
    leet4 = w.replace('a', '@').replace('s', '$').replace('o', '0')
    leet5 = w.replace('i', '1').replace('l', '1')
    leet6 = w.replace('a', '@').replace('s', '$').replace('o', '0').replace('e', '3')
    yield leet2
    yield leet3
    yield leet4
    yield leet5
    yield leet6
    yield leet6.capitalize()

    # Category 5 - Reverse & Repeat Rules (5)
    yield w[::-1]
    yield w + w
    yield w[::-1] + w
    yield w[:len(w)//2] * 2
    yield w[len(w)//2:] * 2

    # Category 6 - Prefix Rules (8)
    for prefix in ["123", "1", "the", "my",
                   "iloveyou_", "admin_", "test_", "new_"]:
        yield prefix + w

    # Category 7 - Year & Date Rules (8)
    yield w + "_2024"
    yield w + "_01"
    yield w + "_2024!"
    yield "2024_" + w
    yield w + "01012024"
    yield w + "24"
    yield w + "@2024"
    yield w + "2024!"

    # Category 8 - Border Rules (6)
    yield "!" + w + "!"
    yield "123" + w + "123"
    yield "*" + w + "*"
    yield "-" + w + "-"
    yield "(" + w + ")"
    yield "[" + w + "]"

    # Category 9 - Truncation Rules (4)
    if len(w) > 4:
        yield w[:4]
    if len(w) > 6:
        yield w[:6]
    if len(w) > 4:
        yield w[-4:]
    if len(w) > 1:
        yield w[1:]

    # Category 10 - Combination Rules (7)
    yield w.capitalize() + "1!"
    yield w.upper() + "123"
    yield "P@" + w[1:] + "1" if len(w) > 1 else w
    yield w + "123!"
    yield w.capitalize() + "@2024"
    yield leet6 + "!"
    yield w.capitalize() + "@123"

def rule_based_crack(target_hash, wordlist_path,
                     algorithm="sha256"):
    """
    Stream based rule engine — applies 70 rules per word
    Memory efficient — never stores more than one word at a time
    """
    results = {
        "cracked":    False,
        "password":   None,
        "rule_used":  None,
        "attempts":   0,
        "time_taken": 0,
        "rate":       0
    }

    start_time = time.time()
    checked = 0

    try:
        with open(wordlist_path, "r", errors="ignore") as f:
            for line in f:
                base_word = line.strip()
                if not base_word:
                    continue

                # Apply all 70 rules to this word
                for variation in apply_rules(base_word):
                    checked += 1

                    # Hash the variation
                    h = hashlib.new(algorithm)
                    h.update(variation.encode("utf-8",
                                             errors="ignore"))
                    if h.hexdigest() == target_hash:
                        elapsed = time.time() - start_time
                        results["cracked"]    = True
                        results["password"]   = variation
                        results["rule_used"]  = f"derived from '{base_word}'"
                        results["attempts"]   = checked
                        results["time_taken"] = round(elapsed, 2)
                        results["rate"]       = round(
                            checked / elapsed if elapsed > 0 else 0)
                        log(f"CRACKED! '{variation}' "
                            f"(from '{base_word}') "
                            f"after {checked} attempts "
                            f"in {elapsed:.2f}s", "SUCCESS")
                        return results

                    # Progress update every 100,000 attempts
                    if checked % 100000 == 0:
                        elapsed = time.time() - start_time
                        rate = checked / elapsed if elapsed > 0 else 0
                        log(f"Tried {checked:,} variations... "
                            f"({rate:,.0f}/sec)", "INFO")

    except FileNotFoundError:
        log(f"Wordlist not found: {wordlist_path}", "ERROR")
        return results

    elapsed = time.time() - start_time
    results["time_taken"] = round(elapsed, 2)
    results["attempts"]   = checked
    results["rate"]       = round(
        checked / elapsed if elapsed > 0 else 0)

    log(f"Not cracked. Tried {checked:,} variations "
        f"in {elapsed:.2f}s", "WARN")
    return results

def run_rule_engine_menu():
    print("\n--- Rule Based Attack ---")
    target = input("Enter target hash: ").strip()
    wordlist = input(
        "Wordlist path [Enter for rockyou.txt]: ").strip()
    if not wordlist:
        wordlist = "/usr/share/wordlists/rockyou.txt"
    algo = input(
        "Algorithm [Enter for sha256]: ").strip() or "sha256"

    log(f"Starting rule based attack with 70 rules...", "INFO")
    log(f"Each word generates ~70 variations", "INFO")
    result = rule_based_crack(target, wordlist, algo)

    if result["cracked"]:
        print(f"\n  Password  : {result['password']}")
        print(f"  Rule      : {result['rule_used']}")
        print(f"  Attempts  : {result['attempts']:,}")
        print(f"  Time      : {result['time_taken']}s")
        print(f"  Speed     : {result['rate']:,}/sec")
    else:
        print(f"\n  Not found after {result['attempts']:,} attempts")
        print(f"  Time      : {result['time_taken']}s")
