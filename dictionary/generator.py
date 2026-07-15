import itertools
import string
from utils.helpers import log, save_to_file

def mutate_word(word):
    leet = {'a': '@', 'e': '3', 'i': '1', 'o': '0', 's': '$', 't': '7'}
    mutations = [
        word,
        word.capitalize(),
        word.upper(),
        word + "123",
        word + "!",
        word + "2024",
        word + "2025"
    ]
    leet_word = "".join(leet.get(c, c) for c in word.lower())
    mutations.extend([leet_word, leet_word.capitalize()])
    return list(set(mutations))

def generate_from_wordlist(input_file, output_file):
    with open(input_file, "r", errors="ignore") as f:
        base_words = [line.strip() for line in f if line.strip()]
    log(f"Loaded {len(base_words)} base words", "INFO")
    all_words = []
    for word in base_words:
        all_words.extend(mutate_word(word))
    save_to_file(output_file, list(set(all_words)))
    log(f"Generated {len(all_words)} mutated words", "SUCCESS")

def generate_patterns(charset="alpha", min_len=4, max_len=6):
    charsets = {
        "alpha":    string.ascii_lowercase,
        "alphanum": string.ascii_lowercase + string.digits,
        "full":     string.ascii_letters + string.digits + "!@#$"
    }
    chars = charsets.get(charset, string.ascii_lowercase)
    results = []
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(chars, repeat=length):
            results.append("".join(combo))
    return results

def generate_targeted(name, birth_year, keywords):
    combos = []
    for kw in [name] + keywords:
        combos.extend(mutate_word(kw))
        combos.append(f"{kw}{birth_year}")
        combos.append(f"{kw}@{birth_year}")
    return list(set(combos))

def run_generator_menu():
    print("\n[1] Mutate existing wordlist")
    print("[2] Pattern-based generation")
    print("[3] Targeted generation")
    choice = input("\nSelect strategy: ").strip()

    if choice == "1":
        src = input("Path to base wordlist: ")
        out = "output/wordlists/mutated.txt"
        generate_from_wordlist(src, out)

    elif choice == "2":
        charset = input("Charset [alpha/alphanum/full]: ")
        min_l = int(input("Min length: "))
        max_l = int(input("Max length: "))
        words = generate_patterns(charset, min_l, max_l)
        save_to_file("output/wordlists/pattern_list.txt", words)
        log(f"Generated {len(words)} pattern words", "SUCCESS")

    elif choice == "3":
        name = input("Target name: ")
        year = input("Birth year: ")
        kws = input("Keywords (comma-separated): ").split(",")
        words = generate_targeted(name, year, [k.strip() for k in kws])
        save_to_file("output/wordlists/targeted.txt", words)
        log(f"Generated {len(words)} targeted words", "SUCCESS")
