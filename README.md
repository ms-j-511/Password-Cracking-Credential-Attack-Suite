# Password Cracking & Credential Attack Suite
## ⚠️ For Educational & Authorized Testing Only

## Project Overview
A comprehensive password security audit suite built in Python
that demonstrates real-world password attack techniques and
security analysis in an ethical lab environment.

## Project Structure

## Installation
```bash
# Clone or create project directory
mkdir -p ~/password_suite
cd ~/password_suite

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install passlib colorama tabulate fpdf2 zxcvbn

# Install system tools
sudo apt install john hashcat libssl-dev -y
```

## Usage
```bash
# Activate virtual environment
source ~/password_suite/venv/bin/activate
cd ~/password_suite

# Run the suite (requires root for hash extraction)
sudo /home/kali/password_suite/venv/bin/python3 main.py
```

## Menu Options

## Modules

### 1. Dictionary Generator
- Mutation based generation
- Pattern based generation  
- Targeted generation using personal info

### 2. Hash Extractor
- Linux: reads /etc/shadow, detects MD5/SHA256/SHA512/yescrypt
- Windows: exports SAM hive, extracts NTLM hashes

### 3. Brute Force Engine
- Dictionary attack
- Rule based attack with 70 rules
- Time estimation calculator

### 4. Password Strength Analyzer
- Entropy calculation
- Complexity checking
- Pattern detection
- Score 0-100 with rating

### 5. Audit Report Generator
- Color coded PDF report
- Executive summary
- Mitigation recommendations
- Hash type reference

## Technologies Used
- Python 3.13
- hashlib, passlib, fpdf2
- John the Ripper, Hashcat
- Kali Linux

## Legal Disclaimer
This tool is strictly for educational purposes and authorized
security testing only. Never use against systems you don't
own or have explicit written permission to test.
Unauthorized use is illegal and unethical.

## Author
Password Cracking & Credential Attack Suite v1.0
Educational Project - Kali Linux
