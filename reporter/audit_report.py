from fpdf import FPDF
import datetime
import os
from utils.helpers import log

class AuditReport(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 14)
        self.set_fill_color(30, 30, 30)
        self.set_text_color(255, 255, 255)
        self.cell(0, 12, "Password Security Audit Report",
                  align="C", fill=True, new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f"Page {self.page_no()} | Educational Use Only",
                  align="C")

    def section_title(self, title):
        self.set_font("Helvetica", "B", 12)
        self.set_fill_color(200, 220, 255)
        self.set_text_color(0, 0, 0)
        self.cell(0, 8, title, fill=True,
                  new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def body_text(self, text):
        self.set_font("Helvetica", size=10)
        self.set_text_color(0, 0, 0)
        self.multi_cell(0, 6, text)
        self.ln(2)

    def table_header(self, headers, widths):
        self.set_font("Helvetica", "B", 9)
        self.set_fill_color(50, 50, 50)
        self.set_text_color(255, 255, 255)
        for header, width in zip(headers, widths):
            self.cell(width, 7, header, border=1, fill=True)
        self.ln()

    def severity_row(self, data, widths, rating):
        colors = {
            "VERY WEAK": (255, 80, 80),
            "WEAK":      (255, 160, 80),
            "MODERATE":  (255, 230, 80),
            "STRONG":    (80, 200, 80)
        }
        r, g, b = colors.get(rating, (200, 200, 200))
        self.set_fill_color(r, g, b)
        self.set_text_color(0, 0, 0)
        self.set_font("Helvetica", size=9)
        for item, width in zip(data, widths):
            self.cell(width, 7, str(item), border=1, fill=True)
        self.ln()

def generate_report(hash_results, strength_results,
                    brute_results,
                    output_path="output/reports/audit_report.pdf"):
    pdf = AuditReport()
    pdf.add_page()

    # Report Info
    pdf.section_title("Report Information")
    pdf.body_text(
        f"Date       : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
        f"Scope      : Internal lab password audit\n"
        f"Tool       : Password Cracking & Audit Suite v1.0\n"
        f"Purpose    : Educational / Security Assessment\n"
        f"OS         : Kali Linux"
    )

    # Executive Summary
    pdf.section_title("Executive Summary")
    total = len(strength_results)
    weak = sum(1 for r in strength_results
               if r["rating"] in ("WEAK", "VERY WEAK"))
    cracked = sum(1 for r in brute_results if r.get("cracked"))

    pdf.body_text(
        f"Total accounts analyzed    : {total}\n"
        f"Weak/Very Weak passwords   : {weak} "
        f"({(weak/total*100):.1f}% of total)\n"
        f"Cracked via dictionary     : {cracked}\n"
        f"Recommendation             : Enforce password policy "
        f"with minimum entropy of 60 bits."
    )

    # Password Strength Table
    pdf.section_title("Password Strength Analysis")
    headers = ["Username", "Rating", "Score", "Entropy", "Length"]
    widths  = [50, 35, 25, 35, 25]
    pdf.table_header(headers, widths)

    for r in strength_results:
        pdf.severity_row(
            [r.get("user", "N/A"), r["rating"],
             f"{r['score']}/100", f"{r['entropy']} bits",
             str(r["length"])],
            widths, r["rating"]
        )

    pdf.ln(5)

    # Brute Force Results
    pdf.section_title("Brute Force Simulation Results")
    headers2 = ["Username", "Cracked", "Password Found", "Attempts", "Time"]
    widths2  = [40, 25, 45, 30, 30]
    pdf.table_header(headers2, widths2)

    for i, r in enumerate(brute_results):
        user = strength_results[i].get("user", "N/A") if i < len(
            strength_results) else "N/A"
        pdf.severity_row(
            [user,
             "YES" if r.get("cracked") else "NO",
             r.get("password") or "Not Found",
             str(r.get("attempts", 0)),
             f"{r.get('time_taken', 0)}s"],
            widths2,
            "VERY WEAK" if r.get("cracked") else "STRONG"
        )

    # Mitigation Steps
    pdf.add_page()
    pdf.section_title("Mitigation Recommendations")
    pdf.body_text(
        "1. Enforce minimum 12-character password policy.\n"
        "2. Require uppercase, lowercase, digit, and special character.\n"
        "3. Block passwords from common wordlists (rockyou top 10k).\n"
        "4. Implement account lockout after 5 failed attempts.\n"
        "5. Enable MFA for all privileged accounts.\n"
        "6. Migrate from MD5/SHA-1 to bcrypt/yescrypt for storage.\n"
        "7. Audit shadow file permissions: must be 640 root:shadow.\n"
        "8. Run quarterly password audits using this suite.\n"
        "9. Educate users on creating strong passphrases.\n"
        "10. Use a password manager for generating unique passwords."
    )

    # Hash Type Reference
    pdf.section_title("Hash Type Reference")
    pdf.body_text(
        "MD5    ($1$) : Fast, weak, easily cracked. NOT recommended.\n"
        "SHA-256($5$) : Moderate security. Better than MD5.\n"
        "SHA-512($6$) : Strong. Acceptable for legacy systems.\n"
        "yescrypt($y$): Current default on Kali/Ubuntu. Recommended.\n"
        "NTLM        : Windows hash. Vulnerable to pass-the-hash attacks."
    )

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    pdf.output(output_path)
    log(f"Audit report saved to {output_path}", "SUCCESS")
