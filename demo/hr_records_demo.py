"""Q-Vault HR records demo: the employee-file story, start to finish.

  1. HR's folder of employee documents (all fictional).
  2. qvault scan finds the sensitive ones on this machine (AI document types
     plus exact Aadhaar/PAN/bank rules) and locks them for HR only.
  3. qvault seal makes a quantum-safe proof for every document.
  4. Years later, a dispute: someone edits the offer letter. The proof
     catches it; the untouched letter still verifies.
  5. HR opens a locked payslip; anyone without HR's key cannot.

Run from the repo root with the .venv Python and a built qvault:
  python demo/hr_records_demo.py            (add --pause to present it step by step)
"""

import argparse
import sys
from datetime import datetime
from pathlib import Path

import forged_deed_demo
from forged_deed_demo import deed_pdf, expect, find_qvault, qvault, step

AADHAAR = "4987 1234 5679"  # fictional, with a valid checksum so the rules find it

DOCS = {
    "offer_letter_ravi.pdf": [
        "Acme Infotech Pvt Ltd - DEMO DOCUMENT, ALL NAMES FICTIONAL",
        "Offer of employment",
        "Dear Ravi Kumar,",
        "We are pleased to offer you the position of Senior Analyst.",
        "Your annual CTC will be Rs 18,00,000. Date of joining: 1 April 2026.",
        "Please sign and return a copy of this offer letter to accept.",
    ],
    "payslip_ravi_mar2026.pdf": [
        "Acme Infotech Pvt Ltd",
        "Salary slip for the month of March 2026",
        "Employee name: Ravi Kumar   Employee ID: AC10234",
        "Earnings: Basic 75,000  HRA 30,000  Special allowance 20,000",
        "Deductions: Provident fund 9,000  Professional tax 200  TDS 14,100",
        "Net pay 1,01,700   Bank account 50100234567812",
    ],
    "kyc_ravi.txt": [
        "Employee KYC form",
        "Name: Ravi Kumar",
        f"Aadhaar number: {AADHAAR}",
        "PAN: ABCPK1234F",
        "Bank: HDFC Bank, IFSC HDFC0001234",
    ],
    "medical_ravi.txt": [
        "Pre-employment medical examination report",
        "Patient: Ravi Kumar, age 29",
        "Blood pressure 120/80. Diagnosis: fit for duty. No chronic illness.",
        "Examined by Dr. Meera Nair, City Care Hospital",
    ],
    "diwali_holiday_notice.txt": [
        "Notice to all employees",
        "The office will remain closed on account of Diwali.",
        "All employees are requested to plan their work accordingly.",
        "Regards, Admin team",
    ],
}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--qvault", help="path to the qvault binary (default: the one in the repo root)")
    ap.add_argument("--tsa", default="http://timestamp.digicert.com", help="RFC 3161 timestamp service")
    ap.add_argument("--tsa-roots", default="", help="folder of timestamp root certificates (default: system store)")
    ap.add_argument("--out", help="output folder (default: a new qvault-hr-demo-<time> folder)")
    ap.add_argument("--pause", action="store_true", help="wait for Enter before each step (live demos, recordings)")
    args = ap.parse_args()
    if args.pause:
        plain = forged_deed_demo.step
        globals()["step"] = lambda title: (input("\n   [Enter] "), plain(title))
    bin_ = find_qvault(args.qvault)
    out = Path(args.out or "qvault-hr-demo-" + datetime.now().strftime("%Y%m%d-%H%M%S")).resolve()
    out.mkdir(parents=True)
    tsa_roots = ["-tsa-roots", str(Path(args.tsa_roots).resolve())] if args.tsa_roots else []
    hr = out / "hr-files"
    for d in ["hr-files", "hr-key", "seal-key", "outsider-key"]:
        (out / d).mkdir()
    for name, lines in DOCS.items():
        path = hr / name
        if name.endswith(".pdf"):
            path.write_bytes(deed_pdf(lines))
        else:
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    step("1. HR's employee folder (fictional people)")
    for name in DOCS:
        print("   " + name)

    step("2. HR makes its Lock key, then scans the folder on this machine")
    code, msg = qvault(bin_, out, "lock-keygen", "-dir", "hr-key")
    expect(code == 0, "lock-keygen: " + msg)
    code, msg = qvault(bin_, out, "scan", "-lock-to", str(Path("hr-key", "lock.pub")), "-out", "locked", "hr-files")
    print(msg)
    expect(code == 0, "scan failed")
    for name in ["offer_letter_ravi.pdf", "payslip_ravi_mar2026.pdf", "kyc_ravi.txt", "medical_ravi.txt"]:
        expect(any((out / "locked").glob(name + "*")), name + " was not locked")
    expect(not any((out / "locked").glob("diwali*")), "the holiday notice should not be locked")
    print("\n   Aadhaar, PAN and bank numbers are shown masked; nothing left this machine.")

    step("3. Seal every document: a quantum-safe proof of what it said, and when")
    code, msg = qvault(bin_, out, "keygen", "-dir", "seal-key")
    expect(code == 0, "keygen: " + msg)
    code, msg = qvault(bin_, out, "seal", "-key", str(Path("seal-key", "qvault.key")), "-no-pdf-check",
                       "-tsa", args.tsa, *tsa_roots, "-out", "proofs", "hr-files")
    print(msg)
    expect(code == 0, "seal failed")

    step("4. Years later: a dispute. Someone edits the offer letter's salary")
    letter = hr / "offer_letter_ravi.pdf"
    proof = next((out / "proofs").glob("offer_letter_ravi.pdf.*.ers"))
    edited = out / "dispute" / "offer_letter_ravi.pdf"
    edited.parent.mkdir()
    edited.write_bytes(deed_pdf([l.replace("18,00,000", "28,00,000") for l in DOCS["offer_letter_ravi.pdf"]]))
    verify = ["verify", "-pub", str(Path("seal-key", "qvault.pub")), "-chain", str(Path("seal-key", "qvault.chain")),
              *tsa_roots]
    code, msg = qvault(bin_, out, *verify, str(edited), str(proof))
    print("   Edited letter (CTC Rs 28,00,000):\n   " + msg.splitlines()[0])
    expect(code != 0 and "INVALID" in msg, "the edited letter must fail")
    code, msg = qvault(bin_, out, *verify, str(letter), str(proof))
    print("   Original letter (CTC Rs 18,00,000):\n   " + msg.splitlines()[0])
    expect(code == 0 and msg.startswith("VALID"), "the original letter must verify")

    step("5. HR opens a locked payslip; nobody else can")
    code, msg = qvault(bin_, out, "lock-keygen", "-dir", "outsider-key")
    expect(code == 0, "outsider lock-keygen: " + msg)
    code, msg = qvault(bin_, out, "unlock", "-key", str(Path("outsider-key", "lock.key")), "-out", "outsider", "locked")
    print("   Someone with a different key:\n   " + (msg.splitlines() or [""])[-1])
    expect(code != 0, "an outsider must not open the files")
    code, msg = qvault(bin_, out, "unlock", "-key", str(Path("hr-key", "lock.key")), "-out", "opened", "locked")
    print("   HR, with its key:\n   " + msg.splitlines()[-1])
    expect(code == 0 and (out / "opened" / "payslip_ravi_mar2026.pdf").read_bytes()
           == (hr / "payslip_ravi_mar2026.pdf").read_bytes(), "HR must get the exact payslip back")

    step("Done")
    print(f"   Everything is in {out}")
    print("   Proofs verify offline with qvault verify or the browser verifier; no Q-Vault account needed.")


if __name__ == "__main__":
    sys.exit(main())
