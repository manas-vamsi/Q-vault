"""Q-Vault PDF signature checker (embedded in the qvault binary).

Reads {"files": [...], "trust": [...]} as JSON on stdin and writes
{path: {"tool", "checked_at", "signatures": [...], "error"}} as JSON on stdout.
Never fetches anything from the network: results depend only on the file and
the given trust roots.
"""

import json
import sys
from datetime import datetime, timezone
from importlib.metadata import version

from pyhanko.keys import load_certs_from_pemder
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko_certvalidator import ValidationContext

TOOL = "pyHanko " + version("pyHanko")


def name(value: object) -> str | None:
    return getattr(value, "name", None) if value is not None else None


def check_signature(sig: EmbeddedPdfSignature, vc: ValidationContext) -> dict:
    out = {"field": sig.field_name}
    try:
        st = validate_pdf_signature(sig, vc)
    except Exception as e:  # a broken signature is evidence, not a crash
        out.update(intact=False, valid=False, trusted=False, error=str(e))
        return out
    out.update(
        signer=st.signing_cert.subject.human_friendly if st.signing_cert else "",
        signing_time=st.signer_reported_dt.isoformat() if st.signer_reported_dt else "",
        intact=bool(st.intact),
        valid=bool(st.valid),
        trusted=bool(st.trusted),
        revoked=bool(st.revoked),
        trust_problem=name(getattr(st, "trust_problem_indic", None)) or "",
        coverage=name(st.coverage) or "",
        modification=name(st.modification_level) or "",
        digest=st.md_algorithm or "",
        summary=st.summary(),
    )
    return out


def check_file(path: str, vc: ValidationContext) -> dict:
    res = {"tool": TOOL, "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    try:
        with open(path, "rb") as f:
            reader = PdfFileReader(f, strict=False)
            res["signatures"] = [check_signature(s, vc) for s in reader.embedded_signatures]
    except Exception as e:
        res["signatures"] = []
        res["error"] = "cannot read PDF: " + str(e)
    return res


def main() -> None:
    req = json.load(sys.stdin)
    roots = [c for p in req.get("trust", []) for c in load_certs_from_pemder([p])]
    vc = ValidationContext(trust_roots=roots, allow_fetching=False)
    json.dump({p: check_file(p, vc) for p in req["files"]}, sys.stdout)


if __name__ == "__main__":
    main()
