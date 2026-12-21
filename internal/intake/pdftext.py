"""Q-Vault scan helper: extract the text of PDFs locally with pypdf.

Reads {"files": [paths]} as JSON on stdin and writes
{path: {"text": ...} or {"error": ...}} as JSON on stdout. Nothing is sent
anywhere. Only the first pages and characters are read: enough to tell
what a document is.
"""

import json
import sys

MAX_PAGES = 20
MAX_CHARS = 200_000


def text_of(path):
    from pypdf import PdfReader

    reader = PdfReader(path)
    if reader.is_encrypted:
        raise ValueError("password-protected PDF")
    parts, size = [], 0
    for page in reader.pages[:MAX_PAGES]:
        t = page.extract_text() or ""
        parts.append(t)
        size += len(t)
        if size >= MAX_CHARS:
            break
    return "\n".join(parts)[:MAX_CHARS]


def main():
    req = json.load(sys.stdin)
    out = {}
    for path in req["files"]:
        try:
            out[path] = {"text": text_of(path)}
        except ImportError:
            raise  # pypdf missing: the whole run fails, reported once by qvault
        except Exception as e:  # one bad PDF must not stop the others
            out[path] = {"error": str(e)[:200] or type(e).__name__}
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
