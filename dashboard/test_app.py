"""Tests for the dashboard API.  Run:  python -m pytest dashboard

Most tests need no qvault program. The last ones run the real program when
it is found (QVAULT_BIN, or ./qvault[.exe] at the repository root)."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app as dashboard

TOKEN = "t" * 32
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ROOT = Path(__file__).parent.parent
REAL = os.environ.get("QVAULT_BIN") or next(
    (str(p) for p in (ROOT / "qvault.exe", ROOT / "qvault") if p.is_file()), None)


def client(home: Path, **extra) -> TestClient:
    env = {"QVAULT_HOME": str(home), "QVAULT_API_TOKEN": TOKEN, **extra}
    return TestClient(dashboard.create_app(env))


def write_log(folder: Path, day: str, name: str, events: list) -> None:
    (folder / day).mkdir(parents=True, exist_ok=True)
    (folder / day / name).write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


def test_every_api_call_needs_the_token(tmp_path):
    c = client(tmp_path)
    assert c.get("/api/summary").status_code == 401
    assert c.get("/api/summary", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert c.post("/api/seal", json={"folder": "hr"}).status_code == 401
    assert c.get("/api/summary", headers=AUTH).status_code == 200


def test_short_token_is_refused_at_startup(tmp_path):
    with pytest.raises(ValueError):
        client(tmp_path, QVAULT_API_TOKEN="short")


def test_page_loads_without_a_token_and_forbids_outside_scripts(tmp_path):
    r = client(tmp_path).get("/")
    assert r.status_code == 200 and "Q-Vault" in r.text
    assert r.headers["content-security-policy"].startswith("default-src 'self'")


def test_summary_and_batches_come_from_the_chain_file(tmp_path):
    lines = [{"format": "qvault-seal/v5", "seq": i, "root": "r", "leaves": n, "sealed_at": f"2027-01-0{i + 1}T00:00:00Z",
              "mldsa87_sig": "big"} for i, n in enumerate([3, 10])]
    (tmp_path / "qvault.chain").write_text("".join(json.dumps(x) + "\n" for x in lines))
    c = client(tmp_path)
    s = c.get("/api/summary", headers=AUTH).json()
    assert (s["batches"], s["documents"], s["last_sealed"], s["log_on"]) == (2, 13, "2027-01-02T00:00:00Z", False)
    got = c.get("/api/batches", headers=AUTH).json()
    assert [b["seq"] for b in got] == [1, 0]  # newest first
    assert "mldsa87_sig" not in got[0]  # signatures are not sent to the page


def test_events_are_newest_first_filtered_and_skip_damaged_lines(tmp_path):
    log = tmp_path / "log"
    write_log(log, "2027-01-01", "090000.0-1.log", [
        {"seq": 0, "time": "2027-01-01T09:00:00Z", "user": "HR\\asha", "action": "unlock", "result": "ok", "prev": ""}])
    write_log(log, "2027-01-02", "100000.0-2.log", [
        {"seq": 0, "time": "2027-01-02T10:00:00Z", "user": "IT\\ravi", "action": "verify", "target": "deed.pdf", "result": "started", "prev": ""},
        {"seq": 1, "time": "2027-01-02T10:00:01Z", "user": "IT\\ravi", "action": "verify", "result": "fail", "prev": "x"}])
    with (log / "2027-01-02" / "100000.0-2.log").open("a") as f:
        f.write("not json\n")
    c = client(tmp_path, QVAULT_AUDIT_DIR=str(log))
    got = c.get("/api/events", headers=AUTH).json()
    assert [e["time"] for e in got] == ["2027-01-02T10:00:01Z", "2027-01-02T10:00:00Z", "2027-01-01T09:00:00Z"]
    assert "prev" not in got[0]
    assert got[0]["target"] == "deed.pdf"  # the ending line carries what the run was on
    assert len(c.get("/api/events?result=fail", headers=AUTH).json()) == 1
    assert len(c.get("/api/events?user=asha", headers=AUTH).json()) == 1
    assert len(c.get("/api/events?limit=2", headers=AUTH).json()) == 2
    assert [e["result"] for e in c.get("/api/events?hide_started=true", headers=AUTH).json()] == ["fail", "ok"]


def test_log_endpoints_say_so_when_the_log_is_off(tmp_path):
    c = client(tmp_path)
    assert c.get("/api/events", headers=AUTH).status_code == 404
    assert c.get("/api/alerts", headers=AUTH).status_code == 404


@pytest.mark.parametrize("name", ["../qvault.key", "/etc/passwd", "a/../../b", "C:\\Windows\\x", ""])
def test_file_names_cannot_leave_the_proofs_folder(tmp_path, name):
    assert client(tmp_path).get("/api/proofs", params={"name": name}, headers=AUTH).status_code in (400, 422)


def test_proofs_are_found_by_name_including_subfolders(tmp_path):
    sub = tmp_path / "qvault-proofs" / "2026"
    sub.mkdir(parents=True)
    (sub / "offer[1].pdf.0123456789abcdef.ers").write_bytes(b"x")
    (sub / "offer[1].pdf.backup.ers").write_bytes(b"x")  # not a proof name
    got = client(tmp_path).get("/api/proofs", params={"name": "2026/offer[1].pdf"}, headers=AUTH).json()
    assert got == [{"proof": "offer[1].pdf.0123456789abcdef.ers", "size": 1}]


def test_verify_refuses_oversized_uploads_and_unknown_files(tmp_path):
    (tmp_path / "qvault-proofs").mkdir()
    (tmp_path / "qvault-proofs" / "a.txt.0123456789abcdef.ers").write_bytes(b"x")
    c = client(tmp_path, QVAULT_MAX_UPLOAD_MB="1")
    assert c.put("/api/verify", params={"name": "a.txt"}, content=b"x" * (2 << 20), headers=AUTH).status_code == 413
    assert c.put("/api/verify", params={"name": "never-sealed.txt"}, content=b"x", headers=AUTH).status_code == 404


def test_secrets_reach_qvault_only_when_needed(tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd, env, **kw):
        calls.append((cmd, env))
        return subprocess.CompletedProcess(cmd, 0, "null", "")

    monkeypatch.setattr(dashboard.subprocess, "run", fake_run)
    docs = tmp_path / "docs"
    c = client(tmp_path, QVAULT_AUDIT_DIR=str(tmp_path), QVAULT_PASSPHRASE="secret", QVAULT_TSA_URL="http://tsa.test",
               QVAULT_SEAL_FOLDERS=json.dumps({"hr": str(docs)}))
    assert c.post("/api/check/register", headers=AUTH).json()["ok"] is True
    assert c.get("/api/alerts", headers=AUTH).json() == []
    assert c.post("/api/seal", json={"folder": "hr"}, headers=AUTH).status_code == 200
    (check, check_env), (alerts, alerts_env), (seal, seal_env) = calls
    assert all("QVAULT_API_TOKEN" not in e for _, e in calls)
    assert "QVAULT_PASSPHRASE" not in check_env and "QVAULT_PASSPHRASE" not in alerts_env
    assert seal_env["QVAULT_PASSPHRASE"] == "secret" and seal[-1] == str(docs)
    assert "QVAULT_AUDIT_DIR" in check_env and "QVAULT_AUDIT_DIR" not in alerts_env  # page refreshes don't fill the log


def test_seal_only_accepts_folders_from_the_allow_list(tmp_path, monkeypatch):
    monkeypatch.setattr(dashboard.subprocess, "run", lambda *a, **k: pytest.fail("qvault must not run"))
    c = client(tmp_path, QVAULT_TSA_URL="http://tsa.test", QVAULT_SEAL_FOLDERS=json.dumps({"hr": "x"}))
    assert c.post("/api/seal", json={"folder": "../etc"}, headers=AUTH).status_code == 404
    assert client(tmp_path).post("/api/seal", json={"folder": "hr"}, headers=AUTH).status_code == 404  # sealing off
    assert c.post("/api/seal", content=b"x" * (65 << 10), headers=AUTH).status_code == 413


def test_a_damaged_chain_file_is_an_error_with_the_safety_headers(tmp_path):
    (tmp_path / "qvault.chain").write_text("not json\n")
    r = client(tmp_path).get("/api/summary", headers=AUTH)
    assert r.status_code == 500 and r.headers["x-content-type-options"] == "nosniff"


def test_proofs_in_folders_with_glob_characters_are_found(tmp_path):
    sub = tmp_path / "qvault-proofs" / "[2026]"
    sub.mkdir(parents=True)
    (sub / "a.txt.0123456789abcdef.ers").write_bytes(b"x")
    c = client(tmp_path)
    assert len(c.get("/api/proofs", params={"name": "[2026]/a.txt"}, headers=AUTH).json()) == 1
    assert c.get("/api/proofs", params={"name": "*/a.txt"}, headers=AUTH).json() == []


@pytest.mark.skipif(not REAL, reason="no qvault program found")
def test_real_qvault_activity_log_round_trip(tmp_path):
    log = tmp_path / "log"
    log.mkdir()
    subprocess.run([REAL, "version"], env={**os.environ, "QVAULT_AUDIT_DIR": str(log)}, check=True, capture_output=True)
    c = client(tmp_path, QVAULT_BIN=REAL, QVAULT_AUDIT_DIR=str(log), **{k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT")})
    events = c.get("/api/events", headers=AUTH).json()
    assert events and events[-1]["action"] == "version"
    assert c.get("/api/alerts", headers=AUTH).json() == []
    checked = c.post("/api/check/log", headers=AUTH).json()
    assert checked["ok"] is True and "intact" in checked["output"]
    shutil.rmtree(log)
