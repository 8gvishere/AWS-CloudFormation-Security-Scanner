from pathlib import Path
from fastapi.testclient import TestClient
from scanner.web import app
from scanner.parser import MAX_BYTES

ROOT = Path(__file__).resolve().parents[1]
client = TestClient(app)


def test_index_and_rules():
    response = client.get("/")
    assert response.status_code == 200
    assert "CloudFormation security analysis" in response.text
    assert len(client.get("/api/rules").json()) == 12
    assert "Security rule catalogue" in client.get("/rules").text
    assert client.get("/health").json()["mode"] == "offline"


def test_upload_scan_csv_and_json():
    data = (ROOT / "samples" / "insecure.yaml").read_bytes()
    response = client.post("/api/scan", files={"file":("example.yaml", data)})
    assert response.status_code == 200
    assert response.json()["summary"]["FAIL"] >= 10
    response = client.post("/api/scan?format=csv", files={"file":("example.yaml", data)})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "NET-01" in response.text


def test_upload_rejects_oversize_and_bad_tags():
    oversized = client.post("/api/scan", files={"file":("bad.yaml", b"x" * (MAX_BYTES + 1))})
    assert oversized.status_code == 400
    invalid = client.post("/api/scan", files={"file":("bad.yaml",b"Resources:\n  X: !Invalid blah")})
    assert invalid.status_code == 400
    assert client.post("/api/scan", files={"file":("bad.txt",b"Hi")}).status_code == 400


def test_headers():
    result = client.get("/")
    assert result.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in result.headers["content-security-policy"]
