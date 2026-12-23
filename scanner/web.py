"""Local-only web interface and JSON/CSV API. No file persistence or AWS credentials."""
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from scanner.parser import MAX_BYTES, TemplateError
from scanner.reports import as_csv
from scanner.rules import RULES
from scanner.service import scan_bytes

ROOT = Path(__file__).resolve().parent
app = FastAPI(title="CloudFormation Security Scanner", version="1.0.0")
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
views = Jinja2Templates(directory=ROOT / "templates")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"
    )
    return response


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return views.TemplateResponse(request=request, name="index.html",
                                  context={"rule_count": len(RULES)})


@app.get("/rules", response_class=HTMLResponse)
def rules_page(request: Request):
    return views.TemplateResponse(request=request, name="rules.html", context={"rules": RULES})


@app.get("/health")
def health():
    return {"status": "ok", "mode": "offline"}


@app.get("/api/rules")
def list_rules():
    return [rule.metadata() for rule in RULES]


@app.post("/api/scan")
async def scan_upload(file: UploadFile = File(...), format: str = "json"):
    if format not in ("json", "csv"):
        raise HTTPException(status_code=422, detail="format must be json or csv")
    try:
        contents = await file.read(MAX_BYTES + 1)
        result = scan_bytes(contents, file.filename or "upload")
    except TemplateError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    finally:
        await file.close()
    if format == "csv":
        return PlainTextResponse(as_csv(result), media_type="text/csv",
                                 headers={"Content-Disposition": 'attachment; filename="scan-results.csv"'})
    return JSONResponse(result)


@app.get("/api/sample/{name}")
def sample(name: str):
    if name not in {"insecure", "secure", "unresolved"}:
        raise HTTPException(status_code=404, detail="Unknown sample")
    sample_file = ROOT / "samples" / f"{name}.yaml"
    if not sample_file.exists():
        raise HTTPException(status_code=404, detail="Sample not installed")
    return PlainTextResponse(sample_file.read_text(encoding="utf-8"),
                             media_type="application/x-yaml",
                             headers={"Content-Disposition": f'attachment; filename="{name}.yaml"'})
