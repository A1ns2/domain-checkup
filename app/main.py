"""The web pages. The checks themselves are in app/checks."""

import os
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.domains import InvalidDomain, normalise_domain
from app.explain import NO_PROBLEMS, ExplanationUnavailable, explain
from app.limits import RateLimiter, ReportCache
from app.network import DomainNotFound, LookupFailed
from app.report import check_domain

HERE = Path(__file__).parent
ALLOWED_HOSTS = os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

app = FastAPI(title="Domain Checkup", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")

reports = ReportCache()
check_limit = RateLimiter(limit=10, seconds=60)
explain_limit = RateLimiter(limit=5, seconds=60)
check_slots = threading.BoundedSemaphore(4)
explain_slot = threading.BoundedSemaphore(1)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def visitor(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def home_page(request: Request, *, error: str = "", typed: str = "", status: int = 200) -> HTMLResponse:
    return templates.TemplateResponse(request, "home.html", {"error": error, "typed": typed[:253]}, status_code=status)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def home(request: Request) -> HTMLResponse:
    return home_page(request)


@app.get("/report", response_class=HTMLResponse)
def report_page(request: Request, domain: str = "") -> HTMLResponse:
    try:
        name = normalise_domain(domain)
    except InvalidDomain as error:
        return home_page(request, error=str(error), typed=domain, status=400)

    report = reports.get(name)
    if report is None:
        if not check_limit.allow(visitor(request)):
            return home_page(request, error="You started many checks. Wait a minute and try again.", typed=domain, status=429)
        if not check_slots.acquire(timeout=20):
            return home_page(request, error="Many checks are running. Try again in a moment.", typed=domain, status=503)
        try:
            report = check_domain(name)
        except DomainNotFound:
            return home_page(request, error=f"{name} does not exist. Check the spelling.", typed=domain, status=404)
        except LookupFailed:
            return home_page(request, error=f"The DNS lookup for {name} failed. Try again later.", typed=domain, status=502)
        finally:
            check_slots.release()
        reports.put(report)
    return templates.TemplateResponse(request, "report.html", {"report": report})


@app.post("/explanation")
def explanation(request: Request, domain: str) -> dict[str, str | bool]:
    """Called by the report page, so that the report does not have to wait for the model."""
    report = reports.get(domain)
    if report is None:
        raise HTTPException(404, "Run the check again first.")
    if report.score is not None and not report.fixes:
        return {"summary": NO_PROBLEMS, "by_ai": False}
    if not report.fixes:
        raise HTTPException(503, "There is nothing to summarise.")
    if not explain_limit.allow(visitor(request)):
        raise HTTPException(429, "Wait a minute and try again.")
    if not explain_slot.acquire(timeout=60):
        raise HTTPException(503, "The model is busy.")
    try:
        return {"summary": explain(report), "by_ai": True}
    except ExplanationUnavailable:
        raise HTTPException(503, "The model is not available.") from None
    finally:
        explain_slot.release()
