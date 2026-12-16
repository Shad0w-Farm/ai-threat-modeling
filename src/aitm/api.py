"""HTTP API and web UI."""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections import OrderedDict
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import yaml
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field, ValidationError

from aitm import __version__
from aitm.auth import Authenticator, AuthSettings, Principal
from aitm.describe import describe_to_model
from aitm.engine import RULES, build_report, run_rules
from aitm.export import to_markdown, to_sarif
from aitm.llm import LLMError, LLMSettings, assist, build_provider
from aitm.logging_setup import request_id_var, setup_logging
from aitm.metrics import ANALYSES, LATENCY, LLM_ENABLED, OPEN_CRITICAL, RATE_LIMITED, REQUESTS, THREATS_FOUND
from aitm.models import SystemModel, ThreatReport
from aitm.store import Store, StoreError

log = logging.getLogger("aitm")
audit = logging.getLogger("aitm.audit")

STATIC_DIR = Path(str(resources.files("aitm") / "web" / "static"))
EXAMPLES_DIR = Path(str(resources.files("aitm") / "examples"))
FRAMEWORKS = {"STRIDE", "OWASP-LLM", "LINDDUN"}


class Settings:
    def __init__(self) -> None:
        env = os.environ
        self.auth = AuthSettings.from_env(env)
        self.db_path = env.get("AITM_DB_PATH", "")
        self.retention_days = int(env.get("AITM_RETENTION_DAYS", "0"))
        self.rate_per_min = int(env.get("AITM_RATE_LIMIT_PER_MIN", "60"))
        self.max_body = int(env.get("AITM_MAX_BODY_BYTES", str(1024 * 1024)))
        self.trust_proxy = env.get("AITM_TRUST_PROXY", "0") == "1"
        self.llm = LLMSettings.from_env()


class RateLimiter:
    """Token bucket per client, bounded memory."""

    def __init__(self, per_min: int, max_clients: int = 10000) -> None:
        self.rate = per_min / 60.0
        self.capacity = float(per_min)
        self.max_clients = max_clients
        self._b: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        if self.capacity <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            tokens, last = self._b.pop(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            ok = tokens >= 1
            self._b[key] = (tokens - 1 if ok else tokens, now)
            while len(self._b) > self.max_clients:
                self._b.popitem(last=False)
            return ok


class AnalyzeRequest(BaseModel):
    model: dict[str, Any] | None = Field(None, description="system model as JSON")
    model_yaml: str | None = Field(None, max_length=500_000, description="system model as YAML text")
    use_llm: bool = False
    frameworks: list[Literal["STRIDE", "OWASP-LLM", "LINDDUN"]] | None = None


class SaveRequest(AnalyzeRequest):
    name: str | None = Field(None, max_length=200, description="label for the saved analysis (defaults to model name)")


class DescribeRequest(BaseModel):
    text: str = Field(..., min_length=10, max_length=20000)
    name: str | None = Field(None, max_length=200)
    use_llm: bool = False


def parse_model(req: AnalyzeRequest) -> SystemModel:
    if (req.model is None) == (req.model_yaml is None):
        raise HTTPException(422, "send exactly one of 'model' or 'model_yaml'")
    try:
        raw = req.model if req.model is not None else yaml.safe_load(req.model_yaml or "")
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise HTTPException(422, f"invalid YAML{where}") from exc
    if not isinstance(raw, dict):
        raise HTTPException(422, "model must be a mapping with name, components and data_flows")
    try:
        return SystemModel.model_validate(raw)
    except ValidationError as exc:
        errors = [{"loc": ".".join(str(x) for x in e["loc"]), "msg": e["msg"]} for e in exc.errors()[:20]]
        raise HTTPException(422, {"message": "model is not valid", "errors": errors}) from exc


def create_app(settings: Settings | None = None) -> FastAPI:
    setup_logging()
    settings = settings or Settings()
    provider = build_provider(settings.llm)
    auth = Authenticator(settings.auth)
    store = Store(settings.db_path, settings.retention_days) if settings.db_path else None
    if not settings.auth.enabled:
        log.warning("no authentication configured: every caller has full access (set AITM_API_KEYS for shared use)")
    LLM_ENABLED.set(1 if provider else 0)
    limiter = RateLimiter(settings.rate_per_min)

    app = FastAPI(title="AI Threat Modeling", version=__version__, docs_url="/docs", redoc_url=None)
    app.state.settings = settings
    app.state.provider = provider
    app.state.store = store

    @app.middleware("http")
    async def frame(request: Request, call_next):  # noqa: ANN001
        rid = request.headers.get("x-request-id", "")
        rid = rid if rid.isalnum() and len(rid) <= 64 else uuid.uuid4().hex
        request_id_var.set(rid)
        start = time.perf_counter()
        route = request.url.path
        client = request.client.host if request.client else "-"
        if settings.trust_proxy and request.headers.get("x-forwarded-for"):
            client = request.headers["x-forwarded-for"].split(",")[0].strip()[:64]
        try:
            length = int(request.headers.get("content-length") or 0)
        except ValueError:
            length = settings.max_body + 1
        if length > settings.max_body:
            response: Response = JSONResponse({"detail": "request body too large"}, status_code=413)
        elif route.startswith("/api/") and not limiter.allow(client):
            RATE_LIMITED.inc()
            response = JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "10"})
        else:
            try:
                response = await call_next(request)
            except Exception:  # pragma: no cover - last-resort guard, details only in logs
                log.exception("unhandled error")
                response = JSONResponse({"detail": "internal error", "request_id": rid}, status_code=500)
        dur = time.perf_counter() - start
        tmpl = request.scope.get("route")
        label = getattr(tmpl, "path", "unmatched")
        if label == "unmatched" and route.startswith("/static/"):
            label = "/static"
        REQUESTS.labels(request.method, label, str(response.status_code)).inc()
        LATENCY.labels(label).observe(dur)
        response.headers["X-Request-ID"] = rid
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if not route.startswith("/docs") and route != "/openapi.json":
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            )
        if route not in {"/healthz", "/readyz", "/metrics"}:
            log.info(
                "request",
                extra={
                    "method": request.method,
                    "path": route,
                    "status": response.status_code,
                    "duration_ms": round(dur * 1000, 1),
                    "client": client,
                    "user": getattr(request.state, "principal", None) and request.state.principal.name,
                },
            )
        return response

    def require(role: str):  # noqa: ANN202
        def dep(request: Request) -> Principal:
            who = auth.identify(request.headers)
            if who is None:
                raise HTTPException(401, "missing or invalid credentials", headers={"WWW-Authenticate": "ApiKey"})
            request.state.principal = who
            if not who.can(role):
                audit.warning(
                    "denied", extra={"user": who.name, "role": who.role, "needs": role, "path": request.url.path}
                )
                raise HTTPException(403, f"this needs the '{role}' role; you have '{who.role}'")
            return who

        return dep

    def need_store() -> Store:
        if store is None:
            raise HTTPException(404, "saving analyses is not enabled on this server (set AITM_DB_PATH)")
        return store

    def llm_or_error(wanted: bool):  # noqa: ANN202
        if not wanted:
            return None
        if provider is None:
            raise HTTPException(400, "no LLM is configured on this server (AITM_LLM_PROVIDER=none)")
        return provider

    # ------------------------------------------------------------------ ops endpoints
    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> Response:
        # the engine is in-process; ready once rules are loaded and the database (if any) answers
        if store is not None and not store.ping():
            return JSONResponse({"status": "not ready", "reason": "database"}, status_code=503)
        return JSONResponse(
            {
                "status": "ready",
                "rules": len(RULES),
                "llm": provider.model if provider else None,
                "storage": store is not None,
            }
        )

    @app.get("/metrics", include_in_schema=False)
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ------------------------------------------------------------------ API
    viewer = [Depends(require("viewer"))]
    analyst = [Depends(require("analyst"))]

    @app.get("/api/v1/info")
    def info(who: Principal = Depends(require("viewer"))) -> dict:  # noqa: B008
        return {
            "version": __version__,
            "rules": len(RULES),
            "frameworks": sorted(FRAMEWORKS),
            "llm": {"enabled": provider is not None, "model": provider.model if provider else None},
            "auth_required": settings.auth.enabled,
            "storage": store is not None,
            "user": {"name": who.name, "role": who.role, "method": who.method},
        }

    @app.get("/api/v1/rules", dependencies=viewer)
    def rules() -> list[dict]:
        return [
            {
                "id": r.id,
                "title": r.title,
                "framework": r.framework,
                "category": r.category,
                "applies_to": r.applies_to,
                "types": sorted(t.value for t in r.types) if r.types else None,
                "controls": list(r.controls),
                "references": list(r.references),
            }
            for r in RULES
        ]

    @app.get("/api/v1/examples", dependencies=viewer)
    def examples() -> list[dict]:
        out = []
        for p in sorted(EXAMPLES_DIR.glob("*.yaml")):
            text = p.read_text(encoding="utf-8")
            out.append({"id": p.stem, "name": (yaml.safe_load(text) or {}).get("name", p.stem), "yaml": text})
        return out

    @app.post("/api/v1/analyze", dependencies=analyst)
    def analyze_ep(req: AnalyzeRequest) -> ThreatReport:
        model = parse_model(req)
        llm = llm_or_error(req.use_llm)
        threats = run_rules(model, set(req.frameworks) if req.frameworks else None)
        notes: list[str] = []
        if llm is not None:
            try:
                extra, notes = assist.enrich(llm, model, threats)
                threats += extra
            except LLMError as exc:
                notes = [f"LLM enrichment skipped: {exc}"]
        report = build_report(model, threats, llm_model=llm.model if llm else None, llm_notes=notes)
        ANALYSES.labels(llm=str(llm is not None).lower()).inc()
        THREATS_FOUND.observe(report.summary.total)
        OPEN_CRITICAL.inc(report.summary.by_severity.get("critical", 0))
        log.info(
            "analysis", extra={"threats": report.summary.total, "open": report.summary.open, "llm": llm is not None}
        )
        return report

    @app.post("/api/v1/report", dependencies=analyst, response_model=None)
    def report_ep(req: AnalyzeRequest, format: Literal["markdown", "sarif", "json"] = "markdown") -> Response:
        return render(analyze_ep(req), format)

    def render(report: ThreatReport, format: str) -> Response:
        if format == "markdown":
            return PlainTextResponse(to_markdown(report), media_type="text/markdown; charset=utf-8")
        if format == "sarif":
            return JSONResponse(to_sarif(report))
        return JSONResponse(report.model_dump(mode="json"))

    # ------------------------------------------------------------------ saved analyses (optional)
    @app.post("/api/v1/analyses", status_code=201)
    def save_ep(req: SaveRequest, who: Principal = Depends(require("analyst"))) -> dict:  # noqa: B008
        db = need_store()
        model = parse_model(req)
        report = analyze_ep(req)
        try:
            rec = db.save(req.name or model.name, model.model_dump(mode="json", exclude_none=True), report, who.name)
        except StoreError as exc:  # pragma: no cover - disk errors
            log.error("save failed: %s", exc)
            raise HTTPException(503, "could not save the analysis") from exc
        audit.info("analysis.saved", extra={"user": who.name, "id": rec["id"], "label": rec["name"]})
        return {**rec, "report": report.model_dump(mode="json")}

    @app.get("/api/v1/analyses", dependencies=viewer)
    def list_ep(limit: int = 50, offset: int = 0, q: str = "") -> dict:
        db = need_store()
        return {"items": db.list(limit, offset, q[:100]), "total": db.count()}

    @app.get("/api/v1/analyses/{rid}", dependencies=viewer)
    def get_ep(rid: str) -> dict:
        rec = need_store().get(rid) if rid.isalnum() else None
        if rec is None:
            raise HTTPException(404, "no such analysis")
        return rec

    @app.get("/api/v1/analyses/{rid}/report", dependencies=viewer, response_model=None)
    def get_report_ep(rid: str, format: Literal["markdown", "sarif", "json"] = "markdown") -> Response:
        report = need_store().report(rid) if rid.isalnum() else None
        if report is None:
            raise HTTPException(404, "no such analysis")
        return render(report, format)

    @app.delete("/api/v1/analyses/{rid}", status_code=204, response_model=None)
    def delete_ep(rid: str, who: Principal = Depends(require("admin"))) -> Response:  # noqa: B008
        if not (rid.isalnum() and need_store().delete(rid)):
            raise HTTPException(404, "no such analysis")
        audit.info("analysis.deleted", extra={"user": who.name, "id": rid})
        return Response(status_code=204)

    @app.post("/api/v1/describe", dependencies=analyst)
    def describe_ep(req: DescribeRequest) -> dict:
        llm = llm_or_error(req.use_llm)
        source = "heuristic"
        if llm is not None:
            try:
                model = assist.describe(llm, req.text)
                source = f"llm:{llm.model}"
            except LLMError as exc:
                log.warning("llm describe failed, using heuristic: %s", exc)
                model = describe_to_model(req.text, req.name)
                source = "heuristic (LLM failed)"
        else:
            model = describe_to_model(req.text, req.name)
        if req.name:
            model.name = req.name
        data = model.model_dump(mode="json", exclude_none=True)
        return {"source": source, "model": data, "yaml": yaml.safe_dump(data, sort_keys=False)}

    # ------------------------------------------------------------------ UI
    @app.get("/", include_in_schema=False)
    def index() -> HTMLResponse:
        return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.exception_handler(HTTPException)
    async def http_exc(_: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body)
    return app


class BodyLimitMiddleware:
    """Rejects request bodies over max_bytes even when sent chunked (no Content-Length)."""

    def __init__(self, app, max_bytes: int) -> None:  # noqa: ANN001
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):  # noqa: ANN001, ANN204
        if scope["type"] != "http" or scope.get("method") in {"GET", "HEAD", "OPTIONS"}:
            return await self.app(scope, receive, send)
        body = b""
        while True:
            msg = await receive()
            if msg["type"] != "http.request":
                return None  # client went away
            body += msg.get("body", b"")
            if len(body) > self.max_bytes:
                resp = JSONResponse({"detail": "request body too large"}, status_code=413)
                return await resp(scope, receive, send)
            if not msg.get("more_body", False):
                break
        replayed = False

        async def replay():  # noqa: ANN202
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        return await self.app(scope, replay, send)
