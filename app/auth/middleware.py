import hmac
from dataclasses import dataclass
from urllib.parse import parse_qs
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.middleware.base import BaseHTTPMiddleware
from app.auth.service import SESSION_COOKIE, load_session
from app.core.config import settings
from app.core.db import SessionLocal

PUBLIC = ("/login", "/health", "/static/")
PASSWORD_CHANGE_ALLOWED = {"/change-password", "/logout"}
GRAPH_WRITE_MARKERS = (
    "/apply",
    "/rollback",
    "/australia-baseline/stage",
    "/australia-baseline/enforce",
    "/australia-baseline/disable",
    "/security-ops/exchange/",
    "/harden-now",
)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass(frozen=True)
class Principal:
    id: int
    email: str
    display_name: str
    role: str
    must_change_password: bool


def client_ip(request):
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if forwarded:
            return forwarded[:64]
    return request.client.host[:64] if request.client else None


class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path

        if any(path == p or (p.endswith("/") and path.startswith(p)) for p in PUBLIC):
            return await call_next(request)

        db = SessionLocal()
        try:
            session = load_session(db, request.cookies.get(SESSION_COOKIE))
            if not session:
                db.rollback()
                if request.method in SAFE_METHODS:
                    return RedirectResponse("/login", 303)
                return JSONResponse({"detail": "Authentication required"}, 401)

            request.state.user = Principal(
                session.user.id,
                session.user.email,
                session.user.display_name,
                session.user.role,
                bool(session.user.must_change_password),
            )
            request.state.app_session_id = session.id
            request.state.csrf_token = session.csrf_secret
            request.state.client_ip = client_ip(request)

            if session.user.must_change_password and path not in PASSWORD_CHANGE_ALLOWED:
                db.commit()
                if request.method in SAFE_METHODS:
                    return RedirectResponse("/change-password", 303)
                return JSONResponse(
                    {"detail": "Password change required before continuing"},
                    403,
                )

            if request.method not in SAFE_METHODS:
                supplied = request.headers.get("x-csrf-token")
                if not supplied:
                    body = await request.body()
                    request._body = body
                    supplied = (parse_qs(body.decode(errors="ignore")).get("csrf_token") or [None])[0]

                if not supplied or not hmac.compare_digest(supplied, session.csrf_secret):
                    db.rollback()
                    return JSONResponse({"detail": "CSRF validation failed"}, 403)

                if session.user.role == "READ_ONLY":
                    db.rollback()
                    return JSONResponse({"detail": "Read-only role cannot perform this operation"}, 403)

                if any(marker in path for marker in GRAPH_WRITE_MARKERS):
                    if session.user.role not in {"ADMIN", "TECHNICIAN"}:
                        db.rollback()
                        return JSONResponse({"detail": "Insufficient role"}, 403)
                    if not settings.graph_writes_enabled:
                        db.rollback()
                        return JSONResponse(
                            {"detail": "Microsoft Graph writes are disabled during stabilization"},
                            503,
                        )

            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
        )
        return response
