from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from app.api.routes import router as application_router
from app.auth.middleware import SecurityMiddleware
from app.audit.middleware import AuditMiddleware
from app.admin.routes import router as admin_router
from app.auth.routes import router as auth_router
from app.reports.routes import router as report_router
from app.core.config import settings
from app.core.timezone import local_date, local_datetime
import app.core.models  # register legacy mappings
import app.core.security_models  # register additive mappings

app = FastAPI(title=settings.app_name, docs_url=None, redoc_url=None)
app.add_middleware(AuditMiddleware)
app.add_middleware(SecurityMiddleware)
app.add_middleware(SessionMiddleware, secret_key=settings.app_secret, session_cookie="msa_oauth", same_site="lax", https_only=settings.app_env=="production", max_age=900)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.state.templates = Jinja2Templates(directory="app/templates")
app.state.templates.env.filters["local_datetime"] = local_datetime
app.state.templates.env.filters["local_date"] = local_date
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(report_router)
app.include_router(application_router)

@app.get("/health")
def health(): return {"status": "ok"}
