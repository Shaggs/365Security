from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from app.core.config import settings
from app.core.db import Base, engine
from app.api.routes import router
from app.core.timezone import local_datetime, local_date

Base.metadata.create_all(bind=engine)
app = FastAPI(title=settings.app_name)
app.add_middleware(SessionMiddleware, secret_key=settings.app_secret, same_site="lax", https_only=settings.app_env=="production")
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.state.templates = Jinja2Templates(directory="app/templates")
app.state.templates.env.filters["local_datetime"] = local_datetime
app.state.templates.env.filters["local_date"] = local_date
app.include_router(router)
@app.get("/health")
def health(): return {"status":"ok"}
