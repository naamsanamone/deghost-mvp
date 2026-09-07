from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
import uvicorn

from routers import auth_router, sessions, alerts, reports, websocket_router
from routers.web import router as web_router
from database import init_db

app = FastAPI(title="DeGhost API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

# API routers
app.include_router(auth_router.router, prefix="/auth", tags=["Authentication"])
app.include_router(sessions.router, prefix="/api/v1", tags=["Sessions"])
app.include_router(alerts.router, prefix="/api/v1", tags=["Scanner"])
app.include_router(reports.router, prefix="/api/v1", tags=["Reports"])
app.include_router(websocket_router.router, tags=["WebSocket"])

# Web dashboard router
app.include_router(web_router, tags=["Web Dashboard"])

@app.on_event("startup")
async def startup_event():
    await init_db()

@app.get("/")
async def root():
    return RedirectResponse("/web/overview")

@app.get("/health")
async def health():
    return {"status": "ok"}

if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 9090))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
