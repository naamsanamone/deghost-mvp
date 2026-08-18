from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from routers import auth_router, sessions, alerts, reports, websocket_router
from database import init_db

app = FastAPI(title="DeGhost API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router.router, prefix="/auth", tags=["Authentication"])
app.include_router(sessions.router, prefix="/api/v1", tags=["Sessions"])
app.include_router(alerts.router, prefix="/api/v1", tags=["Scanner"])
app.include_router(reports.router, prefix="/api/v1", tags=["Reports"])
app.include_router(websocket_router.router, tags=["WebSocket"])

@app.on_event("startup")
async def startup_event():
    await init_db()

@app.get("/")
async def root():
    return {"name": "DeGhost API", "version": "1.0.0", "docs": "/docs"}

@app.get("/health")
async def health():
    return {"status": "ok"}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=9090, reload=True)
