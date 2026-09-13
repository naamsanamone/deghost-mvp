import json
from typing import Dict, List
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query
from jose import jwt, JWTError
from config import settings

router = APIRouter()

class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {}

    async def connect(self, session_id: str, websocket: WebSocket):
        await websocket.accept()
        if session_id not in self.active_connections:
            self.active_connections[session_id] = []
        self.active_connections[session_id].append(websocket)

    def disconnect(self, session_id: str, websocket: WebSocket):
        if session_id in self.active_connections:
            if websocket in self.active_connections[session_id]:
                self.active_connections[session_id].remove(websocket)
            if not self.active_connections[session_id]:
                del self.active_connections[session_id]

    async def broadcast(self, session_id: str, message_dict: dict):
        if session_id in self.active_connections:
            message_str = json.dumps(message_dict)
            dead = []
            for connection in self.active_connections[session_id]:
                try:
                    await connection.send_text(message_str)
                except Exception:
                    dead.append(connection)
            for d in dead:
                self.disconnect(session_id, d)

manager = ConnectionManager()

@router.websocket("/ws/session/{session_id}")
async def websocket_endpoint(websocket: WebSocket, session_id: str, token: str = Query(default=None)):
    """WebSocket endpoint with token-based authentication.
    Connect with: ws://host/ws/session/{id}?token=JWT_TOKEN
    Also accepts cookie-based auth for web dashboard.
    """
    # Try query param token first, then cookie
    auth_token = token or websocket.cookies.get("token")
    
    if not auth_token:
        await websocket.close(code=4001, reason="Authentication required")
        return
    
    try:
        payload = jwt.decode(auth_token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        # Valid token — either a user JWT (sub=email) or session JWT (session_id=...)
        # For session tokens, verify the session_id matches
        token_session = payload.get("session_id")
        if token_session and token_session != session_id:
            await websocket.close(code=4003, reason="Token does not match session")
            return
    except JWTError:
        await websocket.close(code=4001, reason="Invalid token")
        return
    
    await manager.connect(session_id, websocket)
    try:
        while True:
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(session_id, websocket)
