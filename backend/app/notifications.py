"""In-process async WebSocket & SSE pub-sub notification hub scoped per organization."""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket


class NotificationHub:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, org_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections[org_id].add(websocket)

    def disconnect(self, org_id: str, websocket: WebSocket) -> None:
        conns = self._connections.get(org_id)
        if conns and websocket in conns:
            conns.remove(websocket)
            if not conns:
                self._connections.pop(org_id, None)

    async def broadcast(self, org_id: str, event_type: str, data: dict[str, Any]) -> None:
        conns = list(self._connections.get(org_id, ()))
        if not conns:
            return
        message = json.dumps(
            {
                "type": event_type,
                "organization_id": org_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data": data,
            },
            default=str,
        )
        dead: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(org_id, ws)

    def publish_sync(self, org_id: str, event_type: str, data: dict[str, Any]) -> None:
        """Best-effort broadcast from synchronous SQLAlchemy/worker code."""
        if self._loop and self._loop.is_running():
            try:
                asyncio.run_coroutine_threadsafe(self.broadcast(org_id, event_type, data), self._loop)
            except RuntimeError:
                pass


hub = NotificationHub()
