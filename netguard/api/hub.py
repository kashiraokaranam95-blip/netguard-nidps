"""WebSocket hub: pushes events from the detector thread to every open dashboard.

The detector runs in a normal thread, FastAPI in an asyncio loop. publish() is safe to call
from any thread: it hands the message to the loop with call_soon_threadsafe, and one async
task sends it to all connected browsers.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from fastapi import WebSocket

log = logging.getLogger("netguard.ws")


class Hub:
    def __init__(self) -> None:
        self.clients: set[WebSocket] = set()
        self.loop: asyncio.AbstractEventLoop | None = None
        self.queue: asyncio.Queue | None = None
        self.sent = 0
        self.dropped = 0

    def attach(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.queue = asyncio.Queue(maxsize=10_000)

    def detach(self) -> None:
        self.loop = None
        self.clients.clear()

    def publish(self, msg: dict[str, Any]) -> None:
        loop = self.loop
        if loop is None or loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(self._put, msg)
        except RuntimeError:  # loop shutting down
            pass

    def _put(self, msg: dict[str, Any]) -> None:
        assert self.queue is not None
        try:
            self.queue.put_nowait(msg)
        except asyncio.QueueFull:
            self.dropped += 1
            if self.dropped == 1 or self.dropped % 1000 == 0:
                log.warning("websocket hub queue full; %d event(s) dropped", self.dropped)

    async def _send_one(self, ws: WebSocket, data: str) -> WebSocket | None:
        try:
            await asyncio.wait_for(ws.send_text(data), timeout=2)
            self.sent += 1
            return None
        except Exception:
            return ws

    async def run(self) -> None:
        assert self.queue is not None
        while True:
            msg = await self.queue.get()
            clients = list(self.clients)
            if not clients:
                continue
            data = json.dumps(msg, default=str)
            failed = await asyncio.gather(*(self._send_one(ws, data) for ws in clients))
            for ws in failed:
                if ws is not None:
                    self.clients.discard(ws)
