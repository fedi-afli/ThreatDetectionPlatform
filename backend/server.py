"""
Bridges the "security_alerts" Kafka topic to the browser.

- A background thread runs a plain KafkaConsumer and pushes every alert
  into an in-memory ring buffer (so a freshly-opened tab still gets recent
  history) and onto every connected WebSocket.
- The frontend (../frontend/index.html) connects to /ws, receives the
  buffered history once, then a live "alert" message per new anomaly.

Run with:
    pip install -r requirements.txt
    uvicorn server:app --host 0.0.0.0 --port 8000
Then open http://localhost:8000
"""

import asyncio
import json
import logging
import threading
from collections import deque
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from kafka import KafkaConsumer
from kafka.errors import NoBrokersAvailable

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("anomaly-dashboard")

KAFKA_BOOTSTRAP_SERVERS = "localhost:9092"
ALERTS_TOPIC = "security_alerts"
HISTORY_SIZE = 500          # how many past alerts a newly-connected client sees
RECONNECT_DELAY_SECONDS = 5

app = FastAPI()

history: deque = deque(maxlen=HISTORY_SIZE)
clients: set[WebSocket] = set()
main_loop: Optional[asyncio.AbstractEventLoop] = None


def kafka_consumer_loop():
    """Runs forever in a background thread; retries if Kafka isn't up yet."""
    while True:
        try:
            consumer = KafkaConsumer(
                ALERTS_TOPIC,
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                auto_offset_reset="latest",
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                consumer_timeout_ms=-1,
            )
            log.info("Connected to Kafka, listening on topic '%s'", ALERTS_TOPIC)
            for message in consumer:
                alert = message.value
                history.append(alert)
                if main_loop is not None:
                    asyncio.run_coroutine_threadsafe(broadcast(alert), main_loop)
        except NoBrokersAvailable:
            log.warning(
                "Kafka not reachable at %s, retrying in %ss...",
                KAFKA_BOOTSTRAP_SERVERS,
                RECONNECT_DELAY_SECONDS,
            )
        except Exception:
            log.exception("Kafka consumer loop crashed, restarting in %ss...", RECONNECT_DELAY_SECONDS)
        import time
        time.sleep(RECONNECT_DELAY_SECONDS)


async def broadcast(alert: dict):
    dead = []
    payload = {"type": "alert", "data": alert}
    for ws in clients:
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)


@app.on_event("startup")
async def startup():
    global main_loop
    main_loop = asyncio.get_event_loop()
    thread = threading.Thread(target=kafka_consumer_loop, daemon=True)
    thread.start()


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    clients.add(websocket)
    await websocket.send_json({"type": "history", "data": list(history)})
    try:
        while True:
            # We don't expect messages from the client; this just keeps
            # the connection open and lets us detect disconnects.
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(websocket)


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")