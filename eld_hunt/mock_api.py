"""Mock telematics service provider (TSP) cloud API - "TrailMark Telematics".

ELD devices POST telemetry here over plain HTTP, authenticating with a
fleet-wide API key in the X-API-Key header. Field names follow common TSP
conventions (source_vehicle_id, occurred_at, duty_status_code, ...).

Run: uvicorn eld_hunt.mock_api:app --host 198.51.100.20 --port 80
"""

import uuid
from collections import defaultdict
from datetime import datetime, timezone

from fastapi import Body, Depends, FastAPI, HTTPException, Security
from fastapi.security import APIKeyHeader

from . import config

app = FastAPI(title="TrailMark Telematics API", version="2.3.0")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

STORE = defaultdict(list)       # collection -> [records]
LATEST = {}                     # vehicle_id -> latest location record


def require_api_key(key: str | None = Security(api_key_header)):
    if key != config.FLEET_API_KEY:
        raise HTTPException(status_code=401, detail="invalid or missing API key")


def accept(collection, record):
    rid = str(uuid.uuid4())
    STORE[collection].append({"id": rid, **record})
    return {"id": rid, "status": "accepted",
            "received_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/v1/vehicle_locations", status_code=201, dependencies=[Depends(require_api_key)])
def post_location(record: dict = Body(...)):
    LATEST[record.get("source_vehicle_id")] = record
    return accept("vehicle_locations", record)


@app.post("/v1/engine_statuses", status_code=201, dependencies=[Depends(require_api_key)])
def post_engine(record: dict = Body(...)):
    return accept("engine_statuses", record)


@app.post("/v1/hos_events", status_code=201, dependencies=[Depends(require_api_key)])
def post_hos(record: dict = Body(...)):
    return accept("hos_events", record)


@app.get("/v1/vehicle_locations_latest", dependencies=[Depends(require_api_key)])
def latest(source_vehicle_id: str):
    if source_vehicle_id not in LATEST:
        raise HTTPException(status_code=404, detail="unknown vehicle")
    return {"data": [LATEST[source_vehicle_id]]}
