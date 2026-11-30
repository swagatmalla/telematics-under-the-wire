"""Accomplice "dispatch" server (dispatch.quarryline.example), served over TLS.

The driver's tablet checks in with this server twice during the theft. The
traffic is encrypted; investigators decrypt it with the TLS key log file
recovered from the seized tablet (output/sslkeys.log).

Run: uvicorn eld_hunt.fence_api:app --host 203.0.113.77 --port 443 \
        --ssl-keyfile ... --ssl-certfile ...
"""

from fastapi import Body, FastAPI

from . import config

app = FastAPI(title="QL Dispatch", docs_url=None, redoc_url=None, openapi_url=None)


@app.post("/api/v2/checkin")
def checkin(body: dict = Body(...)):
    if body.get("status") == "ready":
        return {
            "ack": True,
            "route": "I-55 S -> I-270 W -> I-44 W. Do not stop. Keep the cover running until Springfield.",
            "contact": "Gate code 4471 on arrival.",
        }
    if body.get("status") == "arrived":
        return {
            "ack": True,
            "dock": "Bay 4",
            "drop_site": "Quarry Line Logistics, 2900 Quarry Line Rd, Joplin, MO 64801",
            "buyer_ref": "QL-7741",
            "payout": "Second half released when pallets are counted.",
            "flag": config.FLAG,
        }
    return {"ack": False}
