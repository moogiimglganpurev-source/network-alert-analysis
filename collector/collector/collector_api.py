
import os
import secrets
import logging

from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel
from dotenv import load_dotenv

from devices import DEVICES
from diagnostic_tools import COMMANDS, run_diagnostic

load_dotenv()

API_TOKEN = os.environ["COLLECTOR_API_TOKEN"]

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Network Diagnostic Collector",
    version="1.0.0"
)


class DiagnosticRequest(BaseModel):
    device_name: str
    command_id: str


def authenticate(
    x_api_key: str = Header(default="")
):
    if not secrets.compare_digest(x_api_key, API_TOKEN):
        raise HTTPException(
            status_code=401,
            detail="Invalid API token"
        )


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "Network Diagnostic Collector"
    }


@app.get("/devices", dependencies=[Depends(authenticate)])
def get_devices():
    return {
        "devices": [
            {
                "name": name,
                "ip": config["host"],
                "device_type": config["device_type"]
            }
            for name, config in DEVICES.items()
        ]
    }


@app.get("/tools", dependencies=[Depends(authenticate)])
def get_tools():
    return {
        "available_tools": COMMANDS
    }


@app.post("/diagnose", dependencies=[Depends(authenticate)])
def diagnose(request: DiagnosticRequest):

    if request.device_name not in DEVICES:
        raise HTTPException(
            status_code=404,
            detail="Unknown device"
        )

    if request.command_id not in COMMANDS:
        raise HTTPException(
            status_code=400,
            detail="Command not allowed"
        )

    password = os.getenv(
        f"SSH_PASSWORD_{request.device_name}"
    )

    if not password:
        raise HTTPException(
            status_code=503,
            detail="SSH credentials not configured"
        )

    try:
        result = run_diagnostic(
            request.device_name,
            request.command_id,
            password
        )

        output = result["output"]

        return {
            "status": "success",
            "device": result["device"],
            "ip": result["ip"],
            "command": result["command"],
            "output": output[:20000],
            "truncated": len(output) > 20000
        }

    except Exception as e:
        logger.error(
            "Diagnostic failed: %s",
            type(e).__name__
        )

        raise HTTPException(
            status_code=502,
            detail="SSH diagnostic failed"
        )

