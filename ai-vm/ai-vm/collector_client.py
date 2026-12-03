
import os
import json
import httpx

from dotenv import load_dotenv

load_dotenv()

COLLECTOR_URL = os.environ["COLLECTOR_URL"].rstrip("/")
COLLECTOR_TOKEN = os.environ["COLLECTOR_API_TOKEN"]

HEADERS = {
    "X-API-Key": COLLECTOR_TOKEN,
    "Accept": "application/json"
}


def get_collector_devices():

    response = httpx.get(
        f"{COLLECTOR_URL}/devices",
        headers=HEADERS,
        timeout=15
    )

    response.raise_for_status()

    return response.json()


def get_diagnostic_tools():

    response = httpx.get(
        f"{COLLECTOR_URL}/tools",
        headers=HEADERS,
        timeout=15
    )

    response.raise_for_status()

    return response.json()


def run_ssh_diagnostic(device_name, command_id):

    response = httpx.post(
        f"{COLLECTOR_URL}/diagnose",
        headers=HEADERS,
        json={
            "device_name": device_name,
            "command_id": command_id
        },
        timeout=120
    )

    response.raise_for_status()

    return response.json()


if __name__ == "__main__":

    try:
        print("\n=== COLLECTOR DEVICES ===")
        print(get_collector_devices())

        print("\n=== DIAGNOSTIC TOOLS ===")
        print(get_diagnostic_tools())

        print("\n=== SSH DIAGNOSTIC ===")

        result = run_ssh_diagnostic(
            "R1",
            "interface_status"
        )

        print(json.dumps(
            result,
            indent=2,
            ensure_ascii=False
        ))

    except Exception as e:
        print(f"Error: {type(e).__name__}: {e}")
