
import os
import json
import httpx

from urllib.parse import quote
from dotenv import load_dotenv

load_dotenv()

LIBRENMS_URL = os.environ["LIBRENMS_URL"].rstrip("/")
LIBRENMS_TOKEN = os.environ["LIBRENMS_TOKEN"]

HEADERS = {
    "X-Auth-Token": LIBRENMS_TOKEN,
    "Accept": "application/json"
}


def api_get(endpoint, params=None):

    response = httpx.get(
        f"{LIBRENMS_URL}/api/v0/{endpoint}",
        headers=HEADERS,
        params=params,
        timeout=20
    )

    response.raise_for_status()

    data = response.json()

    if data.get("status") == "error":
        raise RuntimeError("LibreNMS API returned an error")

    return data


def get_devices():
    return api_get("devices").get("devices", [])


def get_device(device_id):
    return api_get(
        f"devices/{int(device_id)}"
    ).get("devices", [])


def get_active_alerts():
    return api_get(
        "alerts",
        params={"state": 1}
    ).get("alerts", [])


def get_device_ports(hostname):

    hostname = quote(str(hostname), safe="")

    return api_get(
        f"devices/{hostname}/ports",
        params={
            "columns": (
                "port_id,ifName,ifDescr,ifAlias,"
                "ifAdminStatus,ifOperStatus"
            )
        }
    ).get("ports", [])


if __name__ == "__main__":

    try:
        devices = get_devices()

        print("\n=== LIBRENMS DEVICES ===")
        print("Total devices:", len(devices))

        for device in devices:
            print("------------------------")
            print("ID:", device.get("device_id"))
            print("Hostname:", device.get("hostname"))
            print("IP:", device.get("ip"))
            print("OS:", device.get("os"))
            print("Status:", device.get("status"))

        alerts = get_active_alerts()

        print("\n=== ACTIVE ALERTS ===")
        print("Total alerts:", len(alerts))

        print(json.dumps(
            alerts,
            indent=2,
            ensure_ascii=False
        ))

    except Exception as e:
        print(f"Error: {type(e).__name__}: {e}")

