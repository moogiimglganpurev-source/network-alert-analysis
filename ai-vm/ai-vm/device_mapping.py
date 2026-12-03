
from collector_client import get_collector_devices

# Optional manual mapping:
# LibreNMS device_id -> Collector device name
DEVICE_MAP = {}


def resolve_device(device):

    device_id = str(device["device_id"])

    collector_devices = get_collector_devices()["devices"]

    if device_id in DEVICE_MAP:
        name = DEVICE_MAP[device_id]

        if any(d["name"] == name for d in collector_devices):
            return name

        raise ValueError("Mapped device missing from Collector")

    addresses = {
        str(device.get("ip") or "").strip(),
        str(device.get("hostname") or "").strip()
    }

    addresses.discard("")

    matches = [
        d["name"]
        for d in collector_devices
        if str(d["ip"]).strip() in addresses
    ]

    if len(matches) == 1:
        return matches[0]

    raise ValueError(
        f"Device mapping failed for LibreNMS ID {device_id}"
    )
