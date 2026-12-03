
from getpass import getpass
from netmiko import ConnectHandler
from devices import DEVICES

# Allowed read-only diagnostic commands
COMMANDS = {
    "interface_status": "show ip interface brief",
    "interface_detail": "show interfaces",
    "routing_table": "show ip route",
    "system_logs": "show logging",
    "device_info": "show version",
    "cpu_status": "show processes cpu",
    "memory_status": "show processes memory",
    "neighbors": "show cdp neighbors detail",
    "neighbors": "show lldp neighbors detail",
}


def run_diagnostic(device_name, command_id, password):

    if device_name not in DEVICES:
        raise ValueError("Unknown device")

    if command_id not in COMMANDS:
        raise ValueError("Command not allowed")

    device = {
        **DEVICES[device_name],
        "password": password,
        "conn_timeout": 20,
        "auth_timeout": 20,
        "banner_timeout": 20,
        "fast_cli": False,
        "ssh_strict": True,
        "system_host_keys": True,
    }

    command = COMMANDS[command_id]

    with ConnectHandler(**device) as ssh:
        output = ssh.send_command(
            command,
            read_timeout=30
        )

    return {
        "device": device_name,
        "ip": device["host"],
        "command": command,
        "output": output
    }


if __name__ == "__main__":

    print("Available devices:")
    for name in DEVICES:
        print("-", name)

    device_name = input("Select device: ").strip()

    print("\nAvailable diagnostic tools:")
    for key, command in COMMANDS.items():
        print(f"{key}: {command}")

    command_id = input("\nSelect tool: ").strip()
    password = getpass("SSH password: ")

    try:
        result = run_diagnostic(
            device_name,
            command_id,
            password
        )

        print("\n=== DIAGNOSTIC RESULT ===")
        print("Device:", result["device"])
        print("IP:", result["ip"])
        print("Command:", result["command"])
        print(result["output"])

    except Exception as e:
        print(f"Error: {type(e).__name__}: {e}")
