
from getpass import getpass
from netmiko import ConnectHandler
from paramiko.transport import Transport

# Legacy Cisco SSH KEX algorithms
legacy_kex = (
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
)

# Prefer legacy algorithms for EVE-NG Cisco
Transport._preferred_kex = legacy_kex + tuple(
    k for k in Transport._preferred_kex
    if k not in legacy_kex
)

device = {
    "device_type": "cisco_ios",
    "host": "192.168.100.100",
    "username": "admin",
    "password": getpass("Cisco SSH password: "),
    "conn_timeout": 20,
    "auth_timeout": 20,
    "banner_timeout": 20,
    "fast_cli": False,
}

try:
    print("\nConnecting to Cisco R1...")

    with ConnectHandler(**device) as ssh:
        print("SSH connected successfully!")

        output = ssh.send_command(
            "show ip interface brief",
            read_timeout=30
        )

        print("\n=== INTERFACE STATUS ===")
        print(output)

except Exception as e:
    print(f"\nSSH Error: {type(e).__name__}: {e}")
