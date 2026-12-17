# Import library
import csv
import os
import re
import subprocess
import time
import yaml

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
INVENTORY = "inventory.yaml"

# Read configuration
with open("desired_state.yaml") as f:
    policy = yaml.safe_load(f)

with open(INVENTORY) as f:
    inventory = yaml.safe_load(f)

xyz = str(policy["npm_xyz"])
syslog_server = policy["syslog_server"]
router_policy = policy["router_policy"]
switch_policy = policy["switch_policy"]

poll_interval = policy["guardian"]["poll_interval"]
max_heal_attempts = policy["guardian"]["max_heal_attempts"]

# Read all devices from inventory
global_vars = inventory["all"]["vars"]
devices = []

for group_name in ("routers", "switches"):
    group = inventory["all"]["children"][group_name]

    for name, settings in group["hosts"].items():
        devices.append({
            "name": name,
            "role": group_name,
            "host": settings["ansible_host"],
            "username": global_vars["ansible_user"],
            "password": global_vars["ansible_password"],
            "secret": global_vars["ansible_become_password"],
        })

# Prepare CSV & Markdown report
CSV_FILE = f"monitoring_log_{xyz}.csv"
REPORT_FILE = f"incident_report_{xyz}.md"

CSV_HEADER = [
    "timestamp", "cycle", "device", "code",
    "item", "expected", "actual", "status", "action"
]

if not os.path.exists(CSV_FILE) or os.path.getsize(CSV_FILE) == 0:
    with open(CSV_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_HEADER)

if not os.path.exists(REPORT_FILE) or os.path.getsize(REPORT_FILE) == 0:
    with open(REPORT_FILE, "w") as f:
        f.write(f"# Autonomous Network Guardian Report ({xyz})\n\n")


def append_report(text):
    with open(REPORT_FILE, "a") as f:
        f.write(text + "\n")


# GS-01: Check hostname
def check_hostname(conn, dev):
    expected = f'{dev["name"]}-{xyz}'
    prompt = conn.find_prompt().strip()
    actual = re.sub(r"[#>]\s*$", "", prompt).strip()

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected,
        "actual": actual,
        "status": status
    }


# GS-02: Check syslog
def check_syslog(conn, dev):
    expected = f"logging host {syslog_server}"

    output = conn.send_command(
        "show running-config | include logging host"
    )

    actual = expected if expected in output.splitlines() else "missing"

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": actual,
        "status": status
    }


# GS-03: Check router loopback
def check_loopback(conn, dev):
    loop = router_policy["loopback"]
    name = loop["name"]
    expected_ip = loop["ip"] + "/32"
    expected_desc = loop["description"]

    brief = conn.send_command(
        f"show ip interface brief | include {name}"
    )

    config = conn.send_command(
        f"show running-config interface {name}"
    )

    if not brief.strip():
        actual = "missing"
        status = "DRIFT"
    else:
        parts = brief.split()
        ip = parts[1] if len(parts) > 1 else "unknown"
        interface_status = parts[-2] if len(parts) >= 3 else "unknown"
        protocol = parts[-1] if len(parts) >= 3 else "unknown"

        description = re.search(
            r"^\s*description\s+(.+)$",
            config,
            re.MULTILINE
        )

        actual_desc = description.group(1).strip() if description else "missing"

        actual = (
            f"IP={ip}, status={interface_status}/{protocol}, "
            f"description={actual_desc}"
        )

        ip_ok = ip == loop["ip"]
        state_ok = interface_status == "up" and protocol == "up"
        desc_ok = actual_desc == expected_desc

        status = "COMPLIANT" if ip_ok and state_ok and desc_ok else "DRIFT"

    return {
        "code": "GS-03",
        "item": name,
        "expected": f"{expected_ip}, up/up, {expected_desc}",
        "actual": actual,
        "status": status
    }


# GS-04: Check switch VLAN
def check_vlan(conn, dev):
    vlan_id = switch_policy["vlan"]["id"]
    vlan_name = switch_policy["vlan"]["name"]

    output = conn.send_command("show vlan brief")

    found = None

    for line in output.splitlines():
        match = re.match(rf"^\s*{vlan_id}\s+(\S+)", line)
        if match:
            found = match.group(1)
            break

    actual = found if found else "missing"
    status = "COMPLIANT" if actual == vlan_name else "DRIFT"

    return {
        "code": "GS-04",
        "item": f"VLAN {vlan_id}",
        "expected": vlan_name,
        "actual": actual,
        "status": status
    }


# Poll one device
def poll_device(dev):
    checks = []

    try:
        connection_data = {
            "device_type": "cisco_ios",
            "host": dev["host"],
            "username": dev["username"],
            "password": dev["password"],
            "secret": dev["secret"],
            "conn_timeout": 10,
            "auth_timeout": 10,
            "banner_timeout": 10,
        }

        with ConnectHandler(**connection_data) as conn:
            conn.enable()

            checks.append(check_hostname(conn, dev))
            checks.append(check_syslog(conn, dev))

            if dev["role"] == "routers":
                checks.append(check_loopback(conn, dev))
            else:
                checks.append(check_vlan(conn, dev))

    except Exception as error:
        print(f"[ERROR] {dev['name']}: {error}")

        if dev["role"] == "routers":
            codes = [
                ("GS-01", "hostname"),
                ("GS-02", "syslog"),
                ("GS-03", router_policy["loopback"]["name"]),
            ]
        else:
            codes = [
                ("GS-01", "hostname"),
                ("GS-02", "syslog"),
                ("GS-04", f'VLAN {switch_policy["vlan"]["id"]}'),
            ]

        checks = [
            {
                "code": code,
                "item": item,
                "expected": "reachable device",
                "actual": "SSH connection failed",
                "status": "UNREACHABLE"
            }
            for code, item in codes
        ]

    return dev["name"], checks


# Poll all devices in parallel
def poll_all():
    with ThreadPoolExecutor(max_workers=7) as pool:
        results = list(pool.map(poll_device, devices))

    return results


# Run remediation playbook on drifted devices
def run_ansible(drifted_hosts):
    limit_str = ",".join(sorted(set(drifted_hosts)))
    cmd = [
        "ansible-playbook",
        "-i", INVENTORY,
        PLAYBOOK,
        "--limit", limit_str,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    recap = proc.stdout.split("PLAY RECAP")[-1].strip() if "PLAY RECAP" in proc.stdout else proc.stderr.strip()
    return proc.returncode, recap, limit_str


# Main monitoring loop
def main():
    cycle = 0
    incident = None
    incident_count = 0
    previously_drifted = set()

    print(
        f"[GUARDIAN-{xyz}] monitoring "
        f"{', '.join(d['name'] for d in devices)} "
        f"every {poll_interval}s"
    )

    try:
        while True:
            start = time.time()
            cycle += 1

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            now_dt = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")

            print(f"\n[{timestamp}] === cycle {cycle} ===")

            results = poll_all()

            drifted_devices = []
            drifted_items = []
            any_unreachable = False
            current_drifted = set()

            for name, checks in results:
                for check in checks:
                    if check["status"] == "DRIFT":
                        drifted_devices.append(name)
                        current_drifted.add((name, check["code"]))
                        drifted_items.append((name, check))
                    elif check["status"] == "UNREACHABLE":
                        any_unreachable = True

            cycle_action_map = {}

            if drifted_devices:
                if incident is None:
                    incident_count += 1
                    incident = {
                        "id": incident_count,
                        "start_str": timestamp,
                        "start_dt": now_dt,
                        "attempts": 0,
                        "escalated": False,
                    }
                    table_lines = [
                        f"## Incident #{incident['id']} - detected {timestamp}",
                        "",
                        "| Device | Code | Item | Actual |",
                        "| --- | --- | --- | --- |",
                    ]
                    for dev_name, chk in drifted_items:
                        table_lines.append(
                            f"| {dev_name} | {chk['code']} | {chk['item']} | {chk['actual']} |"
                        )
                    append_report("\n".join(table_lines))

                if incident["attempts"] < max_heal_attempts:
                    incident["attempts"] += 1
                    rc, recap, limit_str = run_ansible(drifted_devices)
                    print(
                        f"[AUTO-HEAL] attempt {incident['attempts']}/{max_heal_attempts}: "
                        f"{PLAYBOOK} --limit {limit_str} (exit={rc})"
                    )
                    append_report(
                        f"\n### Remediation attempt {incident['attempts']}\n"
                        f"`ansible-playbook -i {INVENTORY} {PLAYBOOK} --limit {limit_str}` -> exit {rc}\n\n"
                        f"```text\n{recap}\n```"
                    )
                    for dev_name, chk in drifted_items:
                        cycle_action_map[(dev_name, chk["code"])] = "TRIGGER_ANSIBLE"
                else:
                    print("[ESCALATE] auto-heal limit reached, waiting for a human")
                    if not incident["escalated"]:
                        incident["escalated"] = True
                        append_report(
                            f"\n### Escalation ({timestamp})\n"
                            f"Still drifting after {max_heal_attempts} remediation attempts."
                        )
                    for dev_name, chk in drifted_items:
                        cycle_action_map[(dev_name, chk["code"])] = "ESCALATE_HUMAN"

            elif incident is not None and not any_unreachable:
                ttr = int((now_dt - incident["start_dt"]).total_seconds())
                attempts_used = incident["attempts"]
                inc_id = incident["id"]
                print(f"[RECOVERED] incident #{inc_id} closed, time to recover {ttr}s")
                append_report(
                    f"\n### Verified recovered ({timestamp})\n"
                    f"Time to recover: {ttr} s after {attempts_used} attempt(s).\n"
                )
                for dev_name, code in previously_drifted:
                    cycle_action_map[(dev_name, code)] = "VERIFIED_RECOVERED"
                incident = None

            rows = []

            for name, checks in results:
                for check in checks:
                    status = check["status"]
                    action = cycle_action_map.get((name, check["code"]), "NONE")

                    if status == "COMPLIANT":
                        print(f"[OK] {name} {check['code']} {check['item']}")
                    elif status == "DRIFT":
                        print(
                            f"[DRIFT] {name} {check['code']} "
                            f"{check['item']}: {check['actual']}"
                        )
                    else:
                        print(f"[UNREACHABLE] {name} {check['code']} {check['item']}")

                    rows.append([
                        timestamp,
                        cycle,
                        name,
                        check["code"],
                        check["item"],
                        check["expected"],
                        check["actual"],
                        status,
                        action
                    ])

            previously_drifted = current_drifted

            with open(CSV_FILE, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerows(rows)

            elapsed = time.time() - start
            print(f"polled {len(devices)} devices in {elapsed:.2f}s")

            remaining = max(0, poll_interval - elapsed)
            time.sleep(remaining)

    except KeyboardInterrupt:
        print("\n[GUARDIAN] Monitoring stopped by user.")
        print(f"Log saved: {CSV_FILE}")


if __name__ == "__main__":
    main()
