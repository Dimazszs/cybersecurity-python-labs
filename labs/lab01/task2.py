import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def check_access(username, level, users, blocked):
    if username not in users:
        return "DENY", "User not found"
    if username in blocked:
        return "DENY", "User is blocked"

    info = users[username]
    if not info.get("active"):
        return "DENY", "Account inactive"
    if info["clearance"] >= level:
        return "ALLOW", ""
    return "DENY", "Insufficient clearance"


def run_task2():
    print(f"--- Завдання 2 ({STUDENT_NAME}, {GROUP_NAME}, вар. {VARIANT_NUMBER}) ---")

    users = {
        "blockchain_dev": {
            "role": "blockchain_developer",
            "clearance": 3,
            "department": "Blockchain",
            "active": True,
        },
        "smart_contract_auditor": {
            "role": "contract_auditor",
            "clearance": 3,
            "department": "Audit",
            "active": True,
        },
        "crypto_trader": {
            "role": "trader",
            "clearance": 2,
            "department": "Trading",
            "active": True,
        },
        "wallet_user": {
            "role": "wallet_user",
            "clearance": 1,
            "department": "Users",
            "active": True,
        },
        "mining_pool": {
            "role": "miner",
            "clearance": 1,
            "department": "Mining",
            "active": False,
        },
    }
    resources = [
        ("smart_contracts", 3),
        ("audit_reports", 3),
        ("trading_algorithms", 2),
        ("wallet_interface", 1),
        ("private_keys", 3),
        ("public_blockchain", 1),
        ("defi_protocols", 3),
        ("validator_nodes", 3),
        ("market_data", 2),
        ("community_forum", 1),
    ]
    security_levels = (
        "Public Blockchain",
        "Permissioned",
        "Private Network",
        "Institutional",
    )
    blocked_users = {"mining_pool", "flash_loan_attack", "rug_pull_scam"}

    print("Ресурси:")
    for name, lvl in resources:
        print(f" * {name} - {security_levels[lvl - 1]}")
    print()

    names_to_check = list(users.keys()) + ["guest_user"]
    for u in names_to_check:
        for res_name, res_lvl in resources:
            status, reason = check_access(u, res_lvl, users, blocked_users)
            if reason:
                print(f"user={u} resource={res_name} -> {status} ({reason})")
            else:
                print(f"user={u} resource={res_name} -> {status}")
    print()


if __name__ == "__main__":
    run_task2()
