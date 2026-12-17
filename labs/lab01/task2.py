"""Завдання 2: багаторівнева система контролю доступу (варіант 7)."""

USERS = {
    "incident_commander": {
        "role": "incident_response",
        "clearance": 4,
        "department": "CSIRT",
        "active": True,
    },
    "malware_analyst": {
        "role": "malware_researcher",
        "clearance": 3,
        "department": "Research",
        "active": True,
    },
    "monitoring_tech": {
        "role": "monitoring",
        "clearance": 2,
        "department": "NOC",
        "active": True,
    },
    "customer_rep": {
        "role": "customer_service",
        "clearance": 1,
        "department": "Customer",
        "active": True,
    },
    "backup_service": {
        "role": "service_account",
        "clearance": 2,
        "department": "System",
        "active": False,
    },
}
RESOURCES = [
    ("incident_playbook", 4),
    ("malware_lab", 3),
    ("monitoring_dashboards", 2),
    ("customer_portal", 1),
    ("emergency_procedures", 4),
    ("service_desk", 1),
    ("reverse_engineering", 3),
    ("alert_systems", 2),
    ("escalation_matrix", 3),
    ("knowledge_base", 1),
]
SECURITY_LEVELS = ("Public Access", "Authorized", "Privileged", "Critical")
BLOCKED_USERS = {"backup_service", "deactivated_svc", "policy_violation"}

# Логін, якого немає в USERS: показує відмову "User not found".
UNKNOWN_USER = "unknown_user"


def check_access(username: str, resource_level: int) -> tuple[bool, str]:
    """Повернути (чи дозволено доступ, причина відмови)."""
    user = USERS.get(username)
    if user is None:
        return False, "User not found"
    if username in BLOCKED_USERS:
        return False, "User is blocked"
    if not user["active"]:
        return False, "Account inactive"
    if user["clearance"] >= resource_level:
        return True, ""
    return False, "Insufficient clearance"


def print_resources() -> None:
    """Вивести ресурси з текстовими назвами рівнів безпеки."""
    print("Ресурси системи:")
    for name, level in RESOURCES:
        print(f"  {name:<22} {SECURITY_LEVELS[level - 1]}")


def print_access(username: str, resource: str, level: int) -> bool:
    """Вивести рішення для пари користувач-ресурс і повернути його."""
    allowed, reason = check_access(username, level)
    decision = "ALLOW" if allowed else f"DENY ({reason})"
    print(f"user={username} resource={resource} -> {decision}")
    return allowed


def main() -> None:
    """Запустити завдання 2."""
    print("=== Завдання 2. Система контролю доступу ===")
    print_resources()

    print("\nПеревірка доступу:")
    allowed_count = sum(
        print_access(username, resource, level)
        for username in USERS
        for resource, level in RESOURCES
    )
    total = len(USERS) * len(RESOURCES)
    print(
        f"\nПеревірок: {total}, ALLOW: {allowed_count}, "
        f"DENY: {total - allowed_count}"
    )

    print("\nКористувач, якого немає в системі:")
    print_access(UNKNOWN_USER, *RESOURCES[0])


if __name__ == "__main__":
    main()
