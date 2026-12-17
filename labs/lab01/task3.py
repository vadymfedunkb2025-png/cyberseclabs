"""Завдання 3: хешування, CSV-база та JSON-журнал (варіант 7)."""

import csv
import functools
import hashlib
import hmac
import json
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path

from shared.student import VARIANT_NUMBER

HASH_ALGORITHM = "sha384"
MIN_PASSWORD_LENGTH = 15
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(5)
MASK = "***"

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_FILE = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

# Навчальні облікові записи, створені лише для цієї роботи.
users_to_register = (
    ("incident_commander", "Csirt-Leader#2026"),
    ("malware_analyst", "Sandbox!Reverse7"),
    ("monitoring_tech", "Noc_Dashboard$24x7"),
    ("customer_rep", "Portal&Support2026"),
    ("soc_analyst", "Triage%Alerts-L1ne"),
    ("forensic_expert", "Evidence+Chain#01"),
    ("threat_hunter", "Hunt1ng=Hypothesis"),
    ("network_admin", "Switch@Router-Vlan9"),
    ("pentester", "Scope*First?Th3nGo"),
    ("auditor", "Trust,But~Verify42"),
)

users_db: list[tuple[str, str]] = []


class ValidationError(Exception):
    """Пароль не відповідає вимозі до мінімальної довжини."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повернути шістнадцятковий SHA-384 від рядка пароль + сіль."""
    if not password or not salt:
        raise ValueError("пароль і сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"пароль коротший за {MIN_PASSWORD_LENGTH} символів"
        )
    data = (password + salt).encode("utf-8")
    return hashlib.new(HASH_ALGORITHM, data).hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Повернути кортеж (логін, хеш пароля з персональною сіллю)."""
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list: Iterable[tuple[str, str]]) -> None:
    """Записати користувачів у users.csv у форматі логін,хеш."""
    rows = [create_user(name, password) for name, password in users_list]
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with USERS_FILE.open("w", encoding="utf-8", newline="") as file:
        csv.writer(file).writerows(rows)


def read_users() -> list[tuple[str, str]]:
    """Зчитати базу користувачів із users.csv."""
    with USERS_FILE.open(encoding="utf-8", newline="") as file:
        return [(name, digest) for name, digest in csv.reader(file)]


def print_users(users: list[tuple[str, str]]) -> None:
    """Вивести базу таблицею; довгі хеші скорочено для зручності."""
    print(f"{'№':>2} | {'Логін':<18} | Хеш {HASH_ALGORITHM}")
    print("-" * 70)
    for number, (name, digest) in enumerate(users, start=1):
        print(f"{number:>2} | {name:<18} | {digest[:32]}...{digest[-8:]}")


def append_log(entry: dict) -> None:
    """Додати запис до масиву подій у log.json."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    events = []
    if LOG_FILE.exists():
        events = json.loads(LOG_FILE.read_text(encoding="utf-8"))
    events.append(entry)
    text = json.dumps(events, ensure_ascii=False, indent=2)
    LOG_FILE.write_text(text, encoding="utf-8")


def log_event(func: Callable[..., bool]) -> Callable[..., bool]:
    """Декоратор: записати кожну спробу входу в JSON-журнал.

    Пароль у полях args і kwargs замінюється маскою, щоб журнал
    не зберігав секрети у відкритому вигляді.
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs) -> bool:
        success = False
        try:
            success = func(*args, **kwargs)
            return success
        finally:
            append_log(
                {
                    "event": func.__name__,
                    "user": args[0] if args else kwargs.get("username"),
                    "result": "success" if success else "failure",
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "args": [*args[:1], *(MASK for _ in args[1:])],
                    "kwargs": {
                        key: MASK if key == "password" else value
                        for key, value in kwargs.items()
                    },
                }
            )

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Перевірити логін і пароль за завантаженою базою users_db."""
    if not username or not password:
        raise ValueError("логін і пароль не можуть бути порожніми")
    digest = generate_hash(password, PERSONAL_SALT)
    saved_digest = dict(users_db).get(username)
    if saved_digest is None:
        return False
    return hmac.compare_digest(saved_digest, digest)


def try_login(username: str, password: str) -> None:
    """Виконати вхід, вивести результат і обробити помилки даних."""
    try:
        result = "успішно" if login(username, password) else "відмовлено"
    except ValidationError as error:
        result = f"ValidationError: {error}"
    except ValueError as error:
        result = f"ValueError: {error}"
    print(f"  {username or '(порожній логін)':<20} -> {result}")


def main() -> None:
    """Створити базу, прочитати її та виконати спроби входу."""
    print("=== Завдання 3. Хешування, CSV-база та JSON-журнал ===")
    print(
        f"Алгоритм: {HASH_ALGORITHM}, мінімальна довжина: "
        f"{MIN_PASSWORD_LENGTH}, сіль: {PERSONAL_SALT}\n"
    )
    try:
        create_users(users_to_register)
        users_db[:] = read_users()
        print_users(users_db)

        print("\nСпроби входу:")
        try_login("incident_commander", "Csirt-Leader#2026")
        try_login("auditor", "Trust,But~Verify42")
        try_login("malware_analyst", "Wrong-Password-2026")
        try_login("unknown_user", "Any-Long-Password-1")
        try_login("pentester", "short")
        try_login("", "Any-Long-Password-1")
        print("\nЖурнал подій: labs/lab01/data/log.json")
    except FileNotFoundError as error:
        print(f"Файл не знайдено: {error.filename}")
    except PermissionError as error:
        print(f"Немає прав доступу до файлу: {error.filename}")
    except ValidationError as error:
        print(f"Пароль не пройшов перевірку: {error}")
    except ValueError as error:
        print(f"Некоректні дані: {error}")
    except OSError as error:  # IOError у Python 3 є псевдонімом OSError
        print(f"Помилка вводу-виводу: {error}")


if __name__ == "__main__":
    main()
