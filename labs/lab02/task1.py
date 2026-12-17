"""Завдання 1: модель користувача, сеансу та облікового запису."""

import hashlib
import hmac
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16
SESSION_TIMEOUT_SEC = 900

# Локальна частина: літера + 2-63 символи; домен: мінімум одна крапка.
EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}"
)


class User:
    """Користувач із перевіреним email і захищеним паролем."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        password: str,
        active: bool = True,
    ) -> None:
        """Створити користувача та одразу обчислити хеш пароля."""
        self.username = username
        self.email = email
        self.role = role
        self.active = active
        self.set_password(password)

    @property
    def email(self) -> str:
        """Електронна адреса користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"некоректний email: {value!r}")
        self._email = value

    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def set_password(self, password: str) -> None:
        """Зберегти хеш пароля з новою випадковою сіллю."""
        if not password:
            raise ValueError("пароль не може бути порожнім")
        self.__password_salt = os.urandom(SALT_SIZE)
        self.__password_hash = self._derive_key(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        """Порівняти пароль зі збереженим хешем за сталий час."""
        key = self._derive_key(password, self.__password_salt)
        return hmac.compare_digest(key, self.__password_hash)

    def deactivate(self) -> None:
        """Вимкнути обліковий запис."""
        self.active = False

    def __str__(self) -> str:
        """Повернути опис без хешу та солі пароля."""
        state = "active" if self.active else "inactive"
        return f"{self.username} <{self.email}>, role={self.role}, {state}"


class Admin(User):
    """Адміністратор: користувач із набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: Iterable[str] | None = None,
    ) -> None:
        """Створити адміністратора з власною множиною дозволів."""
        super().__init__(username, email, "admin", password)
        self.permissions = set(permissions or ())

    def grant_permission(self, permission: str) -> None:
        """Надати дозвіл."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Відкликати дозвіл, якщо він є."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевірити наявність дозволу."""
        return permission in self.permissions

    def __str__(self) -> str:
        """Додати до опису користувача перелік прав."""
        rights = ", ".join(sorted(self.permissions)) or "none"
        return f"{super().__str__()}, permissions: {rights}"


class Session:
    """Сеанс роботи користувача; увесь час зберігається в UTC."""

    def __init__(self, ip: str) -> None:
        """Почати сеанс із вказаної IP-адреси."""
        self.ip = ip
        self.login_time = datetime.now(UTC)
        self.last_activity = self.login_time

    def touch(self) -> None:
        """Оновити час останньої активності."""
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        """Перевірити, чи не минув час бездіяльності."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        idle = datetime.now(UTC) - self.last_activity
        return idle < timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class AuditRecord:
    """Незмінний запис журналу аудиту."""

    username: str
    action: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


class AuditLog:
    """Журнал дій користувачів."""

    def __init__(self) -> None:
        """Створити порожній журнал."""
        self.records: list[AuditRecord] = []

    def add_log(self, username: str, action: str) -> None:
        """Додати запис із поточним часом UTC."""
        self.records.append(AuditRecord(username, action))

    def show_all(self) -> None:
        """Вивести всі записи журналу."""
        for record in self.records:
            time = record.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(f"  {time} | {record.username:<12} | {record.action}")


class UserAccount:
    """Обліковий запис: поєднує користувача, сеанс і журнал аудиту."""

    # Дозволені ключі та типи значень для account[key].
    _ITEM_TYPES = {
        "user": User,
        "session": (Session, type(None)),
        "audit_log": AuditLog,
    }

    def __init__(self, user: User, audit_log: AuditLog | None = None) -> None:
        """Прийняти користувача і, за потреби, спільний журнал."""
        self.user = user
        self.session: Session | None = None
        self.audit_log = AuditLog() if audit_log is None else audit_log

    def login(self, username: str, password: str, ip: str) -> bool:
        """Створити сеанс, якщо запис активний і пароль правильний."""
        success = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if success:
            self.session = Session(ip)
            self.session.touch()
        action = "login_success" if success else "login_failure"
        self.audit_log.add_log(username, action)
        return success

    def is_authenticated(self) -> bool:
        """Перевірити сеанс; лише успішна перевірка подовжує його."""
        if self.session is None or not self.user.active:
            return False
        if not self.session.is_active(SESSION_TIMEOUT_SEC):
            return False
        self.session.touch()
        return True

    def logout(self) -> None:
        """Завершити сеанс і записати подію в журнал."""
        if self.session is not None:
            self.session = None
            self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str) -> User | Session | AuditLog | None:
        """Повернути дозволений атрибут за ключем."""
        if key not in self._ITEM_TYPES:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value: object) -> None:
        """Змінити дозволений атрибут із перевіркою типу."""
        if key not in self._ITEM_TYPES:
            raise KeyError(key)
        if not isinstance(value, self._ITEM_TYPES[key]):
            raise TypeError(f"неправильний тип значення для {key!r}")
        if key == "user":
            # Новий користувач не повинен успадкувати чужий сеанс.
            self.logout()
        setattr(self, key, value)


def run_demo() -> None:
    """Показати роботу всіх класів."""
    # Навчальні паролі, які існують лише в цій демонстрації.
    password = "Demo-Passw0rd"
    user = User("v_fedun", "v_fedun@example.com", "analyst", password)
    account = UserAccount(user)

    print("=== 1. Невдалий і успішний вхід ===")
    print("Користувач:", user)
    print(
        "Неправильний пароль:", account.login("v_fedun", "wrong", "10.0.1.10")
    )
    print("Сеанс після невдалого входу:", account["session"])
    print(
        "Правильний пароль:", account.login("v_fedun", password, "10.0.1.10")
    )
    print("Автентифіковано:", account.is_authenticated())

    print("\n=== 2. Зміна email з валідацією ===")
    user.email = "vadym_f@lab.example.org"
    print("Новий email:", user.email)
    for bad_email in ("1user@example.com", "ab@example.com", "user@host"):
        try:
            user.email = bad_email
        except ValueError as error:
            print("ValueError:", error)
    print("Email після помилок:", user.email)

    print("\n=== 3. Права адміністратора ===")
    admin = Admin(
        "root_admin", "root_admin@example.com", "Adm1n-Demo", {"read_logs"}
    )
    admin.grant_permission("block_user")
    print(admin)
    admin.revoke_permission("read_logs")
    print("read_logs:", admin.has_permission("read_logs"))
    print("block_user:", admin.has_permission("block_user"))

    print("\n=== 4. Завершення сеансу за таймаутом ===")
    idle = timedelta(seconds=SESSION_TIMEOUT_SEC + 1)
    account["session"].last_activity -= idle
    print(f"Бездіяльність {SESSION_TIMEOUT_SEC + 1} с (імітація)")
    print("Автентифіковано:", account.is_authenticated())

    print("\n=== 5. Вихід і деактивація ===")
    account.login("v_fedun", password, "10.0.1.10")
    account.logout()
    print("Автентифіковано після виходу:", account.is_authenticated())
    user.deactivate()
    print(
        "Вхід неактивного користувача:",
        account.login("v_fedun", password, "10.0.1.10"),
    )

    print("\n=== 6. Доступ за ключем ===")
    print('account["user"]:', account["user"])
    try:
        print(account["password_hash"])
    except KeyError as error:
        print("KeyError:", error)
    try:
        account["user"] = "admin"
    except TypeError as error:
        print("TypeError:", error)

    print("\n=== 7. Журнал аудиту ===")
    account["audit_log"].show_all()
