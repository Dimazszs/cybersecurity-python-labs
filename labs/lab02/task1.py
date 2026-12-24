"""Завдання 1: ООП-модель користувача, сесії та журналу аудиту."""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 100_000
SALT_SIZE = 16
SESSION_TIMEOUT_SEC = 900
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9._-]{2,63}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)


class User:
    """Базовий клас користувача системи."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        self.username = username
        self.role = role
        self.active = active
        self.__password_hash = b""
        self.__password_salt = b""
        self.email = email

    @property
    def email(self) -> str:
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or not EMAIL_PATTERN.match(value):
            raise ValueError(f"Некоректний формат email: {value}")
        self._email = value

    def set_password(self, password: str) -> None:
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль не може бути порожнім.")
        salt = os.urandom(SALT_SIZE)
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = pwd_hash

    def check_password(self, password: str) -> bool:
        if not isinstance(password, str) or not self.__password_hash:
            return False
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(self.__password_hash, new_hash)

    def deactivate(self) -> None:
        self.active = False

    def __str__(self) -> str:
        status = "active" if self.active else "inactive"
        return f"User({self.username}, {self.email}, role={self.role}, {status})"


class Admin(User):
    """Клас адміністратора з набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        permissions: set[str] | None = None,
        active: bool = True,
    ) -> None:
        super().__init__(username=username, email=email, role="admin", active=active)
        self.permissions = set(permissions) if permissions is not None else set()

    def grant_permission(self, permission: str) -> None:
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) if self.permissions else "none"
        return f"Admin({self.username}, {self.email}, permissions=[{perms}])"


class Session:
    """Клас активної сесії користувача."""

    def __init__(self, ip: str) -> None:
        now = datetime.now(UTC)
        self.ip = ip
        self.login_time = now
        self.last_activity = now

    def touch(self) -> None:
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int = SESSION_TIMEOUT_SEC) -> bool:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним числом.")
        now = datetime.now(UTC)
        return (now - self.last_activity) <= timedelta(seconds=timeout_sec)


@dataclass
class AuditRecord:
    """Один запис у журналі аудиту."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Журнал подій безпеки користувачів."""

    def __init__(self) -> None:
        self.records: list[AuditRecord] = []

    def add_log(self, username: str, action: str) -> None:
        record = AuditRecord(
            timestamp=datetime.now(UTC),
            username=username,
            action=action,
        )
        self.records.append(record)

    def show_all(self) -> None:
        print("=== Audit Log ===")
        for rec in self.records:
            time_str = rec.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(f"[{time_str}] user={rec.username} action={rec.action}")


class UserAccount:
    """Обліковий запис, який об'єднує User, Session та AuditLog."""

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.user = user
        self.session = session
        self.audit_log = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        if username != self.user.username or not self.user.active:
            self.audit_log.add_log(username, "login_failure")
            return False

        if not self.user.check_password(password):
            self.audit_log.add_log(username, "login_failure")
            return False

        self.session = Session(ip=ip)
        self.session.touch()
        self.audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self, timeout_sec: int = SESSION_TIMEOUT_SEC) -> bool:
        if self.session is None:
            return False
        return self.session.is_active(timeout_sec)

    def logout(self) -> None:
        if self.session is not None:
            self.session = None
            self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str):
        allowed = {
            "user": self.user,
            "session": self.session,
            "audit_log": self.audit_log,
        }
        if key not in allowed:
            raise KeyError(f"Недозволений або невідомий ключ: {key}")
        return allowed[key]

    def __setitem__(self, key: str, value) -> None:
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("Очікується об'єкт типу User.")
            self.user = value
        elif key == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError("Очікується об'єкт типу Session або None.")
            self.session = value
        elif key == "audit_log":
            if not isinstance(value, AuditLog):
                raise TypeError("Очікується об'єкт типу AuditLog.")
            self.audit_log = value
        else:
            raise KeyError(f"Недозволений або невідомий ключ: {key}")


def run_demo() -> None:
    """Демонстрація роботи класів Завдання 1."""
    print("=== Демонстрація Завдання 1 (ООП) ===")
    user = User("dmytro", "dmytro.test@example.com")
    user.set_password("StrongPass123!")
    account = UserAccount(user)

    print("1. Створений користувач:", account["user"])

    print("2. Невдалий вхід:", account.login("dmytro", "wrong", "192.168.1.10"))
    print(
        "3. Успішний вхід:", account.login("dmytro", "StrongPass123!", "192.168.1.10")
    )
    print("   Аутентифікований:", account.is_authenticated())

    try:
        user.email = "bad-email"
    except ValueError as err:
        print("4. Валідація email спрацювала:", err)

    user.email = "new.dmytro@lpnu.ua"
    print("   Оновлений email:", user.email)

    admin = Admin("admin_kb", "admin.kb@lpnu.ua", {"read_logs"})
    admin.grant_permission("manage_users")
    admin.revoke_permission("read_logs")
    print("5. Адміністратор:", admin)
    print("   Є право manage_users:", admin.has_permission("manage_users"))

    if account.session is not None:
        account.session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC + 10)
    print("6. Після таймауту (is_authenticated):", account.is_authenticated())

    account.logout()
    print("7. Після logout (is_authenticated):", account.is_authenticated())
    print()
    account.audit_log.show_all()
