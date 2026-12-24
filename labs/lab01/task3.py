import csv
import datetime
import hashlib
import json
import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
CSV_PATH = os.path.join(DATA_DIR, "users.csv")
LOG_PATH = os.path.join(DATA_DIR, "log.json")

MIN_LEN = 16
SALT = str(VARIANT_NUMBER).zfill(5)

users_db = []


class ValidationError(Exception):
    pass


def generate_hash(password: str, salt: str = "00000") -> str:
    if not password or not salt:
        raise ValueError("Пароль і сіль не мають бути порожніми")
    if len(password) < MIN_LEN:
        raise ValidationError(f"Пароль коротший за {MIN_LEN} символів")
    return hashlib.sha512((password + salt).encode("utf-8")).hexdigest()


def log_event(func):
    def wrapper(*args, **kwargs):
        user = args[0] if args else kwargs.get("username", "unknown")
        ok = False
        try:
            ok = func(*args, **kwargs)
            return ok
        finally:
            os.makedirs(DATA_DIR, exist_ok=True)
            record = {
                "event": "login",
                "user": user,
                "result": "success" if ok else "failure",
                "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": list(args),
                "kwargs": kwargs,
            }
            data = []
            if os.path.exists(LOG_PATH):
                with open(LOG_PATH, encoding="utf-8") as f:
                    try:
                        data = json.load(f)
                    except json.JSONDecodeError:
                        data = []
            data.append(record)
            with open(LOG_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

    return wrapper


def create_user(username, password):
    h = generate_hash(password, SALT)
    return (username, h)


def create_users(users_list):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        for u, p in users_list:
            try:
                writer.writerow(create_user(u, p))
            except (ValidationError, ValueError) as e:
                print(f"Помилка для {u}: {e}")


def load_users():
    res = []
    with open(CSV_PATH, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) == 2:
                res.append((row[0], row[1]))
    return res


@log_event
def login(username: str, password: str) -> bool:
    if not username or not password:
        raise ValueError("Логін або пароль порожні")
    h = generate_hash(password, SALT)
    for u, saved_h in users_db:
        if u == username and saved_h == h:
            return True
    return False


def run_task3():
    global users_db
    print(f"--- Завдання 3 ({STUDENT_NAME}, {GROUP_NAME}, вар. {VARIANT_NUMBER}) ---")
    print(f"Алгоритм: sha512, сіль: {SALT}, мін. довжина: {MIN_LEN}\n")

    users_to_register = (
        ("max_kb", "Qwerty_SuperPass99!"),
        ("olena_s", "MySecret#Pass_12345"),
        ("taras99", "Taras!StrongKey_007"),
        ("nazar_dev", "DevCode@Pass_778899"),
        ("ira_m", "CyberLab$Pass_45612"),
        ("vlad_x", "Network_Guard#2025!"),
        ("katya_p", "SafeVault@Key_98765"),
        ("bogdan", "Bogdan!Hash_321654"),
        ("sofia_l", "CryptoNode$11223344"),
        ("denys_k", "ZeroTrust_Pass!9900"),
    )

    try:
        create_users(users_to_register)
        users_db = load_users()

        print(f"{'Логін':<12} {'Хеш (початок)'}")
        print("-" * 50)
        for u, h in users_db:
            print(f"{u:<12} {h[:35]}...")
        print()

        print("Успішний вхід:", login("max_kb", "Qwerty_SuperPass99!"))
        print("Невірний пароль:", login("max_kb", "WrongPass_12345678"))
        print("Немає юзера:", login("nobody", "SomePass_12345678"))
        print("Короткий пароль:")
        login("olena_s", "12345")
    except FileNotFoundError as e:
        print("Файл не знайдено:", e)
    except PermissionError as e:
        print("Немає прав доступу:", e)
    except ValidationError as e:
        print("Помилка валідації:", e)
    except ValueError as e:
        print("Помилка значення:", e)
    except OSError as e:
        print("Помилка файлу:", e)


if __name__ == "__main__":
    run_task3()
