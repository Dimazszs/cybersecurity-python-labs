import os
import random
import string
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def check_password(pwd, all_pwds, criteria, forbidden):
    min_len = criteria["min_length"]
    if pwd in forbidden or len(pwd) < min_len:
        return "Заборонений"

    has_digit = any(c.isdigit() for c in pwd)
    has_upper = any(c.isupper() for c in pwd)
    has_lower = any(c.islower() for c in pwd)
    has_spec = any(c in string.punctuation for c in pwd)

    ok_digit = has_digit if criteria["require_digits"] else True
    ok_upper = has_upper if criteria["require_upper"] else True
    ok_spec = has_spec if criteria["require_special"] else True

    if ok_digit and ok_upper and ok_spec and has_lower:
        if len(pwd) >= min_len + 4 and all_pwds.count(pwd) == 1:
            return "Дуже сильний"
        return "Сильний"

    if has_digit or has_upper or has_spec:
        return "Середній"

    return "Слабкий"


def run_task1():
    print(f"--- Завдання 1 ({STUDENT_NAME}, {GROUP_NAME}, вар. {VARIANT_NUMBER}) ---")

    passwords = [
        "C2@Command",
        "plain123",
        "Backdoor@D3tect",
        "public123",
        "Rootk1t@Hunt",
        "access123",
        "Exploit@An4lysis",
        "basic",
        "Payload@D3code",
        "default123",
    ]
    criteria = {
        "min_length": 10,
        "require_digits": True,
        "require_upper": True,
        "require_special": True,
    }
    forbidden_passwords = {
        "plain123",
        "public123",
        "access123",
        "basic",
        "default123",
        "user",
    }

    # Додаємо 3 випадкові дублікати в кінець
    rand_idx = [random.randint(0, len(passwords) - 1) for _ in range(3)]
    for i in rand_idx:
        passwords.append(passwords[i])

    print("Індекси дублікатів:", rand_idx)
    print(f"\n{'№':<4}{'Пароль':<20}{'Довжина':<10}{'К-сть':<8}{'Статус'}")
    print("-" * 55)

    for i, p in enumerate(passwords, 1):
        res = check_password(p, passwords, criteria, forbidden_passwords)
        cnt = passwords.count(p)
        print(f"{i:<4}{p:<20}{len(p):<10}{cnt:<8}{res}")
    print()


if __name__ == "__main__":
    run_task1()
