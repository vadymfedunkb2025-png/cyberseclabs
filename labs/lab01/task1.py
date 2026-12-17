"""Завдання 1: аналізатор надійності паролів (варіант 7)."""

import random
import string

from shared.student import LIST_NUMBER, STUDENT_NAME, VARIANT_NUMBER

PASSWORDS = [
    "NetworkS3c!",
    "easy",
    "Firewa11@Pass",
    "anonymous",
    "Intrus10n#Detect",
    "sample",
    "Malwar3@Scan",
    "qwerty",
    "Vulnerab1l!ty",
    "common",
]
CRITERIA = {
    "min_length": 9,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
FORBIDDEN_PASSWORDS = {
    "easy",
    "anonymous",
    "sample",
    "qwerty",
    "common",
    "password",
}

DUPLICATES_COUNT = 3
EXTRA_LENGTH = 4

# Паролів рівнів "Слабкий" і "Середній" у варіанті 7 немає, тому
# ці гілки алгоритму перевіряються на окремих контрольних прикладах.
CONTROL_PASSWORDS = ["justletters", "letters12345", "Letters12345"]


def add_duplicates(passwords: list[str]) -> tuple[list[str], list[int]]:
    """Додати в кінець копії списку дублікати трьох випадкових паролів."""
    indexes = random.sample(range(len(passwords)), DUPLICATES_COUNT)
    return passwords + [passwords[i] for i in indexes], indexes


def check_groups(password: str) -> dict[str, bool]:
    """Визначити, які групи символів є в паролі."""
    return {
        "digit": any(char.isdigit() for char in password),
        "upper": any(char.isupper() for char in password),
        "special": any(char in string.punctuation for char in password),
        "lower": any(char.islower() for char in password),
    }


def evaluate_password(password: str, all_passwords: list[str]) -> str:
    """Повернути рівень надійності пароля."""
    min_length = CRITERIA["min_length"]
    if password in FORBIDDEN_PASSWORDS or len(password) < min_length:
        return "Заборонений"

    groups = check_groups(password)
    required = {
        "digit": CRITERIA["require_digits"],
        "upper": CRITERIA["require_upper"],
        "special": CRITERIA["require_special"],
    }
    if all(groups[name] for name, needed in required.items() if needed):
        is_long = len(password) >= min_length + EXTRA_LENGTH
        is_unique = all_passwords.count(password) == 1
        return "Дуже сильний" if is_long and is_unique else "Сильний"

    # Виконано не всі критерії: одна група символів чи декілька різних.
    return "Середній" if sum(groups.values()) > 1 else "Слабкий"


def print_table(passwords: list[str]) -> None:
    """Оцінити паролі та вивести результат у вигляді таблиці."""
    header = (
        f"{'№':>2} | {'Пароль':<16} | {'Довж.':>5} | Циф. | Вел. | "
        f"Спец. | Мал. | {'Копій':>5} | Оцінка"
    )
    print(header)
    print("-" * (len(header) + 6))
    for number, password in enumerate(passwords, start=1):
        marks = {
            name: "+" if present else "-"
            for name, present in check_groups(password).items()
        }
        print(
            f"{number:>2} | {password:<16} | {len(password):>5} | "
            f"{marks['digit']:^4} | {marks['upper']:^4} | "
            f"{marks['special']:^5} | {marks['lower']:^4} | "
            f"{passwords.count(password):>5} | "
            f"{evaluate_password(password, passwords)}"
        )


def main() -> None:
    """Запустити завдання 1."""
    print("=== Завдання 1. Аналізатор надійності паролів ===")
    print(
        f"Студент: {STUDENT_NAME}, номер у списку {LIST_NUMBER}, "
        f"варіант {VARIANT_NUMBER}"
    )
    passwords, indexes = add_duplicates(PASSWORDS)
    print(f"Випадкові індекси дублікатів: {indexes}\n")
    print_table(passwords)
    print("\nКонтрольні приклади для рівнів, яких немає у варіанті:")
    print_table(CONTROL_PASSWORDS)


if __name__ == "__main__":
    main()
