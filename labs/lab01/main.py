"""Головний файл ЛР №1: послідовно запускає всі три завдання."""

from labs.lab01 import task1, task2, task3


def main() -> None:
    """Запустити завдання 1-3."""
    for number, task in enumerate((task1, task2, task3)):
        if number:
            print()
        task.main()


if __name__ == "__main__":
    main()
