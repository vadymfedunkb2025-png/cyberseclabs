"""Командний інтерфейс ЛР №2: команди demo та analyze."""

import argparse
import sys

from labs.lab02 import task1, task2


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер із двома командами."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="ЛР №2: ООП-модель та аудит активності (варіант 7)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="демонстрація класів завдання 1")
    analyze = commands.add_parser(
        "analyze", help="аналіз журналу активності користувачів"
    )
    task2.add_arguments(analyze)
    return parser


def main() -> int:
    """Розібрати аргументи й виконати вибрану команду."""
    args = build_parser().parse_args()
    if args.command == "demo":
        task1.run_demo()
        return 0
    return task2.run(args)


if __name__ == "__main__":
    sys.exit(main())
