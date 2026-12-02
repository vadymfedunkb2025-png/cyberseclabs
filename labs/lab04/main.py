"""CLI: перегляд запису CVE з NVD та JSON-звіт за правилом варіанта."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: Path) -> Any:
    """Прочитати локальну відповідь NVD (UTF-8 JSON) без мережевих запитів."""
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def _cve_id(value: str) -> str:
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "очікується ідентифікатор у форматі CVE-РРРР-NNNN"
        )
    return value


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE з NVD та аналіз за правилом варіанта.",
    )
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument(
        "--input", type=Path, help="локальний JSON-файл відповіді NVD (без мережі)"
    )
    return parser.parse_args(argv)


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Запустити утиліту й повернути код завершення (0, 1 або 2)."""
    variant = VARIANT_NUMBER
    if isinstance(variant, bool) or not isinstance(variant, int):
        _error("VARIANT_NUMBER має бути цілим числом")
        return 2
    if not 1 <= variant <= 15:
        _error("VARIANT_NUMBER має бути в межах від 1 до 15")
        return 2

    args = _parse_args(argv)

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
    except FileNotFoundError:
        _error(f"файл не знайдено: {args.input}")
        return 1
    except UnicodeDecodeError:
        _error("файл не є текстом у кодуванні UTF-8")
        return 1
    except json.JSONDecodeError:
        _error("файл містить некоректний JSON")
        return 1
    except OSError:
        _error(f"не вдалося прочитати файл: {args.input}")
        return 1
    except api_client.ApiError as exc:
        _error(str(exc))
        return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        _error(f"некоректні дані відповіді: {exc}")
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
