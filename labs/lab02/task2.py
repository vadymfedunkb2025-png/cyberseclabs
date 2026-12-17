"""Завдання 2, варіант 7: аналізатор активності користувачів."""

import argparse
import csv
import ipaddress
import json
import logging
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path

# Відносно кореня репозиторію, звідки запускається модуль.
LAB_DIR = Path("labs/lab02")
DEFAULT_INPUT = LAB_DIR / "data" / "data_v07" / "activity.csv"
DEFAULT_REPORT = LAB_DIR / "output" / "off_hours_audit.json"
DEFAULT_LOG = LAB_DIR / "output" / "activity_audit.log"

REQUIRED_COLUMNS = ("Timestamp", "UserID", "Action", "Resource", "IP")
CRITICAL_PREFIXES = ("/finance/", "/prod/", "/admin/")
NIGHT_START_HOUR = 22
NIGHT_END_HOUR = 6
SATURDAY = 5

# Окремий рівень між WARNING (30) та ERROR (40) для подій безпеки.
ALERT = 35
logging.addLevelName(ALERT, "ALERT")
logger = logging.getLogger("activity_audit")


@dataclass(frozen=True)
class Event:
    """Одна дія користувача з журналу."""

    timestamp: datetime
    user_id: str
    action: str
    resource: str
    ip: str


@dataclass(frozen=True)
class MassAccess:
    """Найбільша серія запитів користувача до критичних ресурсів."""

    user_id: str
    requests: int
    start: datetime
    end: datetime
    resources: dict[str, int]
    ips: list[str]


def parse_row(row: dict[str, str | None]) -> Event:
    """Перевірити рядок CSV і перетворити його на Event."""
    values = {name: (row[name] or "").strip() for name in REQUIRED_COLUMNS}
    empty = [name for name, value in values.items() if not value]
    if empty:
        raise ValueError(f"порожні поля: {', '.join(empty)}")
    timestamp = datetime.fromisoformat(values["Timestamp"])
    if timestamp.tzinfo is not None:
        raise ValueError("очікується локальний час без часового поясу")
    ipaddress.ip_address(values["IP"])
    return Event(
        timestamp,
        values["UserID"],
        values["Action"],
        values["Resource"],
        values["IP"],
    )


def read_events(path: Path) -> tuple[list[Event], int]:
    """Прочитати журнал; повернути події за часом і число пропусків."""
    events = []
    skipped = 0
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        columns = reader.fieldnames or []
        missing = [name for name in REQUIRED_COLUMNS if name not in columns]
        if missing:
            raise ValueError(f"у CSV немає колонок: {', '.join(missing)}")
        for row in reader:
            try:
                events.append(parse_row(row))
            except ValueError as error:
                skipped += 1
                logger.warning("Line %d skipped: %s", reader.line_num, error)
    events.sort(key=lambda event: event.timestamp)
    return events, skipped


def off_hours_reason(moment: datetime) -> str | None:
    """Повернути причину, якщо час позаробочий, інакше None."""
    reasons = []
    if moment.weekday() >= SATURDAY:
        reasons.append("weekend")
    if moment.hour >= NIGHT_START_HOUR or moment.hour < NIGHT_END_HOUR:
        reasons.append("night")
    return "+".join(reasons) or None


def group_by_user(events: Iterable[Event]) -> dict[str, list[Event]]:
    """Згрупувати події за ідентифікатором користувача."""
    grouped = defaultdict(list)
    for event in events:
        grouped[event.user_id].append(event)
    return dict(grouped)


def is_critical(event: Event) -> bool:
    """Перевірити, чи належить ресурс до критичних."""
    return event.resource.startswith(CRITICAL_PREFIXES)


def find_mass_access(
    events: Iterable[Event], threshold: int, window: timedelta
) -> list[MassAccess]:
    """Знайти користувачів із threshold і більше запитів у вікні.

    Для кожного користувача ковзне вікно проходить відсортований
    список звернень до критичних ресурсів; береться найбільша серія.
    """
    critical = filter(is_critical, events)
    result = []
    for user_id, items in group_by_user(critical).items():
        best: list[Event] = []
        start = 0
        for end, event in enumerate(items):
            while event.timestamp - items[start].timestamp > window:
                start += 1
            if end - start + 1 > len(best):
                best = items[start : end + 1]
        if len(best) >= threshold:
            result.append(
                MassAccess(
                    user_id,
                    len(best),
                    best[0].timestamp,
                    best[-1].timestamp,
                    dict(Counter(event.resource for event in best)),
                    sorted({event.ip for event in best}),
                )
            )
    return result


def save_report(path: Path, report: dict) -> None:
    """Записати звіт у JSON; дати подаються у форматі ISO 8601."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            ensure_ascii=False,
            indent=2,
            default=datetime.isoformat,
        )


def setup_logging(log_file: Path) -> None:
    """Спрямувати журнал у консоль і у файл."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    file = logging.FileHandler(log_file, encoding="utf-8")
    file.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    )
    logger.handlers = [console, file]
    logger.setLevel(logging.INFO)
    logger.propagate = False


def positive_int(text: str) -> int:
    """Перетворити аргумент на додатне ціле число."""
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("очікується додатне число")
    return value


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Додати параметри утиліти до парсера команди analyze."""
    parser.add_argument(
        "--activity-log",
        type=Path,
        default=DEFAULT_INPUT,
        help="CSV-журнал дій користувачів",
    )
    parser.add_argument(
        "--after-hours",
        action="store_true",
        help="шукати також дії в позаробочий час (22:00-06:00, вихідні)",
    )
    parser.add_argument(
        "--out-report",
        type=Path,
        default=DEFAULT_REPORT,
        help="шлях до JSON-звіту",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=DEFAULT_LOG,
        help="файл журналу роботи утиліти",
    )
    parser.add_argument(
        "--mass-threshold",
        type=positive_int,
        default=10,
        help="мінімум запитів для тривоги (типово 10)",
    )
    parser.add_argument(
        "--window-min",
        type=positive_int,
        default=60,
        help="ширина часового вікна у хвилинах (типово 60)",
    )


def analyze(args: argparse.Namespace) -> None:
    """Проаналізувати журнал, вивести тривоги та зберегти звіт."""
    logger.info("Reading user activity log %s...", args.activity_log)
    events, skipped = read_events(args.activity_log)
    logger.info(
        "Total records processed: %d, skipped: %d.", len(events), skipped
    )

    print("\n=== Actions by User ===")
    for user_id, items in sorted(group_by_user(events).items()):
        critical = sum(map(is_critical, items))
        print(f"{user_id}: {len(items):>3} actions, critical: {critical}")

    off_hours = []
    if args.after_hours:
        print("\n=== Off-Hours Activity Alerts (22:00 - 06:00 / Weekends) ===")
        for event in events:
            reason = off_hours_reason(event.timestamp)
            if reason is None:
                continue
            off_hours.append({**asdict(event), "reason": reason})
            logger.log(
                ALERT,
                "User '%s' %s %s at %s from IP %s (%s)",
                event.user_id,
                event.action,
                event.resource,
                event.timestamp.strftime("%a %Y-%m-%d %H:%M:%S"),
                event.ip,
                reason,
            )
        if not off_hours:
            print("No off-hours activity found.")

    print(
        f"\n=== Mass Access to Critical Resources "
        f"(>={args.mass_threshold} requests / {args.window_min} min) ==="
    )
    mass_access = find_mass_access(
        events, args.mass_threshold, timedelta(minutes=args.window_min)
    )
    for item in mass_access:
        logger.log(
            ALERT,
            "User '%s' made %d requests from %s to %s, IP: %s",
            item.user_id,
            item.requests,
            item.start.strftime("%Y-%m-%d %H:%M"),
            item.end.strftime("%H:%M"),
            ", ".join(item.ips),
        )
        for resource, count in item.resources.items():
            print(f"        {resource}: {count}")
    if not mass_access:
        print("No mass access found.")

    report = {
        "source": args.activity_log.name,
        "records_processed": len(events),
        "records_skipped": skipped,
        "after_hours_check": args.after_hours,
        "mass_threshold": args.mass_threshold,
        "window_min": args.window_min,
        "off_hours_events": off_hours,
        "mass_access": [asdict(item) for item in mass_access],
    }
    save_report(args.out_report, report)
    print()
    logger.info("Anomalous activity report written to %s", args.out_report)


def run(args: argparse.Namespace) -> int:
    """Запустити утиліту; повернути код завершення."""
    outputs = {args.out_report.resolve(), args.log_file.resolve()}
    if args.activity_log.resolve() in outputs or len(outputs) == 1:
        print("Помилка: шляхи файлів мають бути різними", file=sys.stderr)
        return 2
    try:
        setup_logging(args.log_file)
    except OSError as error:
        print(f"Помилка: журнал недоступний: {error}", file=sys.stderr)
        return 1
    try:
        analyze(args)
    except FileNotFoundError as error:
        logger.error("File not found: %s", error.filename)
    except OSError as error:
        logger.error("Cannot access file: %s", error)
    except (ValueError, csv.Error) as error:
        logger.error("Invalid input data: %s", error)
    else:
        return 0
    return 1
