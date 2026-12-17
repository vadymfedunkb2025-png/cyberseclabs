# ЛР №2. Консольні утиліти для задач кібербезпеки

**Варіант 7** (номер у списку 22; 22 − 15 = 7): аналізатор журналів
активності користувачів (User Activity Audit).

## Встановлення

Команди виконуються з кореня репозиторію.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Файли

- `main.py` — команди `demo` та `analyze`;
- `task1.py` — класи `User`, `Admin`, `Session`, `AuditLog`, `UserAccount`;
- `task2.py` — утиліта варіанта 7;
- `data/data_v07/activity.csv` — вхідний файл з архіву `lab2_data.zip`
  (колонки `Timestamp,UserID,Action,Resource,IP`);
- `output/` — звіт і журнал, створюються під час запуску (не в Git).

## Запуск

```powershell
python -m labs.lab02.main demo
python -m labs.lab02.main analyze --after-hours
python -m labs.lab02.main analyze --activity-log labs/lab02/data/data_v07/activity.csv --after-hours --out-report labs/lab02/output/off_hours_audit.json --log-file labs/lab02/output/activity_audit.log
```

## Параметри `analyze`

| Параметр | Призначення | Типове значення |
|---|---|---|
| `--activity-log` | CSV-журнал | `data/data_v07/activity.csv` |
| `--after-hours` | шукати дії 22:00–06:00 та у вихідні | вимкнено |
| `--out-report` | JSON-звіт | `output/off_hours_audit.json` |
| `--log-file` | журнал роботи | `output/activity_audit.log` |
| `--mass-threshold` | мінімум запитів для тривоги | 10 |
| `--window-min` | часове вікно, хв | 60 |

Критичні ресурси: шляхи, що починаються з `/finance/`, `/prod/`, `/admin/`.
Перевірка масових запитів виконується завжди.

## Помилки

- рядок із некоректною датою, IP або порожнім полем пропускається з
  попередженням, аналіз триває;
- немає файлу, доступу або потрібних колонок — повідомлення `[ERROR]`, код 1;
- неправильні аргументи або однакові шляхи файлів — код 2;
- успішне виконання — код 0, навіть якщо знайдено аномалії.
