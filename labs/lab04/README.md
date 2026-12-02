# ЛР №4. Інтеграція з NVD API та тестування pytest

Варіант **7** (номер у списку 22; у роботі 15 варіантів, 22 − 15 = 7).
Правило: `baseScore >= 7.0` і `cvssData.availabilityImpact == "HIGH"`
у тій самій вибраній оцінці CVSS v3.1 → `review`.

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Запуск (з кореня репозиторію)

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD (поодинокий, вручну):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ передається лише через змінну середовища `NVD_API_KEY`
(HTTP-заголовок `apiKey`); у файли проєкту ключ не записується.

## Звіт

JSON-об'єкт у stdout з ключами `cve_id`, `variant`, `description`,
`vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule`,
`observed`, `decision`. `decision`: `not_found`, `rejected`,
`insufficient_data`, `review`, `other`.

Коди завершення: `0` — звіт сформовано; `1` — помилка отримання, читання
чи перевірки даних; `2` — неправильні аргументи або номер варіанта.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` вимикає
`requests.sessions.Session.request` і видаляє `NVD_API_KEY` перед кожним тестом.
