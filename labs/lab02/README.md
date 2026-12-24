# Лабораторна робота №2 — Варіант 14

**Тема:** Агрегатор інцидентів та сповіщень EDR / Антивіруса  
**Виконав:** Полігай Дмитро Андрійович, група КБ21-з

## Встановлення залежностей

```bash
pip install -r requirements.txt
```

## Вхідні дані

Розпаковані файли варіанта розташовані в `labs/lab02/data/data_v14/edr_alerts.json`.

## Запуск

### Демонстрація ООП (Завдання 1)

```bash
python -m labs.lab02.main demo
```

### Аналіз EDR-логів (Завдання 2)

```bash
python -m labs.lab02.main analyze --edr-log labs/lab02/data/data_v14/edr_alerts.json --min-severity High --out-csv labs/lab02/data/edr_summary.csv --log-file labs/lab02/data/edr_audit.log
```

## Параметри CLI для `analyze`

- `--edr-log` - шлях до вхідного JSON-файлу.
- `--min-severity` - мінімальний рівень (`Low`, `Medium`, `High`, `Critical`).
- `--out-csv` - шлях до вихідного CSV-файлу зі зведеною матрицею.
- `--log-file` - файл для запису логів (`logging.error` для неліквідованих загроз).

## Обробка помилок

Якщо файл не знайдено або JSON пошкоджено, утиліта не «падає» з повним traceback, а пише зрозуміле повідомлення через `logging.error` і коректно завершується.

## Команди для запуску, Ruff і Git

Команди потрібно виконувати з кореня репозиторію:

```bash
python -m labs.lab02.main demo
python -m labs.lab02.main analyze --edr-log labs/lab02/data/data_v14/edr_alerts.json --min-severity High --out-csv labs/lab02/data/edr_summary.csv --log-file labs/lab02/data/edr_audit.log
ruff check .
ruff format --check .
```
