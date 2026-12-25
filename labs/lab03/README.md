# Лабораторна робота №3 — Варіант 14

**Предметна область:** Реєстр ризиків контейнерної конфігурації  
**Одиниця вимірювання:** `score` (0–10), поріг ризику: `6.0`  
**Виконав:** Полігай Дмитро Андрійович, група КБ21-з

## Встановлення залежностей
```bash
pip install fastapi uvicorn pydantic ruff

## Підготовка бази даних і запуск
```bash
python -m labs.lab03.seed
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

- Документація Swagger UI: http://127.0.0.1:8000/docs

## Приклади запитів

- GET /ping — перевірка доступності API.

- GET /student — ПІБ, група і номер варіанта.

- GET /records?category_id=1&status=new&limit=5&offset=0 — фільтрація й пагінація.

- POST /records — створення запису.

- POST /records/bulk — атомарне пакетне створення в одній транзакції.