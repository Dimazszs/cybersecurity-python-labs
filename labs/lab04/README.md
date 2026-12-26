# Лабораторна робота №4 — Варіант 14

**Тема:** Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду  
**Виконав:** Полігай Дмитро Андрійович, група КБ21-з  
**Правило варіанта №14:** `score >= 6.0` і `cvssData["availabilityImpact"] == "LOW"` → `review` (інакше `other`).

## Встановлення залежностей

pip install requests pytest ruff

## Запуск

1. Локальний режим (без мережі):
   python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json

2. Онлайн-режим (один ручний запит до NVD API):
   python -m labs.lab04.main --cve CVE-2021-44228

## Тести та перевірка стилю

python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04