"""Початкове заповнення бази даних із JSON в одній транзакції."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from labs.lab03.database import get_connection, initialize_database

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


def seed_database() -> None:
    """Заповнити порожню базу навчальними даними з seed.json."""
    initialize_database()
    if not SEED_PATH.exists():
        print(f"Файл початкових даних не знайдено: {SEED_PATH}")
        return

    try:
        data = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        categories = data["categories"]
        records = data["records"]
    except (json.JSONDecodeError, KeyError, OSError) as err:
        print(f"Помилка читання seed.json: {err}")
        return

    with closing(get_connection()) as conn:
        cat_count = conn.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        rec_count = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        if cat_count > 0 or rec_count > 0:
            print("База вже містить дані. Повторне заповнення скасовано.")
            return

        try:
            with conn:
                conn.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(c["id"], c["name"]) for c in categories],
                )
                conn.executemany(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            r["code"],
                            r["title"],
                            r["category_id"],
                            r["value"],
                            r["status"],
                        )
                        for r in records
                    ],
                )
            print(
                f"Успішно додано {len(categories)} категорій та {len(records)} записів."
            )
        except sqlite3.IntegrityError as err:
            print(f"Помилка цілісності даних, транзакцію скасовано: {err}")


if __name__ == "__main__":
    seed_database()
