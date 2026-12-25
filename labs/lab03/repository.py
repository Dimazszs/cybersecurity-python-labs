"""Шар доступу до даних: параметризовані SQL-запити."""

import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection


class NotFoundError(Exception):
    """Сутність не знайдено."""


class ConflictError(Exception):
    """Конфлікт обмежень БД (дублікат або непорожня категорія)."""


def list_categories() -> list[dict[str, Any]]:
    """Повернути список категорій за зростанням id."""
    with closing(get_connection()) as conn:
        rows = conn.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [dict(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    """Створити нову категорію."""
    with closing(get_connection()) as conn:
        try:
            with conn:
                cursor = conn.execute(
                    "INSERT INTO categories (name) VALUES (?)",
                    (name,),
                )
            return {"id": cursor.lastrowid, "name": name}
        except sqlite3.IntegrityError as err:
            raise ConflictError("Категорія з такою назвою вже існує.") from err


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію."""
    with closing(get_connection()) as conn:
        row = conn.execute(
            "SELECT id FROM categories WHERE id = ?",
            (category_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError("Категорію не знайдено.")
        try:
            with conn:
                conn.execute("DELETE FROM categories WHERE id = ?", (category_id,))
        except sqlite3.IntegrityError as err:
            raise ConflictError("Неможливо видалити непорожню категорію.") from err


def get_record(record_id: int) -> dict[str, Any]:
    """Отримати один запис за id разом із category_name."""
    with closing(get_connection()) as conn:
        row = conn.execute(
            """
            SELECT r.id, r.code, r.title, r.category_id, c.name AS category_name,
                   r.value, r.status
            FROM records r
            JOIN categories c ON c.id = r.category_id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError("Запис не знайдено.")
        return dict(row)


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Отримати список записів із фільтрами та пагінацією."""
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"""
        SELECT r.id, r.code, r.title, r.category_id, c.name AS category_name,
               r.value, r.status
        FROM records r
        JOIN categories c ON c.id = r.category_id
        {where_clause}
        ORDER BY r.id ASC
        LIMIT ? OFFSET ?
    """
    params.extend([limit, offset])

    with closing(get_connection()) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def create_record(data: dict[str, Any]) -> dict[str, Any]:
    """Створити новий запис."""
    with closing(get_connection()) as conn:
        cat = conn.execute(
            "SELECT id FROM categories WHERE id = ?",
            (data["category_id"],),
        ).fetchone()
        if cat is None:
            raise NotFoundError("Вказану категорію не знайдено.")
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        data["code"],
                        data["title"],
                        data["category_id"],
                        data["value"],
                        data["status"],
                    ),
                )
            record_id = cursor.lastrowid
        except sqlite3.IntegrityError as err:
            raise ConflictError("Запис із таким code вже існує.") from err

    return get_record(record_id)


def replace_record(record_id: int, data: dict[str, Any]) -> dict[str, Any]:
    """Повністю оновити змінювані поля запису."""
    with closing(get_connection()) as conn:
        existing = conn.execute(
            "SELECT id FROM records WHERE id = ?",
            (record_id,),
        ).fetchone()
        if existing is None:
            raise NotFoundError("Запис не знайдено.")

        cat = conn.execute(
            "SELECT id FROM categories WHERE id = ?",
            (data["category_id"],),
        ).fetchone()
        if cat is None:
            raise NotFoundError("Вказану категорію не знайдено.")

        try:
            with conn:
                conn.execute(
                    """
                    UPDATE records
                    SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                    WHERE id = ?
                    """,
                    (
                        data["code"],
                        data["title"],
                        data["category_id"],
                        data["value"],
                        data["status"],
                        record_id,
                    ),
                )
        except sqlite3.IntegrityError as err:
            raise ConflictError("Запис із таким code вже існує.") from err

    return get_record(record_id)


def delete_record(record_id: int) -> None:
    """Видалити запис за id."""
    with closing(get_connection()) as conn:
        with conn:
            cursor = conn.execute("DELETE FROM records WHERE id = ?", (record_id,))
        if cursor.rowcount == 0:
            raise NotFoundError("Запис не знайдено.")


def create_records_bulk(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Пакетне додавання записів в одній атомарній транзакції."""
    created_ids: list[int] = []
    with closing(get_connection()) as conn:
        try:
            with conn:
                for item in items:
                    cat = conn.execute(
                        "SELECT id FROM categories WHERE id = ?",
                        (item["category_id"],),
                    ).fetchone()
                    if cat is None:
                        raise NotFoundError(
                            f"Категорію id={item['category_id']} не знайдено."
                        )
                    cursor = conn.execute(
                        """
                        INSERT INTO records (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            item["code"],
                            item["title"],
                            item["category_id"],
                            item["value"],
                            item["status"],
                        ),
                    )
                    created_ids.append(int(cursor.lastrowid))

                placeholders = ",".join("?" for _ in created_ids)
                rows = conn.execute(
                    f"""
                    SELECT r.id, r.code, r.title, r.category_id,
                           c.name AS category_name, r.value, r.status
                    FROM records r
                    JOIN categories c ON c.id = r.category_id
                    WHERE r.id IN ({placeholders})
                    ORDER BY r.id ASC
                    """,
                    created_ids,
                ).fetchall()
                return [dict(row) for row in rows]
        except sqlite3.IntegrityError as err:
            raise ConflictError(
                "Конфлікт унікальності code у пакеті або в базі даних."
            ) from err
