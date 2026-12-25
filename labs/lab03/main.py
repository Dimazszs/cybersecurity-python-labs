"""Головний модуль FastAPI-застосунку для ЛР №3."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import DESCRIPTION, TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Створити відсутні таблиці під час старту застосунку."""
    initialize_database()
    yield


app = FastAPI(title=TITLE, description=DESCRIPTION, lifespan=lifespan)
app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping", tags=["system"], summary="Перевірка доступності API")
def ping() -> dict[str, str]:
    """Повернути статус працездатності сервісу."""
    return {"status": "ok"}


@app.get("/student", tags=["system"], summary="Інформація про студента")
def get_student() -> dict[str, str | int]:
    """Повернути дані зі спільного модуля shared/student.py."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
