"""Маршрути для роботи із записами."""

from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace, StatusType

router = APIRouter(prefix="/records", tags=["records"])


@router.get("", response_model=list[RecordRead], summary="Список записів із фільтрами")
def get_records(
    category_id: int | None = Query(default=None, gt=0),
    record_status: StatusType | None = Query(default=None, alias="status"),
    min_value: float | None = Query(default=None, ge=0, le=10),
    q: str | None = Query(default=None, min_length=1, max_length=120),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    """Отримати записи з фільтрацією та пагінацією."""
    return repository.list_records(
        category_id=category_id,
        status=record_status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис за id",
    responses={404: {"description": "Запис не знайдено"}},
)
def get_one_record(record_id: int = Path(gt=0)) -> dict:
    """Повернути один запис."""
    try:
        return repository.get_record(record_id)
    except repository.NotFoundError as err:
        raise HTTPException(status_code=404, detail=str(err)) from err


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити запис",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "Дублікат code"},
    },
)
def add_record(payload: RecordCreate) -> dict:
    """Додати один запис."""
    try:
        return repository.create_record(payload.model_dump())
    except repository.NotFoundError as err:
        raise HTTPException(status_code=404, detail=str(err)) from err
    except repository.ConflictError as err:
        raise HTTPException(status_code=409, detail=str(err)) from err


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне додавання записів (транзакція)",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "Дублікат code"},
    },
)
def add_records_bulk(
    items: Annotated[list[RecordCreate], Body(min_length=1, max_length=100)],
) -> list[dict]:
    """Атомарно додати від 1 до 100 записів."""
    try:
        return repository.create_records_bulk([item.model_dump() for item in items])
    except repository.NotFoundError as err:
        raise HTTPException(status_code=404, detail=str(err)) from err
    except repository.ConflictError as err:
        raise HTTPException(status_code=409, detail=str(err)) from err


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Оновити всі змінювані поля запису",
    responses={
        404: {"description": "Запис або категорію не знайдено"},
        409: {"description": "Дублікат code"},
    },
)
def update_record(
    payload: RecordReplace,
    record_id: int = Path(gt=0),
) -> dict:
    """Повністю замінити поля наявного запису."""
    try:
        return repository.replace_record(record_id, payload.model_dump())
    except repository.NotFoundError as err:
        raise HTTPException(status_code=404, detail=str(err)) from err
    except repository.ConflictError as err:
        raise HTTPException(status_code=409, detail=str(err)) from err


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses={404: {"description": "Запис не знайдено"}},
)
def remove_record(record_id: int = Path(gt=0)) -> Response:
    """Видалити запис за id."""
    try:
        repository.delete_record(record_id)
    except repository.NotFoundError as err:
        raise HTTPException(status_code=404, detail=str(err)) from err
    return Response(status_code=status.HTTP_204_NO_CONTENT)
