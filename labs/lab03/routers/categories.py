"""Маршрути для роботи з категоріями."""

from fastapi import APIRouter, HTTPException, Path, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["categories"])


@router.get("", response_model=list[CategoryRead], summary="Список категорій")
def get_categories() -> list[dict]:
    """Повернути всі категорії за зростанням id."""
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    responses={409: {"description": "Категорія з такою назвою вже існує"}},
)
def add_category(payload: CategoryCreate) -> dict:
    """Додати нову категорію."""
    try:
        return repository.create_category(payload.name)
    except repository.ConflictError as err:
        raise HTTPException(status_code=409, detail=str(err)) from err


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "Категорія містить записи"},
    },
)
def remove_category(category_id: int = Path(gt=0)) -> Response:
    """Видалити категорію, якщо в ній немає записів."""
    try:
        repository.delete_category(category_id)
    except repository.NotFoundError as err:
        raise HTTPException(status_code=404, detail=str(err)) from err
    except repository.ConflictError as err:
        raise HTTPException(status_code=409, detail=str(err)) from err
    return Response(status_code=status.HTTP_204_NO_CONTENT)
