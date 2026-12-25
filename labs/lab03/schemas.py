"""Pydantic-моделі для валідації запитів і формування відповідей."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

StatusType = Literal["new", "in_progress", "done"]


class CategoryCreate(BaseModel):
    """Модель створення категорії."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=40)


class CategoryRead(CategoryCreate):
    """Модель читання категорії."""

    id: int


class RecordCreate(BaseModel):
    """Модель створення запису."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=120)
    category_id: int = Field(gt=0)
    value: float = Field(ge=0, le=10, allow_inf_nan=False)
    status: StatusType


class RecordReplace(RecordCreate):
    """Модель повної заміни полів запису (PUT)."""


class RecordRead(RecordCreate):
    """Модель читання запису разом із назвою категорії."""

    id: int
    category_name: str
