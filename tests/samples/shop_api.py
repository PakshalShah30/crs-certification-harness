"""A small shop, nothing like a hotel, to show the harness works with other APIs."""
from __future__ import annotations

import itertools

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, EmailStr, Field

app = FastAPI(title="Shop API", version="3.2.0")
key = APIKeyHeader(name="X-Shop-Key", auto_error=False)
customers: dict[int, dict] = {}
ids = itertools.count(1)


def signed_in(value: str | None = Depends(key)):
    if value != "shop-key-123":
        raise HTTPException(401, "Unknown key")


class Problem(BaseModel):
    detail: str


class NewCustomer(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    email: EmailStr
    age: int = Field(ge=18, le=120)


class Customer(NewCustomer):
    id: int


class Category(BaseModel):
    name: str
    children: list[Category] = []


class Product(BaseModel):
    sku: str
    price: float = Field(gt=0)


errors = {401: {"model": Problem}, 404: {"model": Problem}}


@app.get("/status")
def status() -> dict[str, str]:
    return {"state": "up"}


@app.get("/products", dependencies=[Depends(signed_in)], responses=errors)
def products(search: str = "") -> list[Product]:
    return [p for p in (Product(sku="TEA", price=4.5), Product(sku="MUG", price=9)) if search in p.sku]


@app.get("/categories", dependencies=[Depends(signed_in)], responses=errors)
def categories() -> Category:
    return Category(name="All", children=[Category(name="Drinks", children=[Category(name="Tea")])])


@app.post("/customers", status_code=201, dependencies=[Depends(signed_in)], responses=errors)
def add_customer(new: NewCustomer) -> Customer:
    customer = Customer(id=next(ids), **new.model_dump())
    customers[customer.id] = customer.model_dump()
    return customer


@app.get("/customers/{customer_id}", dependencies=[Depends(signed_in)], responses=errors)
def get_customer(customer_id: int) -> Customer:
    if customer_id not in customers:
        raise HTTPException(404, "No such customer")
    return Customer(**customers[customer_id])


@app.delete("/customers/{customer_id}", status_code=204, dependencies=[Depends(signed_in)], responses=errors)
def remove_customer(customer_id: int) -> Response:
    if customers.pop(customer_id, None) is None:
        raise HTTPException(404, "No such customer")
    return Response(status_code=204)
