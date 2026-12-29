"""A reading list over GraphQL. FLAWS switches on one mistake at a time."""
from __future__ import annotations

import json
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from graphql import FieldNode, build_schema, graphql_sync, parse, visit
from graphql.language import Visitor

FLAWS = set(os.environ.get("FLAWS", "").split(","))
SDL = """
enum Shelf { FICTION HISTORY }
type Author { name: String! books: [Book!]! }
type Book { id: ID! title: String! pages: Int! shelf: Shelf! author: Author! }
input NewBook { title: String! pages: Int! shelf: Shelf! }
type Query { health: String! books(search: String): [Book!]! book(id: ID!): Book }
type Mutation { addBook(book: NewBook!): Book! removeBook(id: ID!): Boolean! }
"""
schema = build_schema(SDL)
author = {"name": "Mary Shelley"}
books = [{"id": "1", "title": "Frankenstein", "pages": 280, "shelf": "FICTION", "author": author}]
author["books"] = books
app = FastAPI()


def search(info, search=None):
    if "leaky-error" in FLAWS and search and "'" in search:
        raise RuntimeError('sqlite3.OperationalError: near "\'": syntax error')
    found = [b for b in books if not search or search.lower() in b["title"].lower()]
    return [b | {"pages": None} for b in found] if "null-pages" in FLAWS else found


def add(info, book):
    made = book | {"id": str(len(books) + 1), "author": author}
    books.append(made)
    return made


ROOT = {
    "health": "ok", "books": lambda info, search=None: globals()["search"](info, search), "addBook": add,
    "book": lambda info, id: next((b for b in books if b["id"] == id), None),
    "removeBook": lambda info, id: bool([books.remove(b) for b in list(books) if b["id"] == id]),
}  # fmt: skip


class Size(Visitor):
    def __init__(self):
        super().__init__()
        self.depth = self.deepest = self.fields = 0

    def enter_field(self, *_):
        self.depth, self.fields = self.depth + 1, self.fields + 1
        self.deepest = max(self.deepest, self.depth)

    def leave_field(self, *_):
        self.depth -= 1


def no(message: str, status: int = 200):
    return JSONResponse({"errors": [{"message": message}]}, status)


@app.api_route("/graphql", methods=["GET", "POST"])
async def endpoint(request: Request):
    try:
        body = dict(request.query_params) if request.method == "GET" else await request.json()
        document = parse(body["query"])
    except Exception:
        return no("That isn't a query", 400)
    if request.method == "GET" and document.definitions[0].operation.value == "mutation" and "get-changes" not in FLAWS:
        return no("Use POST to change things", 405)
    asked = [s.name.value for s in document.definitions[0].selection_set.selections if isinstance(s, FieldNode)]
    open_to_all = asked == ["health"] or ("open-schema" in FLAWS and "__schema" in asked) or "no-sign-in" in FLAWS or asked == ["__typename"]
    if request.headers.get("x-key") != "book-key" and not open_to_all:
        return no("Sign in first")
    size = Size()
    visit(document, size)
    if (size.deepest > 15 or size.fields > 200) and "any-size" not in FLAWS:
        return no("That query is too large")
    result = graphql_sync(schema, body["query"], ROOT, variable_values=body.get("variables"))
    answer = json.loads(json.dumps(result.formatted))
    if "wrong-shape" in FLAWS and answer.get("data") and answer["data"].get("books"):
        answer["data"]["books"][0]["pages"] = "280"
    return JSONResponse(answer)


