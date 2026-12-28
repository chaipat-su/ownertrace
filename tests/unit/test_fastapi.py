"""FastAPI dependencies and ownership."""

import pytest
from conftest import Analyze

from ownertrace.core.model import AuthStatus as Auth
from ownertrace.core.model import OwnershipStatus as Own
from ownertrace.core.model import Row

DEPS = """
from typing import Annotated
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer, OAuth2PasswordBearer
from app.models import User

scheme = OAuth2PasswordBearer(tokenUrl="login")
optional = OAuth2PasswordBearer(tokenUrl="login", auto_error=False)
bearer = HTTPBearer()

def get_current_user(session: SessionDep, token: Annotated[str, Depends(scheme)]) -> User:
    return session.get(User, decode(token).sub)

def maybe_user(session: SessionDep, token: str | None = Depends(optional)) -> User | None:
    return session.get(User, decode(token).sub) if token else None

def must_have_user(user: User | None = Depends(maybe_user)) -> User:
    if user is None:
        raise HTTPException(status_code=401)
    return user

CurrentUser = Annotated[User, Depends(get_current_user)]

def admin(user: CurrentUser) -> User:
    if not user.is_superuser:
        raise HTTPException(status_code=403)
    return user

def require_role(*allowed: str):
    def check(user: CurrentUser) -> User:
        if user.role not in allowed:
            raise HTTPException(status_code=403)
        return user
    return check

class RoleChecker:
    def __init__(self, allowed: list[str]) -> None:
        self.allowed = allowed
    def __call__(self, user: CurrentUser) -> None:
        if user.role not in self.allowed:
            raise HTTPException(403)

allow_staff = RoleChecker(["staff", "admin"])

def own_item(item_id: int, session: SessionDep, user: CurrentUser) -> "Item":
    item = session.get(Item, item_id)
    if item.owner_id != user.id:
        raise HTTPException(status_code=403)
    return item
"""
MODELS = """
from sqlmodel import SQLModel
class User(SQLModel, table=True):
    id: int
    role: str
class Item(SQLModel, table=True):
    id: int
    owner_id: int
class Move(SQLModel):
    item_id: int
    note: str
"""
MAIN = """
from fastapi import FastAPI
from app import items
from fastapi import Depends
from app.deps import admin
app = FastAPI({app})
app.include_router(items.router{include})
"""
HANDLER = """
from fastapi import APIRouter, Depends, HTTPException, Security
from sqlmodel import select
from app.deps import *
from app.deps import CurrentUser, admin, allow_staff, bearer, get_current_user, maybe_user
from app.deps import must_have_user, own_item, require_role
from app.models import Item, Move, User
from outside import require_login

router = APIRouter({router})

@router.get("/items/{{item_id}}"{mark})
def read(item_id: int, session: SessionDep{params}):
    {body}
"""


def fastapi(
    run: Analyze,
    params: str = "",
    body: str = "return session.get(Item, item_id)",
    mark: str = "",
    router: str = "",
    app: str = "",
    include: str = "",
) -> Row:
    files = {
        "app/__init__.py": "",
        "app/deps.py": DEPS,
        "app/models.py": MODELS,
        "app/main.py": MAIN.format(app=app, include=include),
        "app/items.py": HANDLER.format(params=params, body=body, mark=mark, router=router),
    }
    return run(files, "python_fastapi", "read", "GET", "/items/{item_id}")


@pytest.mark.parametrize(
    ("params", "expected", "roles"),
    [
        ("", Auth.NO_CHECK_FOUND, ""),
        (", user: CurrentUser", Auth.AUTHENTICATED, ""),
        (", user: User = Depends(get_current_user)", Auth.AUTHENTICATED, ""),
        # auto_error=False lets anonymous callers in.
        (", user: User = Depends(maybe_user)", Auth.NO_CHECK_FOUND, ""),
        (", user: User = Depends(must_have_user)", Auth.AUTHENTICATED, ""),
        (", user: User = Depends(admin)", Auth.ROLE_BASED, "is_superuser"),
        (
            ', user: User = Depends(require_role("editor", "owner"))',
            Auth.ROLE_BASED,
            "editor OR owner",
        ),
        (", _=Depends(allow_staff)", Auth.ROLE_BASED, "staff OR admin"),
        (
            ', user: User = Security(get_current_user, scopes=["items"])',
            Auth.ROLE_BASED,
            "scope:items",
        ),
        (", user=Depends(require_login)", Auth.UNKNOWN, ""),
    ],
)
def test_parameter_dependencies(run: Analyze, params: str, expected: Auth, roles: str) -> None:
    row = fastapi(run, params)
    assert (row.auth_status, row.roles) == (expected, roles)
    assert row.auth_evidence or expected is Auth.NO_CHECK_FOUND


@pytest.mark.parametrize("place", ["mark", "router", "app", "include"])
def test_dependencies_apply_from_every_level(run: Analyze, place: str) -> None:
    text = "dependencies=[Depends(admin)]"
    given = {place: f", {text}" if place in ("mark", "include") else text}
    row = fastapi(run, **given)
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, "is_superuser")


def test_a_scheme_alone_only_proves_that_a_credential_was_sent(run: Analyze) -> None:
    row = fastapi(run, ", token=Depends(bearer)")
    assert row.auth_status is Auth.AUTHENTICATED
    assert "presence" in " ".join(row.reasons)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("return session.get(Item, item_id)", Own.NOT_FOUND),
        (
            "return session.exec(select(Item).where(Item.id == item_id, Item.owner_id == user.id)).first()",
            Own.FOUND,
        ),
        (
            "return session.query(Item).filter(Item.owner_id == user.id).filter(Item.id == item_id).first()",
            Own.FOUND,
        ),
        ("return next(i for i in user.items if i.id == item_id)", Own.FOUND),
        # The body of the function is not in the tree.
        ("return service.load_for(item_id, user)", Own.UNKNOWN),
        ("return external_policy(item_id, user)", Own.UNKNOWN),
    ],
)
def test_ownership_queries(run: Analyze, body: str, expected: Own) -> None:
    row = fastapi(run, ", user: CurrentUser", body)
    assert row.ownership is expected, (row.reasons, row.ownership_evidence)


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("item.owner_id != user.id", Own.FOUND),
        ("not user.is_superuser and item.owner_id != user.id", Own.FOUND),
        ("item is None", Own.NOT_FOUND),
        ("user.role != 'admin'", Own.NOT_FOUND),
        ("item.owner_id == user.id", Own.NOT_FOUND),
    ],
)
def test_ownership_conditions(run: Analyze, condition: str, expected: Own) -> None:
    body = f"""item = session.get(Item, item_id)
    if {condition}:
        raise HTTPException(status_code=403)
    return item"""
    row = fastapi(run, ", user: CurrentUser", body)
    assert row.ownership is expected, (row.reasons, row.ownership_evidence)


def test_ownership_inside_a_dependency(run: Analyze) -> None:
    row = fastapi(run, ", item: Item = Depends(own_item)", "return item")
    assert (row.auth_status, row.ownership) == (Auth.AUTHENTICATED, Own.FOUND)
    assert row.ownership_evidence[0].file == "app/deps.py"


def test_body_model_fields_are_object_ids(run: Analyze) -> None:
    row = fastapi(run, ", move: Move", "return session.get(Item, move.item_id)")
    assert [p.label for p in row.id_params] == ["path:item_id", "body:item_id"]
