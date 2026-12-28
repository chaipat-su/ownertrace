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

def require_permissions(*required: str):
    wanted = frozenset(required)
    async def dependency(user: CurrentUser) -> None:
        if user.is_superuser or wanted <= user.permissions:
            return
        raise HTTPException(status_code=403)
    return Depends(dependency)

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
from app.deps import must_have_user, own_item, require_permissions, require_role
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


def test_a_function_that_returns_the_finished_dependency(run: Analyze) -> None:
    row = fastapi(run, mark=', dependencies=[require_permissions("item.read")]')
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, "is_superuser OR item.read")


def test_an_unread_entry_of_dependencies_is_unknown(run: Analyze) -> None:
    row = fastapi(run, mark=", dependencies=[require_login()]")
    assert row.auth_status is Auth.UNKNOWN
    assert row.reasons


def service(run: Analyze, files: dict[str, str], handler: str, path: str) -> Row:
    return run(files, "python_fastapi", handler, "GET", path)


CUSTOM_ROUTER = {
    "app/routing.py": "from fastapi import APIRouter\nclass Router(APIRouter):\n    pass\n",
    "app/auth.py": """
from fastapi import Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordBearer
from app.context import Context
scheme = OAuth2PasswordBearer(tokenUrl="login")

def load_login(token: str = Depends(scheme)):
    return decode(token)

class CheckPermission:
    def __init__(self, permission: str) -> None:
        self.permission = permission
    def __call__(self, request: Request) -> bool:
        granted = Context.get_current_user().permissions
        if "*" in granted:
            return True
        if isinstance(self.permission, str) and self.permission in granted:
            return True
        raise PermissionException("no")

class Scope:
    def __call__(self, request: Request):
        user = Context.get_current_user()
        conditions = []
        conditions.append(Order.dept_id == user.dept_id)
        return or_(*conditions)

def Permission(name: str):
    return Depends(CheckPermission(name))

def Login(exclude_routes: list[str] | None = None):
    return Depends(load_login)

def DataScope():
    return Depends(Scope())
""",
    "app/context.py": """
class Context:
    @staticmethod
    def get_current_user():
        return _user.get()
""",
    "app/main.py": """
from fastapi import FastAPI
from app.orders import router
app = FastAPI()
app.include_router(router)
""",
    "app/orders.py": """
from app.auth import DataScope, Login, Permission
from app.routing import Router
router = Router(prefix="/orders", dependencies=[Login({exclude})])

@router.get("/{{order_id}}", dependencies=[Permission("order:read")])
async def read(order_id: int, db: Session, scope=DataScope()):
    return await OrderService.find(db, order_id, scope)

class OrderService:
    @classmethod
    async def find(cls, db, order_id, scope):
        return await cls._load(db, order_id, scope)
    @classmethod
    async def _load(cls, db, order_id, scope):
        return (await db.execute(select(Order).where(Order.id == order_id, scope))).first()
""",
}


@pytest.mark.parametrize(
    ("exclude", "auth", "roles"),
    [
        ("", Auth.ROLE_BASED, "* OR order:read"),
        ('exclude_routes=["/other"]', Auth.ROLE_BASED, "* OR order:read"),
        # The exception list covers this path. The permission is still required.
        ('exclude_routes=["/orders/{{order_id}}"]', Auth.ROLE_BASED, "* OR order:read"),
    ],
)
def test_router_subclass_and_permission_objects(
    run: Analyze, exclude: str, auth: Auth, roles: str
) -> None:
    files = {**CUSTOM_ROUTER}
    files["app/orders.py"] = files["app/orders.py"].format(exclude=exclude.replace("{{", "{"))
    files["app/orders.py"] = files["app/orders.py"].replace("}}", "}")
    row = service(run, files, "read", "/orders/{order_id}")
    assert row.auth_status is auth, row.reasons
    assert row.roles == roles
    assert any("exception" in r for r in row.reasons) == ("order_id" in exclude)
    # The condition that limits rows to the department comes from a dependency.
    assert row.ownership is Own.FOUND, row.reasons


def test_a_router_made_inside_a_function(run: Analyze) -> None:
    files = {
        "app/items.py": """
from fastapi import APIRouter
def make_router() -> APIRouter:
    router = APIRouter()
    @router.get("/items")
    async def listing():
        return []
    return router
""",
        "app/main.py": """
from fastapi import Depends, FastAPI
from app.deps import admin
from app.items import make_router
def make_app() -> FastAPI:
    app = FastAPI()
    app.include_router(make_router(), dependencies=[Depends(admin)])
    return app
""",
        "app/deps.py": DEPS,
    }
    row = service(run, files, "listing", "/items")
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, "is_superuser")


def test_a_router_that_never_reaches_the_app_is_unknown(run: Analyze) -> None:
    text = "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/x')\ndef x():\n    return 1\n"
    row = service(run, {"app/x.py": text}, "x", "/x")
    assert row.auth_status is Auth.UNKNOWN
    assert any("reaches the application" in r for r in row.reasons)


def test_an_id_whose_use_is_lost_is_unknown(run: Analyze) -> None:
    row = fastapi(run, ", user: CurrentUser", "return registry[item_id]")
    assert row.ownership is Own.UNKNOWN
    assert any("no use in a data access" in r for r in row.reasons)


def test_refusing_to_act_on_oneself_is_not_an_ownership_check(run: Analyze) -> None:
    body = """if user.id == item_id:
        return failure("you cannot delete yourself")
    return session.delete(Item, item_id)"""
    assert fastapi(run, ", user: CurrentUser", body).ownership is Own.NOT_FOUND


MIDDLEWARE_APP = {
    "app/main.py": """
from fastapi import FastAPI
from starlette.middleware.authentication import AuthenticationMiddleware
from app.api import top
def create():
    app = FastAPI()
    app.add_middleware(AuthenticationMiddleware, backend=Backend())
    app.include_router(router=top)
    return app
""",
    "app/api.py": """
from fastapi import APIRouter
from app.items import router
top = APIRouter()
top.include_router(router=router)
""",
    "app/auth.py": """
from typing import Annotated
from fastapi import Depends, Request
from fastapi.security import HTTPBearer
from app import errors

def verify(request: Request, token: Annotated[str, Depends(HTTPBearer())]) -> str:
    if isinstance(request.user, Anonymous):
        raise errors.TokenError
    return token

NeedsLogin = Depends(verify)
type Token = Annotated[str, NeedsLogin]

def both(request: Request, _token: Token) -> None:
    if not request.user.is_admin or not request.user.is_staff:
        raise errors.AuthorizationError

NeedsBoth = Depends(both)
""",
    "app/errors.py": "class TokenError(Exception): ...\nclass AuthorizationError(Exception): ...\n",
    "app/items.py": """
from fastapi import APIRouter
from app.auth import NeedsBoth, NeedsLogin, Token
router = APIRouter()
@router.get("/plain")
def plain(): return 1
@router.get("/alias")
def alias(token: Token): return 1
@router.get("/both", dependencies=[NeedsBoth])
def both_needed(): return 1
""",
}


@pytest.mark.parametrize(
    ("handler", "expected", "roles"),
    [
        # The middleware may refuse, and its rules are not in the source tree.
        ("plain", Auth.UNKNOWN, ""),
        ("alias", Auth.AUTHENTICATED, ""),
        # "not admin or not staff" refuses, so both are needed.
        ("both_needed", Auth.ROLE_BASED, "is_admin AND is_staff"),
    ],
)
def test_type_aliases_and_errors_raised_as_classes(
    run: Analyze, handler: str, expected: Auth, roles: str
) -> None:
    row = service(run, MIDDLEWARE_APP, handler, "/x")
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons


def test_a_router_included_by_keyword_reaches_the_application(run: Analyze) -> None:
    files = {**MIDDLEWARE_APP}
    lines = files["app/main.py"].splitlines()
    files["app/main.py"] = "\n".join(x for x in lines if "add_middleware" not in x)
    assert service(run, files, "plain", "/plain").auth_status is Auth.NO_CHECK_FOUND
    files["app/main.py"] = files["app/main.py"].replace("    app.include_router(router=top)\n", "")
    assert service(run, files, "plain", "/plain").auth_status is Auth.UNKNOWN


SINGLETON = {
    "app/main.py": """
from fastapi import FastAPI
from app.docs import router
app = FastAPI()
app.include_router(router)
""",
    "app/auth.py": """
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from app.users import Users, ENABLE_TOKENS
scheme = OAuth2PasswordBearer(tokenUrl="login")
def get_current_user(token: str = Depends(scheme)):
    user = Users.by_id(decode(token).sub)
    if user is None:
        raise HTTPException(401)
    return user
def tokens_enabled():
    if not ENABLE_TOKENS:
        raise HTTPException(403, "Tokens are disabled.")
""",
    "app/users.py": """
ENABLE_TOKENS = True
class User(Base):
    id = Column(Text)
class UserTable:
    def by_id(self, user_id):
        return session.execute(select(User).where(User.id == user_id)).scalar()
Users = UserTable()
""",
    "app/store.py": """
class Doc(Base):
    id = Column(Text)
    owner_id = Column(Text)
class DocTable:
    def by_id(self, id):
        return session.get(Doc, id)
    def of_user(self, id, user_id):
        return session.execute(select(Doc).filter_by(id=id, owner_id=user_id)).scalar()
    def listed(self, id, options):
        query = select(Doc).where(Doc.id == id)
        user_id = options.get("user_id")
        return session.execute(query.where(Doc.owner_id == user_id)).scalar()
Docs = DocTable()
""",
    "app/docs.py": """
from fastapi import APIRouter, Depends, HTTPException
from app.auth import get_current_user, tokens_enabled
from app.events import publish
from app.store import Docs
router = APIRouter()

@router.get("/open/{doc_id}")
def open_doc(doc_id: str, user=Depends(get_current_user)):
    doc = Docs.by_id(doc_id)
    publish("doc.read", user, doc_id)
    return doc

@router.get("/own/{doc_id}")
def own_doc(doc_id: str, user=Depends(get_current_user)):
    return Docs.of_user(doc_id, user.id)

@router.get("/listed/{doc_id}")
def listed_doc(doc_id: str, user=Depends(get_current_user)):
    return Docs.listed(doc_id, {"user_id": user.id})

@router.get("/dropped/{doc_id}")
def dropped_doc(doc_id: str, user=Depends(get_current_user)):
    doc = Docs.by_id(doc_id)
    if doc and doc.owner_id != user.id:
        doc = None
    return doc

@router.get("/late/{doc_id}")
def late_doc(doc_id: str, user=Depends(get_current_user)):
    from app.grants import Grants
    if not Grants.allowed(doc_id, user.id):
        raise HTTPException(403)
    return Docs.by_id(doc_id)

@router.get("/flags/{doc_id}")
def flags_doc(doc_id: str, user=Depends(get_current_user)):
    doc = Docs.by_id(doc_id)
    if (doc.archived is not None) == bool(user.id):
        raise HTTPException(409)
    return doc

@router.get("/setting/{doc_id}", dependencies=[Depends(tokens_enabled)])
def setting_doc(doc_id: str):
    return Docs.by_id(doc_id)

@router.get("/unknown/{doc_id}")
def unknown_doc(doc_id: str, user=Depends(get_current_user)):
    from outside import policy
    return policy.apply(doc_id, user.id)
""",
    "app/events.py": """
from app.users import Users
def publish(name, actor, subject_id):
    sender = Users.by_id(actor.id)
    sink.handle_event(name, sender, subject_id)
""",
    "app/grants.py": """
class Grant(Base):
    doc_id = Column(Text)
    user_id = Column(Text)
class GrantTable:
    def allowed(self, doc_id, user_id):
        return session.execute(select(Grant).filter_by(doc_id=doc_id, user_id=user_id)).scalar()
Grants = GrantTable()
""",
}


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        # An event about the request neither checks nor hides anything.
        ("open", Own.NOT_FOUND),
        ("own", Own.FOUND),
        ("listed", Own.FOUND),
        ("dropped", Own.FOUND),
        ("late", Own.FOUND),
        ("flags", Own.NOT_FOUND),
        ("unknown", Own.UNKNOWN),
    ],
)
def test_objects_made_in_another_module_are_followed(
    run: Analyze, name: str, expected: Own
) -> None:
    row = service(run, SINGLETON, f"{name}_doc", f"/{name}/{{doc_id}}")
    assert (row.auth_status, row.ownership) == (Auth.AUTHENTICATED, expected), row.reasons


def test_a_setting_that_closes_a_route_is_not_a_login(run: Analyze) -> None:
    row = service(run, SINGLETON, "setting_doc", "/setting/{doc_id}")
    assert row.auth_status is Auth.NO_CHECK_FOUND


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("return Response('Invalid request origin', status_code=403)", Auth.NO_CHECK_FOUND),
        ("return Response('No valid token', status_code=403)", Auth.UNKNOWN),
    ],
)
def test_middleware_that_refuses(run: Analyze, line: str, expected: Auth) -> None:
    files = {
        **SINGLETON,
        "app/main.py": f"""
from fastapi import FastAPI
from app.docs import router
class Gate:
    async def dispatch(self, request, call_next):
        if self.odd(request):
            {line}
        return await call_next(request)
app = FastAPI()
app.add_middleware(Gate)
app.include_router(router)
""",
    }
    assert service(run, files, "setting_doc", "/setting/{doc_id}").auth_status is expected


VIEWS = {
    "app/base.py": """
from fastapi import Depends, HTTPException
from .auth import current_user
class Repository:
    def __init__(self, session, model):
        self.session = session
        self.model = model
class GroupRepository(Repository):
    def __init__(self, session, model, *, group_id=None):
        super().__init__(session, model)
        self._group_id = group_id or None
    @property
    def group_id(self): return self._group_id
    def get_one(self, value):
        filters = {"id": value}
        if self.group_id:
            filters["group_id"] = self.group_id
        return self.session.query(self.model).filter_by(**filters).one()
    def anyone(self, value):
        return self.session.query(self.model).filter_by(id=value).one()
class AuditedRepository(GroupRepository):
    def get_one(self, value):
        return super().get_one(value)
class Http[Schema]:
    def __init__(self, repo): self.repo = repo
    def get_one(self, value): return self.repo.get_one(value)
class UserController:
    user: User = Depends(current_user)
    session: Session = Depends(open_session)
""",
    "app/auth.py": """
from fastapi import Depends, HTTPException
def current_user(token: str = Depends(OAuth2PasswordBearer(tokenUrl="t")), session=None) -> User:
    user = session.query(User).filter_by(token=token).first()
    if not user: raise HTTPException(401)
    return user
class RequirePermission:
    def __init__(self, permission): self.permission = permission
    def __call__(self, user: User = Depends(current_user)):
        if not allowed(user, self.permission): raise HTTPException(403)
def require(permission): return Depends(RequirePermission(permission))
class Service:
    def superuser(self, user):
        if not user.is_active or not user.is_superuser: return None
        return user
def superuser(user: User = Depends(current_user)):
    found = service().superuser(user)
    if found is None: raise HTTPException(status_code=403)
    return found
class AdminRouter(APIRouter):
    def __init__(self, **kwargs):
        super().__init__(dependencies=[Depends(superuser)], **kwargs)
""",
}


def view(run: Analyze, body: str, mark: str = "", base: str = "UserController") -> Row:
    main = f"""
from fastapi import Depends, FastAPI
from .auth import require, AdminRouter, superuser
from .base import AuditedRepository, GroupRepository, Http, UserController
router = {"AdminRouter()" if base == "admin" else "APIRouter()"}
@controller(router)
class ItemController({"UserController" if base == "admin" else base}):
    @cached_property
    def repo(self): return AuditedRepository(self.session, Item, group_id=self.user.group_id)
    @property
    def http(self) -> Http[ItemOut]: return Http[ItemOut](self.repo)
    @router.get("/items/{{item_id}}"{mark})
    def read(self, item_id: int):
        {body}
app = FastAPI()
app.include_router(router)
"""
    files = {**VIEWS, "app/main.py": main, "app/__init__.py": ""}
    return run(files, "python_fastapi", "read", "GET", "/items/{item_id}")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        # Through a property, a generic wrapper, super() and two constructors.
        ("return self.http.get_one(item_id)", Own.FOUND),
        ("return self.repo.get_one(item_id)", Own.FOUND),
        ("return self.repo.anyone(item_id)", Own.NOT_FOUND),
        ("return self.plugin.run(item_id, self.user)", Own.UNKNOWN),
    ],
)
def test_ownership_in_a_class_based_view(run: Analyze, body: str, expected: Own) -> None:
    row = view(run, body)
    assert row.auth_status is Auth.AUTHENTICATED
    assert row.ownership is expected, row.reasons


def test_access_of_a_class_based_view(run: Analyze) -> None:
    body = "return self.repo.anyone(item_id)"
    assert view(run, body, base="Plain").auth_status is Auth.NO_CHECK_FOUND
    row = view(run, body, mark=', dependencies=[require("item:read")]')
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, "item:read")
    # The dependency gets None from a service for everybody but superusers.
    row = view(run, body, mark=", dependencies=[Depends(superuser)]")
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, "superuser")
    assert view(run, body, base="admin").auth_status is Auth.ROLE_BASED


def test_a_nested_function_that_calls_itself(run: Analyze) -> None:
    body = """def visit(node):
        for child in node: visit(child)
    visit(tree)
    return session.get(Item, item_id)"""
    assert fastapi(run, body=body).ownership is Own.NOT_FOUND


PERMISSIONS = """
from fastapi import Depends, HTTPException, Request
from .deps import current_user
class BasePermission:
    error_code = 403
    def allowed(self, request): ...
    def __init__(self, request: Request):
        self.user = current_user(request)
        if not self.allowed(request): raise HTTPException(status_code=self.error_code)
class StaffPermission(BasePermission):
    def allowed(self, request): return self.user.role == "staff"
class ItemEditPermission(BasePermission):
    def allowed(self, request):
        item = load(request.path_params["item_id"])
        return item.owner_email == self.user.email
class PermissionsDependency:
    def __init__(self, classes): self.classes = classes
    def __call__(self, request: Request):
        for permission in self.classes: permission(request)
"""


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("StaffPermission", Own.NOT_FOUND),
        # The class reads the ID on its own, so the tool must not say that nothing checks it.
        ("ItemEditPermission", Own.UNKNOWN),
    ],
)
def test_permission_classes(run: Analyze, name: str, expected: Own) -> None:
    main = f"""
from fastapi import Depends, FastAPI
from .permissions import PermissionsDependency, StaffPermission, ItemEditPermission
app = FastAPI()
@app.get("/items/{{item_id}}", dependencies=[Depends(PermissionsDependency([{name}]))])
def read(item_id: int): return session.get(Item, item_id)
"""
    files = {"app/__init__.py": "", "app/deps.py": DEPS, "app/permissions.py": PERMISSIONS}
    row = run({**files, "app/main.py": main}, "python_fastapi", "read", "GET", "/items/{item_id}")
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, name)
    assert row.ownership is expected, row.reasons


def subject(run: Analyze, handler: str, method: str = "GET", path: str = "/items/{item_id}") -> Row:
    files = {
        "app/__init__.py": "",
        # Two modules that import a name from each other must not hang the tool.
        "app/a.py": "from .b import Loop\nfrom .b import Reader\n",
        "app/b.py": "from .a import Loop\nfrom .auth import Reader\n",
        "app/auth.py": """
from typing import Annotated
from fastapi import Depends
from sso import Authenticator
def _allow(*scopes): return Depends(Authenticator(scopes))
Reader = Annotated[Subject, _allow("read")]
""",
        "app/schemas.py": """
from pydantic import BaseModel
class ByOrder(BaseModel):
    order_id: int
class ByGift(BaseModel):
    gift_id: int
Create = ByOrder | ByGift
""",
        "app/repo.py": """
class Base:
    def __init__(self, session): self.session = session
    @classmethod
    def of(cls, session): return cls(session)
class Items(Base):
    def owned(self, value, user_id):
        return self.session.query(Item).filter(Item.id == value, Item.user_id == user_id).one()
""",
        "app/main.py": f"""
from fastapi import FastAPI, Request
from .a import Loop, Reader
from .repo import Items
from .schemas import Create
app = FastAPI()
{handler}
""",
    }
    return run(files, "python_fastapi", "read", method, path)


def test_a_login_library_that_is_not_in_the_tree(run: Analyze) -> None:
    row = subject(
        run,
        '@app.get("/items/{item_id}")\n'
        "def read(item_id: int, who: Reader, x: Loop):\n"
        "    return Items.of(session).owned(item_id, who.id)",
    )
    # What it demands cannot be read, but the query is still limited to the login.
    assert (row.auth_status, row.ownership) == (Auth.UNKNOWN, Own.FOUND), row.reasons


def test_an_id_that_is_read_from_the_request(run: Analyze) -> None:
    row = subject(
        run,
        '@app.get("/items/{item_id}")\n'
        "def read(request: Request):\n"
        '    return session.get(Item, request.path_params["item_id"])',
    )
    assert row.ownership is Own.NOT_FOUND, row.reasons


def test_a_body_that_is_one_of_several_models(run: Analyze) -> None:
    row = subject(
        run,
        '@app.post("/orders")\n'
        "def read(body: Create):\n"
        "    return session.get(Order, body.order_id or body.gift_id)",
        "POST",
        "/orders",
    )
    assert {p.label for p in row.id_params} == {"body:order_id", "body:gift_id"}
    assert row.ownership is Own.NOT_FOUND


def starlette(run: Analyze, mark: str, ending: str, setup: str = "configure(app)") -> Row:
    files = {
        "app/main.py": f"""
from fastapi import FastAPI
from app.setup import configure
app = FastAPI()
def start():
    {setup}
""",
        "app/setup.py": f"""
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.authentication import AuthenticationBackend
from app.routes import router
class Backend(AuthenticationBackend):
    async def authenticate(self, request):
        token = request.headers.get("Authorization")
        if token == "bad":
            raise HTTPException(status_code=401)
        {ending}
def configure(application):
    application.include_router(router)
    application.add_middleware(AuthenticationMiddleware, backend=Backend())
""",
        "app/routes.py": f"""
from fastapi import APIRouter, Request
from starlette.authentication import requires
router = APIRouter()
@router.get("/items/{{item_id}}")
{mark}
def read(request: Request, item_id: int):
    return session.get(Item, item_id)
""",
    }
    return run(files, "python_fastapi", "read", "GET", "/items/{item_id}")


NOBODY = "return AuthCredentials(), UnauthenticatedUser()"


@pytest.mark.parametrize(
    ("mark", "ending", "expected", "roles"),
    [
        ('@requires(["authenticated"])', NOBODY, Auth.AUTHENTICATED, ""),
        ('@requires("premium")', NOBODY, Auth.ROLE_BASED, "scope:premium"),
        ("@requires(SCOPES)", NOBODY, Auth.UNKNOWN, ""),
        # The middleware only says who is calling and refuses nobody.
        ("", NOBODY, Auth.NO_CHECK_FOUND, ""),
        ("", "return await self.lookup(token)", Auth.UNKNOWN, ""),
    ],
)
def test_starlette_authentication(
    run: Analyze, mark: str, ending: str, expected: Auth, roles: str
) -> None:
    row = starlette(run, mark, ending)
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons


def test_routes_added_by_a_function_that_nobody_calls(run: Analyze) -> None:
    row = starlette(run, "", NOBODY, "pass")
    assert row.auth_status is Auth.UNKNOWN
    assert any("reaches the application" in r for r in row.reasons)


@pytest.mark.parametrize(
    ("condition", "own", "noted"),
    [
        ("await actor.is_member(item.team_id)", Own.FOUND, True),
        ("actor.is_owner", Own.NOT_FOUND, True),
    ],
)
def test_a_policy_and_a_provider_object(
    run: Analyze, condition: str, own: Own, noted: bool
) -> None:
    files = {
        "app/main.py": f"""
from fastapi import FastAPI, Security
from app.security import auth
from app.models import Item, User
app = FastAPI()
class ItemPolicy:
    @classmethod
    def read(cls, item: Item):
        async def is_allowed(actor: User) -> bool:
            return {condition}
        return is_allowed
async def authorize(actor: User, action):
    if not await action(actor):
        raise ForbiddenError()
@app.get("/items/{{item_id}}")
async def read(item_id: int, db: Db, me: User = Security(auth.get_current_user)):
    item = await Item.get_by(db, id=item_id)
    await authorize(me, ItemPolicy.read(item))
    return item
""",
        "app/security.py": """
from fastapi import Depends
from fastapi.security import APIKeyHeader
class KeyBackend:
    scheme = APIKeyHeader(name="X-Key", auto_error=False)
class Provider:
    @classmethod
    def create(cls):
        return Provider()
    async def get_current_user(self, key: str = Depends(KeyBackend.scheme)) -> "User":
        user = await self.find(key)
        if not user:
            raise UnauthorizedError()
        return user
auth = Provider.create()
""",
        "app/models.py": """
class Base(DeclarativeBase):
    @classmethod
    async def get_by(cls, db: Db, **conditions):
        return (await db.execute(select(cls).filter_by(**conditions))).scalar_one_or_none()
class Item(Base):
    team_id: Mapped[int]
class Member(Base):
    user_id: Mapped[int]
class User(Base):
    async def is_member(self, team_id: int) -> bool:
        return await Member.get_by(self.session, team_id=team_id, user_id=self.id) is not None
""",
    }
    row = run(files, "python_fastapi", "read", "GET", "/items/{item_id}")
    assert (row.auth_status, row.ownership) == (Auth.AUTHENTICATED, own), row.reasons
    assert any("authorize() in the handler" in r for r in row.reasons) is noted
