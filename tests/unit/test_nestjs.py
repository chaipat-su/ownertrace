"""NestJS guards, metadata, middleware and ownership."""

import pytest
from conftest import Analyze

from ownertrace.core.model import AuthStatus as Auth
from ownertrace.core.model import OwnershipStatus as Own
from ownertrace.core.model import Row

GUARDS = """
import { CanActivate, SetMetadata, applyDecorators, createParamDecorator, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
export const IS_PUBLIC = 'isPublic';
export const Public = () => SetMetadata(IS_PUBLIC, true);
export const Roles = (...roles: string[]) => SetMetadata('roles', roles);
export enum Role { Admin = 'admin', Staff = 'staff' }
export const CurrentUser = createParamDecorator((d, ctx) => ctx.switchToHttp().getRequest().user);
export class JwtAuthGuard extends AuthGuard('jwt') {
  constructor(private reflector: Reflector) { super(); }
  canActivate(context) {
    const open = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC, [context.getHandler()]);
    if (open) { return true; }
    return super.canActivate(context);
  }
}
export class OptionalGuard extends AuthGuard('jwt') { handleRequest(err, user) { return user; } }
export class RolesGuard implements CanActivate {
  constructor(private reflector: Reflector) {}
  canActivate(context) {
    const roles = this.reflector.get<string[]>('roles', context.getHandler());
    if (!roles) { return true; }
    return roles.includes(context.switchToHttp().getRequest().user.role);
  }
}
export class TokenGuard implements CanActivate {
  canActivate(context) {
    const request = context.switchToHttp().getRequest();
    if (!request.headers.authorization) { throw new UnauthorizedException(); }
    return true;
  }
}
export class OwnerGuard implements CanActivate {
  constructor(private orders: OrdersService) {}
  async canActivate(context) {
    const request = context.switchToHttp().getRequest();
    const order = await this.orders.byId(request.params.id);
    return order.ownerId === request.user.id;
  }
}
export class OddGuard implements CanActivate { canActivate(context) { return decide(context); } }
export function Auth(...roles: Role[]) {
  return applyDecorators(Roles(...roles), UseGuards(JwtAuthGuard, RolesGuard));
}
"""
SERVICE = """
export class OrdersService {
  constructor(private readonly repo: Repository<Order>, private prisma: PrismaService) {}
  byId(id: string) { return this.repo.findOne({ where: { id } }); }
  mine(id: string, userId: string) { return this.repo.findOne({ where: { id, owner: { id: userId } } }); }
  async strict(id: string, userId: string) {
    const order = await this.byId(id);
    if (order.ownerId !== userId) { throw new ForbiddenException(); }
    return order;
  }
  assign(id: string, userId: string) { return this.prisma.order.update({ where: { id }, data: { userId } }); }
}
"""
CONTROLLER = """
import {{ Controller, Get, Param, Req, UseGuards }} from '@nestjs/common';
import {{ AuthGuard }} from '@nestjs/passport';
import {{ Auth, CurrentUser, JwtAuthGuard, OddGuard, OptionalGuard, OwnerGuard, Public }} from './guards';
import {{ Role, Roles, RolesGuard, TokenGuard }} from './guards';
import {{ ThrottlerGuard }} from '@nestjs/throttler';
import {{ PolicyGuard }} from '@company/policy';
import {{ OrdersService }} from './orders.service';

@Controller('orders')
export class OrdersController {{
  constructor(private readonly orders: OrdersService) {{}}
  {marks}
  @Get(':id')
  find(@Param('id') id: string, @CurrentUser() user, @Req() req) {{ {body} }}
}}
"""


def nest(
    run: Analyze, marks: str = "", body: str = "return this.orders.byId(id);", module: str = ""
) -> Row:
    files = {
        "src/guards.ts": GUARDS,
        "src/orders.service.ts": SERVICE,
        "src/orders.controller.ts": CONTROLLER.format(marks=marks, body=body),
        "src/app.module.ts": module or "export class AppModule {}",
    }
    return run(files, "ts_nestjs", "OrdersController.find", "GET", "/api/orders/:id")


@pytest.mark.parametrize(
    ("marks", "expected", "roles"),
    [
        ("", Auth.NO_CHECK_FOUND, ""),
        ("@UseGuards(AuthGuard('jwt'))", Auth.AUTHENTICATED, ""),
        ("@UseGuards(AuthGuard(['jwt', 'anonymous']))", Auth.PUBLIC, ""),
        ("@UseGuards(JwtAuthGuard)", Auth.AUTHENTICATED, ""),
        ("@Public() @UseGuards(JwtAuthGuard)", Auth.PUBLIC, ""),
        ("@UseGuards(OptionalGuard)", Auth.PUBLIC, ""),
        ("@UseGuards(TokenGuard)", Auth.AUTHENTICATED, ""),
        (
            "@Roles(Role.Admin, 'x') @UseGuards(JwtAuthGuard, RolesGuard)",
            Auth.ROLE_BASED,
            "admin OR x",
        ),
        ("@UseGuards(JwtAuthGuard, RolesGuard)", Auth.AUTHENTICATED, ""),
        # Roles without a guard that reads them do nothing.
        ("@Roles(Role.Admin) @UseGuards(JwtAuthGuard)", Auth.AUTHENTICATED, ""),
        ("@Auth(Role.Staff)", Auth.ROLE_BASED, "staff"),
        ("@UseGuards(OddGuard)", Auth.UNKNOWN, ""),
        ("@UseGuards(PolicyGuard)", Auth.UNKNOWN, ""),
        ("@UseGuards(ThrottlerGuard)", Auth.NO_CHECK_FOUND, ""),
    ],
)
def test_guards(run: Analyze, marks: str, expected: Auth, roles: str) -> None:
    row = nest(run, marks)
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons


def test_global_guard(run: Analyze) -> None:
    module = """
    import { JwtAuthGuard } from './guards';
    @Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })
    export class AppModule {}
    """
    assert nest(run, module=module).auth_status is Auth.AUTHENTICATED
    assert nest(run, "@Public()", module=module).auth_status is Auth.PUBLIC


@pytest.mark.parametrize(
    ("routes", "expected"),
    [
        ("forRoutes('orders/:id')", Auth.AUTHENTICATED),
        ("forRoutes('*')", Auth.AUTHENTICATED),
        ("forRoutes(OrdersController)", Auth.AUTHENTICATED),
        ("forRoutes({ path: 'orders/*', method: RequestMethod.GET })", Auth.AUTHENTICATED),
        ("forRoutes({ path: 'orders/:id', method: RequestMethod.POST })", Auth.NO_CHECK_FOUND),
        ("exclude('orders/:id').forRoutes('*')", Auth.NO_CHECK_FOUND),
        ("forRoutes(computed())", Auth.UNKNOWN),
    ],
)
def test_middleware(run: Analyze, routes: str, expected: Auth) -> None:
    module = f"""
    import {{ OrdersController }} from './orders.controller';
    export class LoginMiddleware {{
      use(req, res, next) {{ if (!req.headers.authorization) throw new UnauthorizedException(); next(); }}
    }}
    export class AppModule {{
      configure(consumer) {{ consumer.apply(LoginMiddleware).{routes}; }}
    }}
    """
    assert nest(run, module=module).auth_status is expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("return this.orders.byId(id);", Own.NOT_FOUND),
        ("return this.orders.mine(id, user.id);", Own.FOUND),
        ("return this.orders.mine(id, req.user.id);", Own.FOUND),
        ("return this.orders.strict(id, user.id);", Own.FOUND),
        # The user is written to the row. It does not select the row.
        ("return this.orders.assign(id, user.id);", Own.NOT_FOUND),
        ("return this.policy.decide(id, user);", Own.UNKNOWN),
    ],
)
def test_ownership(run: Analyze, body: str, expected: Own) -> None:
    row = nest(run, "@UseGuards(JwtAuthGuard)", body)
    assert row.ownership is expected, (row.reasons, row.ownership_evidence)


def test_ownership_in_a_guard(run: Analyze) -> None:
    row = nest(run, "@UseGuards(JwtAuthGuard, OwnerGuard)")
    assert (row.auth_status, row.ownership) == (Auth.AUTHENTICATED, Own.FOUND)
    assert row.ownership_evidence[0].file == "src/guards.ts"


COMPOSED = """
import { Reflector, applyDecorators, createParamDecorator, Param, UseGuards } from '@nestjs/common';
import { AuthGuard as PassportGuard, type IAuthGuard } from '@nestjs/passport';
import { AuthUserInterceptor } from './interceptor.ts';
export const Roles = Reflector.createDecorator<string[]>({ key: 'roles' });
export function JwtGuard(options?: { public: boolean }) {
  const strategies = ['jwt'];
  if (options?.public) { strategies.push('public'); }
  return PassportGuard(strategies);
}
export class RolesGuard {
  constructor(private reflector: Reflector) {}
  canActivate(context) {
    const roles = this.reflector.get(Roles, context.getHandler());
    if (!roles?.length) { return true; }
    return roles.includes(context.switchToHttp().getRequest().user.role);
  }
}
export function Auth(roles: string[] = [], options?: { public: boolean }) {
  const isPublic = options?.public;
  return applyDecorators(Roles(roles), UseGuards(JwtGuard({ public: isPublic }), RolesGuard));
}
export function AuthUser() {
  return createParamDecorator((_d, ctx) => ctx.switchToHttp().getRequest().user)();
}
export function UUIDParam(name: string) { return Param(name, new ParseUUIDPipe()); }
"""


@pytest.mark.parametrize(
    ("mark", "expected", "roles"),
    [
        ("@Auth([Role.User])", Auth.ROLE_BASED, "user"),
        ("@Auth([Role.User, Role.Admin])", Auth.ROLE_BASED, "user OR admin"),
        ("@Auth([])", Auth.AUTHENTICATED, ""),
        ("@Auth([], { public: true })", Auth.NO_CHECK_FOUND, ""),
    ],
)
def test_composed_decorators(run: Analyze, mark: str, expected: Auth, roles: str) -> None:
    files = {
        "src/http.decorators.ts": COMPOSED,
        "src/role.ts": "export enum Role { User = 'user', Admin = 'admin' }",
        "src/orders.controller.ts": f"""
import {{ Controller, Get }} from '@nestjs/common';
import {{ Role }} from './role.ts';
import {{ Auth, AuthUser, UUIDParam }} from './http.decorators.js';
@Controller('orders')
export class OrdersController {{
  constructor(private repo: Repository<Order>) {{}}
  {mark}
  @Get(':id')
  async find(@UUIDParam('id') id: string, @AuthUser() user: User) {{
    const order = await this.repo.createQueryBuilder('o').where('o.id = :id', {{ id }}).getOne();
    if (order.userId !== user.id) {{ throw new ForbiddenException(); }}
    return order;
  }}
}}
""",
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons
    assert row.ownership is Own.FOUND, row.reasons
    # The evidence is the line where the controller applies the decorator.
    for place in row.auth_evidence[:1]:
        assert (place.file, place.text) == ("src/orders.controller.ts", mark)


def test_an_access_decorator_from_a_library_is_unknown(run: Analyze) -> None:
    files = {
        "src/orders.controller.ts": """
import { Controller, Get, Param } from '@nestjs/common';
import { Protected } from 'some-iam';
@Controller('orders')
export class OrdersController {
  @Protected()
  @Get(':id')
  find(@Param('id') id: string) { return null; }
}
"""
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")
    assert row.auth_status is Auth.UNKNOWN
    assert any("@Protected" in r for r in row.reasons)


def workspace(run: Analyze, guard: str, handler: str, marks: str = "") -> Row:
    files = {
        "tsconfig.base.json": """{
  // comments and trailing commas are allowed here
  "compilerOptions": { "paths": { "@shop/api/*": ["./apps/api/src/*"], "@shop/common/*": ["./libs/common/src/lib/*"], } },
}""",
        "libs/common/src/lib/permissions.ts": """
export const permissions = { readOrder: 'order:read' } as const;
""",
        "apps/api/src/guards/permission.guard.ts": f"""
import {{ SetMetadata, createParamDecorator }} from '@nestjs/common';
export const KEY = 'permission';
export function HasPermission(value: string) {{ return SetMetadata(KEY, value); }}
export const Tenant = createParamDecorator((data, ctx) => {{
  const {{ tenant }} = getRequest(ctx);
  return tenant;
}});
export class PermissionGuard {{
  constructor(private reflector: Reflector) {{}}
  canActivate(context) {{ {guard} }}
}}
""",
        "apps/api/src/orders.controller.ts": f"""
import {{ Controller, Get, Param }} from '@nestjs/common';
import {{ AuthGuard }} from '@nestjs/passport';
import {{ HasPermission, PermissionGuard, Tenant }} from '@shop/api/guards/permission.guard';
import {{ permissions }} from '@shop/common/permissions';
@Controller('orders')
export class OrdersController {{
  constructor(private prisma: PrismaService) {{}}
  @Get(':id') {marks}
  async find(@Tenant() {{ userId }}: TenantContext, @Param('id') id: string) {{ {handler} }}
  private load({{ id, userId }}: {{ id: string; userId: string }}) {{
    const where: Where = {{ id }};
    where.userId = userId;
    return this.prisma.order.findFirst({{ where }});
  }}
}}
""",
    }
    return run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")


PERMISSION = """
    const { user } = context.switchToHttp().getRequest();
    const wanted = this.reflector.get(KEY, context.getHandler());
    if (!wanted) { return true; }
    if (!user.permissions.includes(wanted)) { throw new ForbiddenException(); }
    return true;
"""


def test_path_aliases_constant_objects_and_destructured_parameters(run: Analyze) -> None:
    marks = "@HasPermission(permissions.readOrder) @UseGuards(AuthGuard('jwt'), PermissionGuard)"
    row = workspace(run, PERMISSION, "return this.load({ id, userId });", marks)
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, "order:read"), row.reasons
    assert row.ownership is Own.FOUND, row.reasons


def test_metadata_that_cannot_be_read_is_unknown(run: Analyze) -> None:
    marks = "@HasPermission(computed()) @UseGuards(AuthGuard('jwt'), PermissionGuard)"
    row = workspace(run, PERMISSION, "return null;", marks)
    assert row.auth_status is Auth.UNKNOWN
    assert any("metadata" in r for r in row.reasons)


def test_a_guard_that_ignores_the_user_is_not_authentication(run: Analyze) -> None:
    guard = """
    const request = context.switchToHttp().getRequest();
    if (request.method === 'GET') { return true; }
    throw new HttpException('read only', 403);
    """
    row = workspace(run, guard, "return this.load({ id, userId });", "@UseGuards(PermissionGuard)")
    assert row.auth_status is Auth.NO_CHECK_FOUND
    assert any("does not test the user" in r for r in row.reasons)


def test_a_header_lookup_in_a_guard_is_not_credited_to_the_path_id(run: Analyze) -> None:
    guard = """
    const request = context.switchToHttp().getRequest();
    request.tenant = this.prisma.access.findFirst({
      where: { granteeId: request.user.id, id: request.headers['x-tenant'] } });
    if (!request.tenant) { throw new ForbiddenException(); }
    return true;
    """
    body = "return this.prisma.order.findFirst({ where: { id } });"
    row = workspace(run, guard, body, "@UseGuards(AuthGuard('jwt'), PermissionGuard)")
    assert row.ownership is Own.NOT_FOUND, row.ownership_evidence


FACTORY = {
    "src/marks/index.ts": "export * from './open';\nexport * from './need';\n",
    "src/marks/open.ts": """
export const OPEN_KEY = 'open:public';
export const Open = (open = true) => SetMetadata(OPEN_KEY, open);
""",
    "src/marks/need.ts": """
export const NEED_KEY = 'needs';
export const Need = (name: string) => {
  const { data } = Schema.safeParse({ name });
  return SetMetadata(NEED_KEY, data.name);
};
""",
    "src/guards.ts": """
import { NEED_KEY, OPEN_KEY } from './marks';
export class LoginGuard implements CanActivate {
  constructor(private readonly reflector: Reflector, private readonly tokens: Tokens) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    if (this.reflector.getAllAndOverride(OPEN_KEY, [context.getHandler()])) { return true; }
    if (!request.headers.authorization) { throw new UnauthorizedException(); }
    return true;
  }
}
export class NeedGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}
  async canActivate(context: ExecutionContext) {
    const needed = this.reflector.getAllAndOverride(NEED_KEY, [context.getHandler()]);
    if (!needed) { return true; }
    const request = context.switchToHttp().getRequest();
    if (!request.user.permissions.has(needed)) { throw new ForbiddenException(); }
    return true;
  }
}
""",
    "src/app.module.ts": """
import { APP_GUARD, Reflector } from '@nestjs/core';
import { LoginGuard, NeedGuard } from './guards';
@Module({ providers: [
  { provide: APP_GUARD, useFactory: (t: Tokens) => { return new LoginGuard(new Reflector(), t); } },
  { provide: APP_GUARD, useFactory: () => new NeedGuard(new Reflector()) },
] })
export class AppModule {}
""",
}
FACTORY_CONTROLLER = """
import {{ Controller, Get }} from '@nestjs/common';
import {{ Need, Open }} from './marks';
@Controller('items')
export class ItemsController {{
  {mark}
  @Get()
  list() {{ return []; }}
}}
"""


def built(run: Analyze, mark: str, **changes: str) -> Row:
    files = {**FACTORY, "src/items.controller.ts": FACTORY_CONTROLLER.format(mark=mark)}
    for old, new in changes.items():
        files["src/guards.ts"] = files["src/guards.ts"].replace(old, new)
    return run(files, "ts_nestjs", "ItemsController.list", "GET", "/items")


@pytest.mark.parametrize(
    ("mark", "expected", "roles"),
    [
        ("", Auth.AUTHENTICATED, ""),
        ("@Open()", Auth.PUBLIC, ""),
        ("@Need('item:read')", Auth.ROLE_BASED, "item:read"),
    ],
)
def test_guards_from_a_factory_and_keys_behind_an_index_file(
    run: Analyze, mark: str, expected: Auth, roles: str
) -> None:
    row = built(run, mark)
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons
    # The role passes through Schema.safeParse(), which could change it.
    assert any("may change the role" in r for r in row.reasons) == bool(roles)


def test_a_metadata_key_that_cannot_be_read_is_unknown(run: Analyze) -> None:
    row = built(run, "@Need('item:read')", NEED_KEY="keys.missing")
    assert row.auth_status is Auth.UNKNOWN
    assert any("metadata key" in r for r in row.reasons)


KINDS = """
import { Tier } from '@generated/client';
export const Needs = (...names: string[]) => SetMetadata('names', names);
class Named implements CanActivate {
  constructor(private readonly reflector: Reflector) {}
  canActivate(context: ExecutionContext) {
    const names = this.reflector.get('names', context.getHandler());
    if (!names) { return true; }
    if (!names.includes(context.switchToHttp().getRequest().user.role)) {
      throw new ForbiddenException();
    }
    return true;
  }
}
export class RoleGuard extends Named {}
export class FeatureFlagGuard extends Named {}
export class ApiKeyGuard extends Named {}
"""


@pytest.mark.parametrize(
    ("guard", "expected", "roles"),
    [
        # An enum outside the tree is shown as written, because its value is not known.
        ("RoleGuard", Auth.ROLE_BASED, "Tier.Gold"),
        # These two name a feature and a kind of key, not a role.
        ("FeatureFlagGuard", Auth.NO_CHECK_FOUND, ""),
        ("ApiKeyGuard", Auth.AUTHENTICATED, ""),
    ],
)
def test_metadata_of_other_guards_is_not_a_role(
    run: Analyze, guard: str, expected: Auth, roles: str
) -> None:
    files = {
        "src/kinds.ts": KINDS,
        "src/items.controller.ts": f"""
import {{ Controller, Get, UseGuards }} from '@nestjs/common';
import {{ Tier }} from '@generated/client';
import {{ Needs, {guard} }} from './kinds';
@Controller('items')
export class ItemsController {{
  @Needs(Tier.Gold) @UseGuards({guard})
  @Get()
  list() {{ return []; }}
}}
""",
    }
    row = run(files, "ts_nestjs", "ItemsController.list", "GET", "/items")
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons


def test_a_role_that_is_computed_is_unknown(run: Analyze) -> None:
    row = built(run, "@Need(pick('item:read').name)")
    assert row.auth_status is Auth.UNKNOWN, row.roles


@pytest.mark.parametrize(
    ("lookup", "expected"),
    [
        # The guard hands on the user only, so it cannot protect the object in the path.
        ("cached(request.user.id)", Own.NOT_FOUND),
        ("cached(request)", Own.NOT_FOUND),
        # A library, or code that reads the parameters, may compare the ID with the user.
        ("allowed(request)", Own.UNKNOWN),
        ("cached(request.user.id, request.params.id)", Own.UNKNOWN),
    ],
)
def test_a_guard_that_never_sees_the_path_cannot_hide_a_missing_check(
    run: Analyze, lookup: str, expected: Own
) -> None:
    files = {
        "src/role.guard.ts": f"""
import {{ allowed }} from '@company/access';
import {{ cached }} from './cache';
export class RoleGuard implements CanActivate {{
  async canActivate(context: ExecutionContext) {{
    const request = context.switchToHttp().getRequest();
    const role = await {lookup};
    if (role !== 'admin') {{ throw new ForbiddenException(); }}
    return true;
  }}
}}
""",
        "src/cache.ts": "export function cached(...keys) { return store.lookup(...keys); }\n",
        "src/orders.service.ts": SERVICE,
        "src/orders.controller.ts": """
import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { OrdersService } from './orders.service';
import { RoleGuard } from './role.guard';
@Controller('orders')
export class OrdersController {
  constructor(private readonly orders: OrdersService) {}
  @UseGuards(RoleGuard)
  @Get(':id')
  find(@Param('id') id: string) { return this.orders.byId(id); }
}
""",
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/api/orders/:id")
    assert row.ownership is expected, row.reasons


STATE_GUARD = """
import {{ CanActivate, ExecutionContext, Injectable, NotFoundException }} from '@nestjs/common';
import {{ OrdersService }} from './orders.service';
export class DocumentGuard implements CanActivate {{
  constructor(private readonly orders: OrdersService) {{}}
  async canActivate(context: ExecutionContext) {{
    const request = context.switchToHttp().getRequest();
    const user = request.user;
    const order = await this.orders.byId(request.params.id);
    {body}
    return true;
  }}
}}
export class PatAuthGuard implements CanActivate {{
  constructor(private readonly tokens: TokenService) {{}}
  async canActivate(context: ExecutionContext) {{
    const token = context.switchToHttp().getRequest().headers.authorization?.split(' ')[1];
    if (!token) {{ throw new BadRequestException('missing'); }}
    return true;
  }}
}}
"""


@pytest.mark.parametrize(
    ("body", "marks", "expected"),
    [
        (
            "if (order.state === 'private') { if (!user || order.ownerId !== user.id)"
            " { throw new NotFoundException(); } }",
            "@UseGuards(DocumentGuard)",
            Auth.UNKNOWN,
        ),
        (
            "if (!user || order.ownerId !== user.id) { throw new NotFoundException(); }",
            "@UseGuards(DocumentGuard)",
            Auth.AUTHENTICATED,
        ),
        ("", "@UseGuards(PatAuthGuard)", Auth.AUTHENTICATED),
    ],
)
def test_guards_that_depend_on_the_object(
    run: Analyze, body: str, marks: str, expected: Auth
) -> None:
    files = {
        "src/guards.ts": GUARDS,
        "src/document.guard.ts": STATE_GUARD.format(body=body),
        "src/orders.service.ts": SERVICE,
        "src/orders.controller.ts": "import { DocumentGuard, PatAuthGuard } from './document.guard';\n"
        + CONTROLLER.format(marks=marks, body="return this.orders.byId(id);"),
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/api/orders/:id")
    assert row.auth_status is expected, row.reasons


OPTIONS = """
import { SetMetadata, applyDecorators } from '@nestjs/common';
export const Authenticated = (options = {}) => {
  const decorators = [SetMetadata('auth_route', options)];
  return applyDecorators(...decorators);
};
export class AuthGuard {
  constructor(private reflector: Reflector, private auth: AuthService) {}
  async canActivate(context) {
    const options = this.reflector.getAllAndOverride('auth_route', [context.getHandler()]);
    if (options.public) { return true; }
    const request = context.switchToHttp().getRequest();
    request.user = await this.auth.authenticate(request.headers, options);
    return true;
  }
}
export class AuthService {
  async authenticate(headers, options) {
    const user = await this.sessions.find(headers.cookie);
    if (!user) { throw new UnauthorizedException(); }
    if (options.admin && !user.isAdmin) { throw new ForbiddenException(); }
    if (user.apiKey && options.permission !== false && !granted(options.permission)) { throw new ForbiddenException(); }
    return user;
  }
}
"""


@pytest.mark.parametrize(
    ("marks", "expected", "roles"),
    [
        ("@Authenticated({ public: true })", Auth.PUBLIC, ""),
        ("@Authenticated({ admin: true, public: false })", Auth.ROLE_BASED, "admin"),
        # Only clients with an API key need the permission.
        ("@Authenticated({ permission: 'order.read' })", Auth.AUTHENTICATED, ""),
        ("@Authenticated({ sharedLink: true })", Auth.UNKNOWN, ""),
        ("@Authenticated({ roles: load() })", Auth.UNKNOWN, ""),
    ],
)
def test_options_of_a_login_decorator(run: Analyze, marks: str, expected: Auth, roles: str) -> None:
    files = {
        "src/auth.ts": OPTIONS,
        "src/app.module.ts": """
import { AuthGuard } from './auth';
const shared = [Logger, { provide: APP_GUARD, useClass: AuthGuard }];
@Module({ providers: [...shared, Clock] })
export class AppModule {}
""",
        "src/orders.controller.ts": f"""
import {{ Authenticated }} from './auth';
@Controller('orders')
export class OrdersController {{
  constructor(private orders: OrderRepository) {{}}
  @Get(':id')
  {marks}
  find(@Param('id') id: string) {{ return this.orders.findById(id); }}
}}
""",
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons


def shared(run: Analyze, marks: str, guard: str = "") -> Row:
    files = {
        "libs/kit/package.json": '{ "name": "@shop/kit" }',
        "libs/kit/src/index.ts": "export * from './marks';\nexport * from './guards';\n",
        "libs/kit/src/marks.ts": """
export const OAuthScope = (scope: string) => SetMetadata('oauthScope', scope);
export const RequireSession = () => SetMetadata('requireSessionAuth', true);
""",
        "libs/kit/src/guards.ts": """
import { AuthGuard } from '@nestjs/passport';
export class JwtGuard extends AuthGuard('jwt') {
  constructor(private reflector: Reflector) { super(); }
  canActivate(ctx) {
    const scope = this.reflector.get('oauthScope', ctx.getHandler());
    const session = this.reflector.get('requireSessionAuth', ctx.getHandler());
    return super.canActivate(ctx);
  }
}
export class LogGuard {
  canActivate(ctx) {
    const request = ctx.switchToHttp().getRequest();
    this.logs.write(request.user, clientIp(request));
    return true;
  }
}
export class SessionGuard {
  constructor(private auth: AuthService) {}
  async canActivate(ctx) {
    const request = ctx.switchToHttp().getRequest();
    request.user = await this.auth.authenticate(request.headers);
    return true;
  }
}
export class AuthService {
  async authenticate(headers) {
    const user = await this.sessions.find(headers.cookie);
    if (!user) { throw new UnauthorizedException(); }
    return user;
  }
}
""",
        "apps/api/src/orders.controller.ts": f"""
import {{ JwtGuard, LogGuard, SessionGuard, OAuthScope, RequireSession }} from '@shop/kit';
@Controller('orders')
export class OrdersController {{
  constructor(private orders: OrderRepository) {{}}
  @Get(':id')
  {marks}
  find(@Param('id') id: string) {{ return this.orders.findById(id); }}
}}
""",
    }
    return run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")


@pytest.mark.parametrize(
    ("marks", "expected"),
    [
        # A scope limits a token. It is not a role that a person needs.
        ("@UseGuards(JwtGuard) @OAuthScope('read')", Auth.AUTHENTICATED),
        ("@UseGuards(JwtGuard) @RequireSession()", Auth.AUTHENTICATED),
        ("@UseGuards(SessionGuard)", Auth.AUTHENTICATED),
        # It lets every request through, although it reads the user.
        ("@UseGuards(LogGuard)", Auth.NO_CHECK_FOUND),
        ("@UseGuards(MissingGuard)", Auth.UNKNOWN),
    ],
)
def test_guards_from_a_package_of_the_repository(run: Analyze, marks: str, expected: Auth) -> None:
    row = shared(run, marks)
    assert (row.auth_status, row.roles) == (expected, ""), row.reasons
    assert row.ownership is Own.NOT_FOUND, row.reasons


def test_a_global_guard_in_module_options_held_by_a_constant(run: Analyze) -> None:
    files = {
        "src/app.module.ts": """
const options: ModuleMetadata = {
  providers: [{ provide: APP_GUARD, useClass: JwtGuard }],
};
@Module(options)
export class AppModule {}
export class JwtGuard extends AuthGuard('jwt') {}
""",
        "src/orders.controller.ts": """
@Controller('orders')
export class OrdersController {
  constructor(private orders: OrderRepository) {}
  @Get(':id') find(@Param('id') id: string) { return this.orders.findById(id); }
}
""",
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")
    assert row.auth_status is Auth.AUTHENTICATED, row.reasons


@pytest.mark.parametrize(
    ("read", "expected"),
    [
        ("req.params.id", Own.FOUND),
        ("req.params['id']", Own.FOUND),
        # The guard may look at another parameter, so this route may be left unchecked.
        ("req.params[this.pick(ctx)]", Own.UNKNOWN),
        ("req?.[this.place(ctx)]?.[this.pick(ctx)]", Own.UNKNOWN),
    ],
)
def test_a_guard_that_picks_the_id_at_run_time(run: Analyze, read: str, expected: Own) -> None:
    files = {
        "src/orders.controller.ts": f"""
export class OwnerGuard implements CanActivate {{
  constructor(private orders: OrderRepository) {{}}
  async canActivate(ctx: ExecutionContext) {{
    const req = ctx.switchToHttp().getRequest();
    const order = await this.orders.findById({read});
    if (order.ownerId !== req.user.id) {{ throw new ForbiddenException(); }}
    return true;
  }}
}}
@UseGuards(AuthGuard('jwt'), OwnerGuard)
@Controller('orders')
export class OrdersController {{
  constructor(private orders: OrderRepository) {{}}
  @Get(':id') find(@Param('id') id: string) {{ return this.orders.findById(id); }}
}}
""",
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")
    assert row.ownership is expected, row.reasons


@pytest.mark.parametrize(
    ("rule", "expected", "roles"),
    [
        ("project:read", Auth.ROLE_BASED, "project:read"),
        ("public", Auth.UNKNOWN, ""),
        ("anonymous", Auth.UNKNOWN, ""),
    ],
)
def test_metadata_that_may_open_a_route(
    run: Analyze, rule: str, expected: Auth, roles: str
) -> None:
    files = {
        "src/orders.controller.ts": f"""
export const Access = (rule: string) => SetMetadata('access', rule);
export class AccessGuard implements CanActivate {{
  constructor(private reflector: Reflector) {{}}
  canActivate(ctx: ExecutionContext) {{
    const rule = parse(this.reflector.get('access', ctx.getHandler()));
    if (rule.kind === 'open') {{ return true; }}
    const user = ctx.switchToHttp().getRequest().user;
    if (!user || !user.permissions.includes(rule.name)) {{ throw new ForbiddenException(); }}
    return true;
  }}
}}
@UseGuards(AccessGuard)
@Controller('orders')
export class OrdersController {{
  constructor(private orders: OrderRepository) {{}}
  @Access('{rule}')
  @Get(':id') find(@Param('id') id: string) {{ return this.orders.findById(id); }}
}}
""",
    }
    row = run(files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:id")
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons
