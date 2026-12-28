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
        ("@UseGuards(AuthGuard(['jwt', 'anonymous']))", Auth.NO_CHECK_FOUND, ""),
        ("@UseGuards(JwtAuthGuard)", Auth.AUTHENTICATED, ""),
        ("@Public() @UseGuards(JwtAuthGuard)", Auth.PUBLIC, ""),
        ("@UseGuards(OptionalGuard)", Auth.NO_CHECK_FOUND, ""),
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
