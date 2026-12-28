"""Spring rules and ownership, with the reasons a result can be UNKNOWN."""

import pytest
from conftest import Analyze

from ownertrace.core.model import AuthStatus as Auth
from ownertrace.core.model import OwnershipStatus as Own
from ownertrace.core.model import Result, Row
from ownertrace.report import html_report

ROOT = "src/main/java/app/"
CONFIG = """
package app;
@Configuration @EnableMethodSecurity
class SecurityConfig {{
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {{
    http.authorizeHttpRequests(a -> a
      {rules});
    return http.build();
  }}
}}
"""
SIGNED_IN = CONFIG.format(rules=".anyRequest().authenticated()")
REPOSITORY = """
package app;
interface OrderRepository extends JpaRepository<Order, Long> {
  Optional<Order> findByIdAndOwnerId(Long id, Long ownerId);
  boolean existsByIdAndOwnerId(Long id, Long ownerId);
  @Query("select o from Order o where o.id = :id") Order load(@Param("id") Long id, @Param("u") Long u);
  @Query("select o from Order o where o.id = :id and o.owner.id = :u")
  Order loadOwn(@Param("id") Long id, @Param("u") Long u);
}
"""
ORDER = """
package app;
class Order {
  private Long id; private User owner; private String name;
  boolean belongsTo(User user) { return owner.getId().equals(user.getId()); }
}
"""
USER = "package app;\nclass User { private Long id; private boolean admin; }\n"


def controller(body: str, annotation: str = "", extra: str = "") -> str:
    return f"""
package app;
@RestController
class OrderController {{
  private final OrderRepository repo; private final OrderService service;
  {annotation}
  @GetMapping("/orders/{{id}}")
  Object find(@PathVariable Long id, @AuthenticationPrincipal User me) {{
    {body}
  }}
  {extra}
}}
"""


def spring(
    run: Analyze, files: dict[str, str], path: str = "/orders/{id}", method: str = "GET"
) -> Row:
    base = {
        "Security.java": SIGNED_IN,
        "Repo.java": REPOSITORY,
        "Order.java": ORDER,
        "User.java": USER,
    }
    merged = {ROOT + name: text for name, text in {**base, **files}.items()}
    return run(merged, "java_spring", "OrderController.find", method, path)


def access(run: Analyze, rules: str, path: str = "/orders/{id}", method: str = "GET") -> Row:
    files = {"Security.java": CONFIG.format(rules=rules), "C.java": controller("return null;")}
    return spring(run, files, path, method)


# Filter rules


@pytest.mark.parametrize(
    ("rules", "expected", "roles"),
    [
        (
            '.requestMatchers("/orders/**").permitAll().anyRequest().authenticated()',
            Auth.PUBLIC,
            "",
        ),
        (".anyRequest().authenticated()", Auth.AUTHENTICATED, ""),
        ('.anyRequest().hasAnyRole("A", "B")', Auth.ROLE_BASED, "A OR B"),
        ('.requestMatchers("/x").permitAll()', Auth.DENIED, ""),
        # First match wins, even when a later pattern is more specific.
        (
            '.requestMatchers("/orders/**").authenticated().requestMatchers("/orders/{id}").hasRole("A")',
            Auth.AUTHENTICATED,
            "",
        ),
        (
            '.requestMatchers(HttpMethod.POST, "/**").permitAll().anyRequest().denyAll()',
            Auth.DENIED,
            "",
        ),
        (
            ".anyRequest().access(\"hasRole('A') and hasAuthority('b')\")",
            Auth.ROLE_BASED,
            "A AND b",
        ),
        # The matcher cannot be read, and the next rule says something else.
        (".requestMatchers(custom()).permitAll().anyRequest().authenticated()", Auth.UNKNOWN, ""),
        # The matcher cannot be read, but it makes no difference.
        (
            ".requestMatchers(custom()).authenticated().anyRequest().authenticated()",
            Auth.AUTHENTICATED,
            "",
        ),
        (".anyRequest().access(custom())", Auth.UNKNOWN, ""),
    ],
)
def test_filter_rules(run: Analyze, rules: str, expected: Auth, roles: str) -> None:
    row = access(run, rules)
    assert (row.auth_status, row.roles) == (expected, roles)
    assert row.auth_evidence
    assert expected is not Auth.UNKNOWN or row.reasons


def test_a_rule_for_some_values_of_the_path_is_mentioned(run: Analyze) -> None:
    row = access(run, '.requestMatchers("/orders/export").permitAll().anyRequest().authenticated()')
    assert row.auth_status is Auth.AUTHENTICATED
    assert any("some values" in r for r in row.reasons)


def test_legacy_rules_leave_unmatched_requests_open(run: Analyze) -> None:
    config = """
    package app;
    class Web extends WebSecurityConfigurerAdapter {
      protected void configure(HttpSecurity http) throws Exception {
        http.csrf().disable().authorizeRequests().antMatchers("/admin/**").hasRole("ADMIN").and().formLogin();
      }
    }
    """
    row = spring(run, {"Security.java": config, "C.java": controller("return null;")})
    assert row.auth_status is Auth.PUBLIC


CHAINS = """
package app;
class Config {{
  @Bean {first} SecurityFilterChain a(HttpSecurity http) throws Exception {{
    return http.securityMatcher("/orders/**").authorizeHttpRequests(r -> r.anyRequest().hasRole("A")).build();
  }}
  @Bean {second} SecurityFilterChain b(HttpSecurity http) throws Exception {{
    return http.authorizeHttpRequests(r -> r.anyRequest().permitAll()).build();
  }}
}}
"""


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ("@Order(1)", "@Order(2)", Auth.ROLE_BASED),
        ("@Order(2)", "@Order(1)", Auth.PUBLIC),
        ("", "", Auth.UNKNOWN),
        ('@Order(1) @Profile("dev")', "@Order(2)", Auth.UNKNOWN),
    ],
)
def test_several_chains(run: Analyze, first: str, second: str, expected: Auth) -> None:
    config = CHAINS.format(first=first, second=second)
    row = spring(run, {"Security.java": config, "C.java": controller("return null;")})
    assert row.auth_status is expected


def test_context_path_is_not_part_of_the_pattern(run: Analyze, tmp_path) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "src/main/resources").mkdir(parents=True)
    (tmp_path / "src/main/resources/application.yml").write_text(
        "server:\n  servlet:\n    context-path: ${P:/shop}\n"
    )
    rules = '.requestMatchers("/orders/**").permitAll().anyRequest().authenticated()'
    assert access(run, rules, "/shop/orders/{id}").auth_status is Auth.PUBLIC


def test_without_spring_security(run: Analyze, tmp_path) -> None:  # type: ignore[no-untyped-def]
    files = {"Security.java": "package app;", "C.java": controller("return null;")}
    assert spring(run, files).auth_status is Auth.NO_CHECK_FOUND
    (tmp_path / "pom.xml").write_text("<artifactId>spring-boot-starter-security</artifactId>")
    row = spring(run, files)
    assert (row.auth_status, row.auth_evidence[0].file) == (Auth.AUTHENTICATED, "pom.xml")


def test_custom_interceptor_makes_a_missing_check_unknown(run: Analyze) -> None:
    hook = """
    package app;
    class LoginInterceptor implements HandlerInterceptor {
      public boolean preHandle(HttpServletRequest q, HttpServletResponse s, Object h) {
        s.sendError(401); return false;
      }
    }
    """
    files = {
        "Security.java": "package app;",
        "Hook.java": hook,
        "C.java": controller("return null;"),
    }
    row = spring(run, files)
    assert row.auth_status is Auth.UNKNOWN and "LoginInterceptor" in " ".join(row.reasons)


# Method security


@pytest.mark.parametrize(
    ("annotation", "expected", "roles"),
    [
        ("@PreAuthorize(\"hasRole('A') or hasRole('B')\")", Auth.ROLE_BASED, "A OR B"),
        ("@PreAuthorize(Rules.ADMIN)", Auth.ROLE_BASED, "ADMIN"),
        ("@AdminOnly", Auth.ROLE_BASED, "ADMIN"),
        ('@PreAuthorize("permitAll()")', Auth.AUTHENTICATED, ""),
        ('@PreAuthorize("denyAll()")', Auth.DENIED, ""),
        ('@PreAuthorize("@missing.allowed(#id)")', Auth.UNKNOWN, ""),
        ('@PreAuthorize("not valid (")', Auth.UNKNOWN, ""),
        # Off by default, so the annotation has no effect.
        ('@Secured("ROLE_A")', Auth.UNKNOWN, "ROLE_A"),
    ],
)
def test_method_annotations(run: Analyze, annotation: str, expected: Auth, roles: str) -> None:
    extra = {
        "Rules.java": 'package app; class Rules { static final String ADMIN = "hasRole(\'" + "ADMIN\')"; }',
        "AdminOnly.java": "package app; @PreAuthorize(Rules.ADMIN) @interface AdminOnly {}",
    }
    row = spring(run, {**extra, "C.java": controller("return null;", annotation)})
    assert row.auth_status is expected
    if expected is not Auth.UNKNOWN:
        assert row.roles == roles


def test_annotations_without_enabled_method_security(run: Analyze) -> None:
    config = SIGNED_IN.replace("@EnableMethodSecurity", "")
    text = controller("return null;", "@PreAuthorize(\"hasRole('A')\")")
    row = spring(run, {"Security.java": config, "C.java": text})
    assert row.auth_status is Auth.UNKNOWN
    assert "method security is enabled" in " ".join(row.reasons)


# Ownership

GUARD = """
package app;
@Component("guard")
class Guard {
  private OrderRepository repo;
  public boolean owns(Long id, Authentication auth) { return repo.existsByIdAndOwnerId(id, auth.getName()); }
  public boolean anyone(Long id) { return true; }
}
"""
SERVICE = """
package app;
class OrderService {
  private OrderRepository repo; private Mystery mystery;
  Order checked(Long id, User me) {
    Order order = repo.findById(id).orElseThrow();
    if (!order.belongsTo(me)) { throw new AccessDeniedException("no"); }
    return order;
  }
  Order unchecked(Long id, User me) { log.info("read {}", me.getId()); return repo.findById(id).orElseThrow(); }
}
"""


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("return repo.findById(id).orElseThrow();", Own.NOT_FOUND),
        ("return repo.findByIdAndOwnerId(id, me.getId()).orElseThrow();", Own.FOUND),
        ("return service.checked(id, me);", Own.FOUND),
        ("return service.unchecked(id, me);", Own.NOT_FOUND),
        ("return repo.loadOwn(id, me.getId());", Own.FOUND),
        # The user is a parameter of the query, but WHERE does not use it.
        ("return repo.load(id, me.getId());", Own.NOT_FOUND),
        (
            "if (!repo.existsByIdAndOwnerId(id, me.getId())) throw new E(); return repo.findById(id);",
            Own.FOUND,
        ),
        # The answer is ignored.
        ("repo.existsByIdAndOwnerId(id, me.getId()); return repo.findById(id);", Own.UNKNOWN),
        (
            "Order o = repo.findById(id).get(); boolean mine = o.belongsTo(me); log.info(mine); return o;",
            Own.UNKNOWN,
        ),
        (
            "Order o = repo.findById(id).get(); if (me.isAdmin() || o.belongsTo(me)) return o; throw new E();",
            Own.FOUND,
        ),
        # Keeps the owner out, protects nobody else.
        (
            "Order o = repo.findById(id).get(); if (o.belongsTo(me)) throw new E(); return o;",
            Own.NOT_FOUND,
        ),
        ("return repo.findById(id).filter(o -> o.belongsTo(me)).orElseThrow();", Own.FOUND),
        ("Order o = repo.findById(id).get(); return o.belongsTo(me) ? o : null;", Own.FOUND),
        # The new object mixes user and ID, which filters nothing.
        ("return repo.findByName(new Note(id, me));", Own.NOT_FOUND),
        ("if (me.isAdmin()) return repo.findById(id); throw new E();", Own.NOT_FOUND),
        ("Assert.isTrue(id.equals(me.getId())); return repo.findById(id);", Own.FOUND),
        ("return repo.findById(id).get() == null ? null : me;", Own.NOT_FOUND),
    ],
)
def test_ownership_in_code(run: Analyze, body: str, expected: Own) -> None:
    row = spring(run, {"S.java": SERVICE, "C.java": controller(body)})
    assert row.ownership is expected, (row.reasons, row.ownership_evidence)
    assert [p.label for p in row.id_params] == ["path:id"]
    if expected is Own.FOUND:
        assert row.ownership_evidence
    else:
        assert row.reasons


@pytest.mark.parametrize(
    ("expression", "auth", "expected"),
    [
        ("#id == principal.id", Auth.AUTHENTICATED, Own.FOUND),
        ("hasRole('ADMIN') or #id == authentication.principal.id", Auth.AUTHENTICATED, Own.FOUND),
        ("@guard.owns(#id, authentication)", Auth.AUTHENTICATED, Own.FOUND),
        ("@guard.anyone(#id)", Auth.UNKNOWN, Own.UNKNOWN),
        ("hasPermission(#id, 'read')", Auth.UNKNOWN, Own.UNKNOWN),
        ("hasRole('ADMIN')", Auth.ROLE_BASED, Own.NOT_FOUND),
    ],
)
def test_ownership_in_expressions(run: Analyze, expression: str, auth: Auth, expected: Own) -> None:
    text = controller("return repo.findById(id);", f'@PreAuthorize("{expression}")')
    row = spring(run, {"Guard.java": GUARD, "C.java": text})
    assert (row.auth_status, row.ownership) == (auth, expected), row.reasons


def test_post_authorize_sees_the_returned_object(run: Analyze) -> None:
    mark = '@PostAuthorize("returnObject.owner.id == principal.id")'
    text = controller("return repo.findById(id).get();", mark)
    assert spring(run, {"C.java": text}).ownership is Own.FOUND


def test_two_implementations_are_not_guessed(run: Analyze) -> None:
    files = {
        "OrderService.java": "package app; interface OrderService { Order get(Long id, User me); }",
        "A.java": "package app; class A implements OrderService { public Order get(Long id, User me) { return null; } }",
        "B.java": "package app; class B implements OrderService { OrderRepository repo; public Order get(Long id, User me) { return repo.findByIdAndOwner(id, me); } }",
        "C.java": controller("return service.get(id, me);"),
    }
    row = spring(run, files)
    assert row.ownership is Own.UNKNOWN and "several implementations" in " ".join(row.reasons)


def test_syntax_error_in_the_handler_is_unknown(run: Analyze) -> None:
    row = spring(run, {"C.java": controller("return repo.findById(id) if (;")})
    assert (row.auth_status, row.ownership) == (Auth.UNKNOWN, Own.UNKNOWN)


def test_body_fields_are_object_ids(run: Analyze) -> None:
    text = """
    package app;
    record Transfer(Long orderId, String note) {}
    @RestController class OrderController {
      OrderRepository repo;
      @PostMapping("/transfer") void find(@RequestBody Transfer t) { repo.findById(t.orderId()); }
    }
    """
    row = spring(run, {"C.java": text}, "/transfer", "POST")
    assert [p.label for p in row.id_params] == ["body:orderId"]
    assert row.ownership is Own.NOT_FOUND


def test_no_object_id(run: Analyze) -> None:
    text = """
    package app;
    @RestController class OrderController { @GetMapping("/ping") String find() { return ""; } }
    """
    assert spring(run, {"C.java": text}, "/ping").ownership is Own.NOT_APPLICABLE


def test_a_relation_query_after_the_load_does_not_protect_the_object(run: Analyze) -> None:
    body = """
    Order order = repo.findById(id).orElseThrow();
    Vote mine = null;
    if (me != null) { mine = votes.findByUserIdAndOrderId(me.getId(), id); }
    return new View(order, mine != null ? mine.getChoice() : null);
    """
    votes = "package app; interface VoteRepository extends JpaRepository<Vote, Long> { Vote findByUserIdAndOrderId(Long u, Long o); }"
    text = controller(body).replace(
        "private final OrderService service;",
        "private final OrderService service; private final VoteRepository votes;",
    )
    row = spring(run, {"C.java": text, "Votes.java": votes})
    assert row.ownership is not Own.FOUND, row.ownership_evidence


def test_access_annotations_of_other_libraries_are_unknown(run: Analyze) -> None:
    text = controller("return null;", '@RequiresPermissions("order:read")')
    row = spring(run, {"C.java": text})
    assert row.auth_status is Auth.UNKNOWN
    assert any("@RequiresPermissions" in r for r in row.reasons)


def test_overloads_are_told_apart_by_the_declared_return_type(run: Analyze) -> None:
    files = {
        "C.java": controller("service.remove(id); return null;"),
        "Dto.java": "package app;\nclass OrderDto { private Long id; }\n",
        "Mapping.java": """
package app;
interface Mapping {
  static OrderDto map(final Order order) { return new OrderDto(order.getId()); }
  static Order map(final OrderDto dto) { return new Order(dto.getId()); }
}
""",
        "OrderService.java": """
package app;
@Service
class OrderService {
  private final OrderRepository repo;
  OrderDto byId(Long id) { return repo.findById(id).map(Mapping::map).orElseThrow(); }
  void remove(Long id) { repo.delete(Mapping.map(byId(id))); }
}
""",
    }
    assert spring(run, files).ownership is Own.NOT_FOUND


def test_overloads_without_a_check_need_no_choice(run: Analyze) -> None:
    service = """
package app;
@Service
class OrderService {{
  private final OrderRepository repo;
  Object get(Long id, User me) {{ Page<Order> page = repo.findPage(id); return view(page); }}
  private Object view(Page<Order> page) {{ return page; }}
  private Object view(Order order) {{ {body} }}
}}
"""
    for body in ("return order;", "if (!order.belongsTo(null)) throw new Denied(); return order;"):
        files = {
            "C.java": controller("return service.get(id, me);"),
            "OrderService.java": service.format(body=body),
        }
        assert spring(run, files).ownership is Own.NOT_FOUND


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('model.addAttribute("id", id); return "order";', "no use in a data access"),
        ("return client.byId(id);", "calls another service"),
    ],
)
def test_ids_that_leave_the_application_are_unknown(run: Analyze, body: str, expected: str) -> None:
    text = controller(body).replace("OrderService service;", "OrderClient client;")
    client = (
        "package app;\n@HttpExchange\n"
        'interface OrderClient { @GetExchange("/orders/{id}") Order byId(@PathVariable Long id); }'
    )
    row = spring(run, {"C.java": text, "OrderClient.java": client})
    assert row.ownership is Own.UNKNOWN and expected in " ".join(row.reasons), row.reasons


@pytest.mark.parametrize(
    ("build", "expected"),
    [("<project/>", Auth.NO_CHECK_FOUND), ("<artifactId>web</artifactId>", Auth.UNKNOWN)],
)
def test_rules_of_another_application(
    run: Analyze,
    tmp_path,
    build: str,
    expected: Auth,  # type: ignore[no-untyped-def]
) -> None:
    main = "package app;\n@SpringBootApplication class Main {}"
    files = {
        f"web/{ROOT}SecurityConfig.java": SIGNED_IN,
        f"web/{ROOT}Main.java": main,
        f"catalog/{ROOT}Main.java": main,
        f"catalog/{ROOT}C.java": controller("return null;"),
    }
    for name, text in {"web/pom.xml": "<project/>", "catalog/pom.xml": build}.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(text)
    row = run(files, "java_spring", "OrderController.find", "GET", "/orders/{id}")
    assert row.auth_status is expected, row.reasons


def test_other_ids_of_a_request_whose_main_object_is_checked(run: Analyze) -> None:
    text = """
package app;
@RestController
class OrderController {
  private final OrderRepository repo; private final ShopRepository shops;
  @PutMapping("/orders/{id}")
  Object find(@PathVariable Long id, @RequestBody Move move, @AuthenticationPrincipal User me) {
    Order order = repo.findById(id).get();
    if (!order.getOwner().getId().equals(me.getId())) { throw new AccessDeniedException("no"); }
    order.setShop(shops.findById(move.getShopId()).get());
    return repo.save(order);
  }
}
"""
    move = "package app;\nclass Move { private Long shopId; }\n"
    row = spring(run, {"C.java": text, "Move.java": move}, method="PUT")
    assert row.ownership is Own.NOT_FOUND and row.path_checked
    assert [p.label for p in row.checked_params] == ["path:id"]
    # The caption under each piece of code follows from what the code shows.
    shown = [(e.shows, e.text) for e in row.ownership_evidence]
    assert any(shows == "use" and "shops.findById" in text for shows, text in shown)
    assert any(shows == "check" and "getOwner" in text for shows, text in shown)
    page = html_report.render(Result([row], 1, [], [], []))
    assert '<section id="partly"' in page and '<section id="first"' not in page


EXAMPLE = {
    "OrderMapper.java": """
package app;
interface OrderMapper {
  List<Order> selectByExample(OrderExample example);
  int updateByExampleSelective(Order row, OrderExample example);
  int updateByPrimaryKey(Order row);
}
""",
    "OrderExample.java": "package app;\nclass OrderExample { }\n",
}


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "OrderExample e = new OrderExample();"
            " e.createCriteria().andIdEqualTo(id).andOwnerIdEqualTo(me.getId());"
            " return mapper.selectByExample(e);",
            Own.FOUND,
        ),
        (
            "OrderExample e = new OrderExample(); OrderExample.Criteria c = e.createCriteria();"
            " c.andIdEqualTo(id); c.andOwnerIdEqualTo(me.getId());"
            " return mapper.selectByExample(e);",
            Own.FOUND,
        ),
        (
            "OrderExample e = new OrderExample(); e.createCriteria().andIdEqualTo(id);"
            " return mapper.selectByExample(e);",
            Own.NOT_FOUND,
        ),
        # The user is a new value of the row here, not a condition.
        (
            "Order o = new Order(); o.setId(id); o.setOwnerId(me.getId());"
            " return mapper.updateByPrimaryKey(o);",
            Own.NOT_FOUND,
        ),
        (
            "Order o = new Order(); o.setOwnerId(me.getId());"
            " OrderExample e = new OrderExample(); e.createCriteria().andIdEqualTo(id);"
            " return mapper.updateByExampleSelective(o, e);",
            Own.NOT_FOUND,
        ),
    ],
)
def test_mybatis_examples(run: Analyze, body: str, expected: Own) -> None:
    text = f"""
package app;
@RestController
class OrderController {{
  private OrderMapper mapper;
  @GetMapping("/orders/{{id}}")
  Object find(@PathVariable Long id, @AuthenticationPrincipal User me) {{ {body} }}
}}
"""
    row = spring(run, {**EXAMPLE, "C.java": text})
    assert row.ownership is expected, row.reasons


@pytest.mark.parametrize(
    ("dependency", "expected"),
    [("shop-security", Auth.AUTHENTICATED), ("shop-security-docs", Auth.NO_CHECK_FOUND)],
)
def test_filter_rules_in_a_library_module(run: Analyze, dependency: str, expected: Auth) -> None:
    java = "src/main/java/app/"
    pom = "<project><artifactId>{}</artifactId>{}</project>"
    needs = f"<dependency><artifactId>{dependency}</artifactId></dependency>"
    application = "package app;\n@SpringBootApplication\nclass {} {{ }}\n"
    files = {
        "shop-security/pom.xml": pom.format("shop-security", ""),
        f"shop-security/{java}Security.java": SIGNED_IN,
        "shop-web/pom.xml": pom.format("shop-web", needs),
        f"shop-web/{java}Web.java": application.format("Web"),
        f"shop-web/{java}C.java": controller("return null;"),
        "shop-jobs/pom.xml": pom.format("shop-jobs", ""),
        f"shop-jobs/{java}Jobs.java": application.format("Jobs"),
    }
    row = run(files, "java_spring", "OrderController.find", "GET", "/orders/{id}")
    assert row.auth_status is expected, row.reasons


OPEN = CONFIG.format(rules='.requestMatchers("/**").permitAll()')
LOGIN_FILTER = """
package app;
class LoginFilter implements Filter {
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) {
    if (tokens.read(request) == null) { ((HttpServletResponse) response).sendError(401); return; }
    chain.doFilter(request, response);
  }
}
"""
REGISTRATION = """
package app;
@Configuration
class Filters {
  @Bean FilterRegistrationBean<LoginFilter> login() {
    FilterRegistrationBean<LoginFilter> bean = new FilterRegistrationBean<>();
    bean.setFilter(new LoginFilter());
    return bean;
  }
}
"""


def test_a_filter_outside_of_the_chain_can_still_refuse(run: Analyze) -> None:
    files = {"C.java": controller("return null;"), "Security.java": OPEN}
    assert spring(run, files).auth_status is Auth.PUBLIC
    files |= {"LoginFilter.java": LOGIN_FILTER, "Filters.java": REGISTRATION}
    row = spring(run, files)
    assert row.auth_status is Auth.UNKNOWN
    assert "LoginFilter is registered separately" in " ".join(row.reasons)


@pytest.mark.parametrize(
    ("bean", "expected", "roles"),
    [
        ('@Component("perms") class Perms', Auth.ROLE_BASED, "order:read"),
        ('@Component("others") class Perms', Auth.UNKNOWN, ""),
    ],
)
def test_a_permission_bean(run: Analyze, bean: str, expected: Auth, roles: str) -> None:
    text = controller("return null;").replace(
        "@GetMapping", "@PreAuthorize(\"@perms.hasPermission('order:read')\") @GetMapping", 1
    )
    perms = f"package app;\n{bean} {{ boolean hasPermission(String p) {{ return held(p); }} }}\n"
    row = spring(run, {"C.java": text, "Perms.java": perms})
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "Order o = repo.findById(id).get();"
            " if (!o.getOwnerId().equals(LoginContext.get().getId())) { throw new Denied(); }"
            " return o;",
            Own.FOUND,
        ),
        # Compared with a value of unknown origin: perhaps the login, perhaps not.
        (
            "Order o = repo.findById(id).get();"
            " if (!o.getOwnerId().equals(ticket.holder())) { throw new Denied(); } return o;",
            Own.UNKNOWN,
        ),
        (
            "if (rules.hidesFromCurrentUser(id)) { return null; } return repo.findById(id);",
            Own.UNKNOWN,
        ),
        ("counter.touch(id); return repo.findById(id);", Own.NOT_FOUND),
    ],
)
def test_checks_of_unseen_origin(run: Analyze, body: str, expected: Own) -> None:
    text = f"""
package app;
@RestController
class OrderController {{
  private OrderRepository repo; private Ticket ticket; private Rules rules; private Counter counter;
  @GetMapping("/orders/{{id}}")
  Object find(@PathVariable Long id) {{ {body} }}
}}
"""
    helpers = {
        "Ticket.java": "package app;\nclass Ticket { Long holder() { return raw.read(); } }\n",
        "Counter.java": "package app;\nclass Counter { void touch(Long id) { n = n + 1; } }\n",
        "Rules.java": "package app;\nclass Rules {"
        " boolean hidesFromCurrentUser(Long id) { return flags.on(); } }\n",
    }
    row = spring(run, {**helpers, "C.java": text})
    assert row.ownership is expected, row.reasons


SHIRO = """
package app;
import org.apache.shiro.spring.web.ShiroFilterFactoryBean;
@Configuration
class ShiroConfig {{
  @Bean ShiroFilterFactoryBean filter() {{
    ShiroFilterFactoryBean bean = new ShiroFilterFactoryBean();
    Map<String, Filter> filters = new HashMap<>();
    filters.put("jwt", new JwtFilter());
    Map<String, String> rules = new {map}<>();
    {rules}
    bean.setFilterChainDefinitionMap(rules);
    return bean;
  }}
}}
"""


@pytest.mark.parametrize(
    ("rules", "kind", "expected", "roles"),
    [
        ('rules.put("/orders/**", "authc");', "LinkedHashMap", Auth.AUTHENTICATED, ""),
        (
            'rules.put("/orders/*", "authc,perms[order:read]");',
            "LinkedHashMap",
            Auth.ROLE_BASED,
            "order:read",
        ),
        (
            'rules.put("/orders/*", "roles[a,b]");',
            "LinkedHashMap",
            Auth.ROLE_BASED,
            "a AND b",
        ),
        # The first pattern that fits decides.
        (
            'rules.put("/orders/**", "anon"); rules.put("/**", "authc");',
            "LinkedHashMap",
            Auth.PUBLIC,
            "",
        ),
        # /admin/* does not reach any deeper, and nothing else covers the path.
        ('rules.put("/*", "authc");', "LinkedHashMap", Auth.NO_CHECK_FOUND, ""),
        # What cannot be read stays unknown.
        ('rules.put("/**", "jwt");', "LinkedHashMap", Auth.UNKNOWN, ""),
        ('rules.put("/**", "authc");', "HashMap", Auth.UNKNOWN, ""),
        ('rules.put("/orders/1", "authc");', "LinkedHashMap", Auth.UNKNOWN, ""),
        (
            'if (strict) { rules.put("/**", "authc"); }',
            "LinkedHashMap",
            Auth.UNKNOWN,
            "",
        ),
        (
            'for (Rule r : dao.all()) { rules.put(r.getUrl(), "perms[" + r.getCode() + "]"); }'
            ' rules.put("/**", "authc");',
            "LinkedHashMap",
            Auth.UNKNOWN,
            "",
        ),
    ],
)
def test_shiro_rules(run: Analyze, rules: str, kind: str, expected: Auth, roles: str) -> None:
    files = {
        "Security.java": SHIRO.format(map=kind, rules=rules),
        "C.java": controller("return repo.findById(id);"),
    }
    row = spring(run, files)
    assert (row.auth_status, row.roles) == (expected, roles), row.reasons
    assert row.auth_evidence or expected is Auth.NO_CHECK_FOUND


RESOLVER = """
package app;
class LoginResolver implements HandlerMethodArgumentResolver {{
  public boolean supportsParameter(MethodParameter p) {{
    return p.hasParameterAnnotation(TokenToUser.class);
  }}
  public Object resolveArgument(MethodParameter p, NativeWebRequest request) {{
    {body}
  }}
}}
"""


@pytest.mark.parametrize(
    ("body", "expected", "own"),
    [
        (
            'User u = users.byToken(request.getHeader("token"));'
            ' if (u == null) { throw new ShopException("sign in"); } return u;',
            Auth.AUTHENTICATED,
            Own.FOUND,
        ),
        # Nobody is turned away, so the caller may be null.
        (
            'return users.byToken(request.getHeader("token"));',
            Auth.UNKNOWN,
            Own.FOUND,
        ),
        # This one has nothing to do with a login.
        ("return new Page(1);", Auth.NO_CHECK_FOUND, Own.UNKNOWN),
    ],
)
def test_a_login_from_an_argument_resolver(
    run: Analyze, body: str, expected: Auth, own: Own
) -> None:
    text = """
package app;
@RestController
class OrderController {
  private OrderRepository repo;
  @GetMapping("/orders/{id}")
  Object find(@PathVariable Long id, @TokenToUser User me) {
    Order o = repo.findById(id).get();
    if (!me.getId().equals(o.getOwnerId())) { return Result.fail("not yours"); }
    return o;
  }
}
"""
    files = {
        "Security.java": "package app;\nclass Nothing { }\n",
        "TokenToUser.java": "package app;\npublic @interface TokenToUser { }\n",
        "LoginResolver.java": RESOLVER.format(body=body),
        "C.java": text,
    }
    row = spring(run, files)
    assert (row.auth_status, row.ownership) == (expected, own), row.reasons
