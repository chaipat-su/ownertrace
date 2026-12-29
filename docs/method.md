# Method

## Access

1. Each framework reader turns the rules that apply to a route into one expression of AND, OR and
   NOT over simple requirements, each with its file and line.
2. The expression is evaluated for an anonymous caller, an ordinary user and a user with every
   role. A requirement that cannot be read has a third value, unknown.
3. The result is `UNKNOWN` only if the unread part can change the answer.

For example, `@custom` stands for a call that cannot be read:

| Rule | Anonymous | Ordinary user | Every role | Result |
| --- | --- | --- | --- | --- |
| `permitAll()` | in | in | in | `PUBLIC` |
| `isAuthenticated()` | out | in | in | `AUTHENTICATED` |
| `hasRole('ADMIN')` | out | out | in | `ROLE_BASED` |
| `hasRole('ADMIN') and @custom` | out | out | ? | `ROLE_BASED`, with a reason |
| `isAuthenticated() and @custom` | out | ? | ? | `UNKNOWN` |

Spring uses the first rule that matches, so the rules are evaluated in the order in which they are
written. In [the example](../examples/orders/src/main/java/shop/SecurityConfig.java), line 18 asks
for the role `ADMIN` on `/orders/export`. Line 17 already matches that path, so any logged-in user
gets the export. Picking the longest pattern instead would report `ADMIN`.

## Ownership

One tracer serves all three languages. The parsers lower Java, Python and TypeScript to a small
common representation, so framework code never touches a syntax tree.

1. Object IDs and the current user get labels.
2. The tracer follows the labels through project functions up to a fixed depth.
3. A check is a comparison of data loaded with an ID against the user, or a query filtered by
   both. A comparison counts only if the code acts on it.
4. A call that receives the ID and cannot be followed gives `UNKNOWN`.

## Related research

| Work | Idea used here |
| --- | --- |
| [Sun et al., USENIX Security 2011](https://www.cs.ucdavis.edu/~su/publications/security11.pdf) | Derive the intended access from the code itself, without a specification |
| [Near and Jackson, SPACE, ICSE 2016](https://dspace.mit.edu/handle/1721.1/102281) | Extract the condition that guards each data access and compare it with known patterns |
| [BolaRay, CCS 2024](https://leehaofeng.github.io/papers/2024-BolaRay.pdf) | Object-level checks take several forms, including ownership and membership |
| [MOCGuard, S&P 2025](https://lfysec.github.io/paper/mocguard-oakland25.pdf) | Look for the check in SQL conditions as well as in code comparisons |

These tools report vulnerabilities, and some use the database schema. ownertrace reports evidence
for a person and does not implement their algorithms, so their published accuracy does not apply
to it.

CSV cells are protected as described by
[OWASP](https://owasp.org/www-community/attacks/CSV_Injection).
