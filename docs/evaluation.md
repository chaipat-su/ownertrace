# Evaluation

## How it was measured

Endpoints were sampled at random from open source applications that had not been used in
development. The expected answer was read from the source and written down before the tool ran once.
Then the causes of wrong and unknown answers were fixed, and the same endpoints were run again.

- **Blind** is the first run. It is the only number that says something about new code.
- **After fixes** shows that the fixes work. It says nothing about new code.
- The reader was the AI assistant that also wrote the tool, so the labels are not independent.
- "Wrong" is a definite answer that differs from the label. `UNKNOWN` is counted separately.

## Results

| Round | Endpoints | Access, blind: right / `UNKNOWN` / wrong | After fixes | Ownership, blind | After fixes |
| --- | --- | --- | --- | --- | --- |
| 1 | 44 | 18 / 26 / 0 | 44 / 0 / 0 | 37 / 5 / 2 | 26 / 17 / 1 |
| A | 44 | 37 / 4 / 3 | 43 / 1 / 0 | 38 / 3 / 3 | 39 / 5 / 0 |
| B | 69 | 18 / 38 / 13 | 45 / 24 / 0 | 42 / 15 / 12 | 66 / 3 / 0 |
| C | 65 | 21 / 31 / 13 | 45 / 20 / 0 | 30 / 30 / 5 | 48 / 17 / 0 |
| D | 54 | 9 / 28 / 17 | 51 / 2 / 1 | 31 / 19 / 4 | 37 / 17 / 0 |

Round 1 was not run again after the later rounds. The rounds cannot be compared with each other,
because each one has other applications.

| Round | Applications |
| --- | --- |
| 1 | ecommerce-microservices `2d68782`, nestjs-microservice-boilerplate-api `2b2edb0`, FastAPI-Backend-Template `d2e931b`, fastapi-best-architecture `20f1457` |
| A | techbuzz `b7a989c`, bookstore `5899a53`, resume `91c8624`, hoppscotch `f690151`, open-webui `8f8ff29` |
| B | mealie `6e55ffb`, langflow `25c7159`, immich `9fb8ce7`, mall `dcaa93b`, litemall `a1ef964` |
| C | dispatch `dd2837e`, polar `343e5fd`, docmost `3144fc3`, novu `35c6be5`, mall4j `9178841`, apollo `a8eeeb6` |
| D | khoj `df727c9`, argilla `5338519`, teable `e2cc8d0`, traduora `1d046de`, newbee-mall-api `0879d5a`, mblog `f133cb2` |

## What went wrong in round D

- newbee-mall-api, 9 rows: the login is in a `HandlerMethodArgumentResolver`, which was not read. All
  rows said `NO_CHECK_FOUND`.
- teable, 8 rows: the global guard is in module options held by a constant, and was not seen. The scan
  also took longer than the limit of 110 seconds, so its first results come from a second run
  without a limit.
- Ownership, 4 rows with `NOT_FOUND`: three depended on that guard, and one on a Shiro login.
- argilla, 1 row, still wrong: a policy object lets only owners in, and the row says
  `AUTHENTICATED`. Its `review_reason` now points to the call.

For mall and most of the remaining `UNKNOWN` rows, the rules come from configuration or from code
outside of the source tree. For teable, the guard picks the ID at run time.

Labels were corrected after the first run where they did not follow the definition of the columns:
four routes in round D have no check and no rule that makes them public, so `NO_CHECK_FOUND` is
right for them as well as `PUBLIC`. All four were `UNKNOWN` in the blind run, so the blind numbers do
not change.

A later run on all endpoints of traduora showed a mistake that the sample had missed: 13 routes
marked `@Access('public')` were `ROLE_BASED` with the role `public`. They are `UNKNOWN` now, with that
reason. A sample of nine endpoints does not find every problem of an application.

## Comparing two commits

`ci/compare.sh` was run with Noir 1.6.0 on real repositories:

| Change | Result |
| --- | --- |
| mealie, 120 commits | nothing to review |
| traduora, 20 commits with 15 new endpoints | 15 `unclear` |
| newbee-mall-api, ownership check and login parameter removed by hand | both found |
| traduora, `@Access` changed to `public` by hand | found as `unclear`, so it cannot fail a job |

The GitHub Action ran on a pull request with a small demo application. It reported the three changes
that were made on purpose: a removed ownership filter, an admin check that became a login check, and
a new endpoint without a check.

## What this means

On an application with a style of its own, expect many `UNKNOWN` rows, and check a few rows by hand
before you trust the rest. A wrong answer usually affects a whole application at once, because one
unread guard or filter covers all of its routes. If nearly every row says `NO_CHECK_FOUND`, the
access rules were probably not recognized.

## Applications used in development

The tool was also run on 18 other open source applications, including WebGoat, crAPI, Ghostfolio
and RuoYi-FastAPI. They shaped the rules, so they are regression tests and not evidence of accuracy.
