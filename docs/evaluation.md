# Evaluation

## Endpoints labelled before the first run

Endpoints with a path parameter were sampled at random (seed 7) from applications that had not
been used in development. One person's reading of the source gave the expected answer before the
tool ran. Here that reader was the AI assistant that also wrote the tool, so the labels are not
independent.

| Application | Sample | Access right | Access `UNKNOWN` | Access wrong |
| --- | --- | --- | --- | --- |
| ecommerce-microservices `2d68782` (Spring) | 14 | 13 | 1 | 0 |
| nestjs-microservice-boilerplate-api `2b2edb0` | 14 | 0 | 14 | 0 |
| FastAPI-Backend-Template `d2e931b` | 2 | 0 | 2 | 0 |
| fastapi-best-architecture `20f1457` | 14 | 5 | 9 | 0 |
| **Total** | **44** | **18** | **26** | **0** |

"Access" is the `auth_status` column. The role column was compared only in the first run of each
application, for rows with a definite status.

Ownership in the same 44 rows: 37 right, 5 `UNKNOWN`, 2 wrong. Both wrong rows had `NOT_FOUND`
for a value that does not name an owned object, a reset token and a dictionary code. No
sampled endpoint had an ownership check, so this sample says nothing about how well `FOUND` works.

The access rules were then fixed for the causes found. The same rows now give 44 right for access. For
ownership they give 26 right, 17 `UNKNOWN` and 1 wrong: now that the NestJS guards are read, one of
them hands the request to code that reads path parameters. These numbers show that the fixes work,
not how the tool does on new code.

A second NestJS application, ack-nestjs-boilerplate `f9f0ec1`, was run after those fixes, on 14
sampled endpoints. Access was right for 3 and `UNKNOWN` for 11. For the 3, the role column wrongly
showed the name of a feature flag. After another fix it gives 13 right and 1 `UNKNOWN`.
Ownership is `FOUND` for 1, which is right, and `UNKNOWN` for 13.

## What this means

On unfamiliar code, expect many `UNKNOWN` rows and few wrong ones. Each new house style of guards
or dependencies can need support first.

## Applications used in development

The tool was also run on 18 other open source applications, including WebGoat, crAPI, Ghostfolio
and RuoYi-FastAPI. They shaped the rules, so they are regression tests and not evidence of accuracy.
