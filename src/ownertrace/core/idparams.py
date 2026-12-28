"""Decide which request values probably name an object.

The path is where IDs normally live, so the list there is wide. Query and body fields are
more often filters or content, so only names that clearly say "identifier" count.
"""

from __future__ import annotations

import re

_STRICT = re.compile(
    r"(?i:^(id|_id|ids|pk|uuid|guid|uid|oid)$|(_|-)(id|ids|uuid|guid|uid|pk|no)$"
    r"|^(account|order|invoice|card|ticket|customer|member|policy|contract)_?(no|num|number)$)"
    r"|[a-z0-9](Id|ID|Ids|IDs|Uuid|UUID|Guid|Uid|Pk|No)$"
)
_WIDE = re.compile(
    r"(?i)(^|_)(slug|key|code|ref|reference|number|no|username|user_?name|user|email|login|account|"
    r"owner|handle|hash|token|file_?name|file|path|name|vin|isbn|sku)$|[a-z](Number|Slug|Key|Name|Code|Ref)$"
    r"|(^|_)identifier$|(?-i:[a-z]Identifier$)"
)
# Identifiers of technical things, not of objects somebody owns.
_NOT_OBJECTS = re.compile(
    r"(?i)^(client|session|request|correlation|trace|span|transaction_trace|idempotency|google|"
    r"facebook|apple|device|csrf|locale|lang)_?-?(id|token)$|^app_?-?token$"
)


# In a path, /sessions/{sessionId} and /devices/{deviceId} do name an object.
_NOT_PATH_OBJECTS = re.compile(
    r"(?i)^(request|correlation|trace|span|transaction_trace|idempotency|csrf|locale|lang)"
    r"_?-?(id|token)$"
)


def is_path_id(name: str) -> bool:
    if _NOT_PATH_OBJECTS.match(name):
        return False
    return bool(_STRICT.search(name) or _WIDE.search(name))


def is_value_id(name: str) -> bool:
    return bool(_STRICT.search(name)) and not _NOT_OBJECTS.match(name)


def path_variables(template: str) -> list[str]:
    """Names in /orders/{id}, /orders/{id:[0-9]+}, /files/{path:path} and /orders/:id."""
    names = re.findall(r"\{\*?([\w-]+)(?::[^{}]*)?\}", template)
    names += re.findall(r"/:([A-Za-z_]\w*)", template)
    return list(dict.fromkeys(names))
