# SPDX-License-Identifier: GPL-3.0-or-later
"""Normalize SCIM ``userName`` (authentik ``preferred_username``) to Forgejo username rules.

Forgejo usernames may contain ASCII letters, digits, ``-``, ``_`` and ``.``, must start and end
with an alphanumeric character, may not contain consecutive special characters, and are at most
40 characters long. Matching in Forgejo is case-insensitive.
"""

from __future__ import annotations

import re
import unicodedata

MAX_LENGTH = 40
_INVALID = re.compile(r"[^A-Za-z0-9._-]+")
_SPECIAL_RUN = re.compile(r"[._-]{2,}")
_EDGE = "._-"


def normalize_username(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("userName must be a string")
    s = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode("ascii")
    s = s.replace("'", "").strip()
    s = _INVALID.sub("-", s)
    s = _SPECIAL_RUN.sub(lambda m: m.group(0)[0], s)
    s = s.strip(_EDGE)[:MAX_LENGTH].strip(_EDGE)
    if not s:
        raise ValueError(f"userName {raw!r} does not contain any usable characters")
    return s
