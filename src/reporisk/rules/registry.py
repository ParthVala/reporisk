"""Every rule RepoRisk runs, listed explicitly."""

from __future__ import annotations

from reporisk.rules.base import Rule
from reporisk.rules.secrets import ACCESS_KEY_RULE, PRIVATE_KEY_RULE

RULES: tuple[Rule, ...] = (ACCESS_KEY_RULE, PRIVATE_KEY_RULE)
