"""Every rule RepoRisk runs, listed explicitly."""

from __future__ import annotations

from reporisk.rules.base import Rule
from reporisk.rules.secrets import PRIVATE_KEY_RULE

RULES: tuple[Rule, ...] = (PRIVATE_KEY_RULE,)
