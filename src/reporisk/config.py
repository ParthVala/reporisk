"""Load scan settings from the scanned repository."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    """Settings for one scan."""

    exclude: tuple[str, ...] = ()
    max_file_size: int = 1_048_576


def load_config(root: Path) -> Config:
    """Read `[tool.reporisk]` from `.reporisk.toml`, else from `pyproject.toml`.

    Only the first of those files that exists is read; they are not merged.
    Raises ValueError for invalid TOML, unknown keys and bad values.
    """
    own_file = root / ".reporisk.toml"
    if own_file.is_file():
        data = _read_toml(own_file)
        # A setting outside [tool] would otherwise be silently ignored.
        stray = sorted(data.keys() - {"tool"})
        if stray:
            raise ValueError(
                f"{own_file.name}: settings belong under [tool.reporisk], found: {', '.join(stray)}"
            )
        return _parse_config(data, own_file.name)

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        return _parse_config(_read_toml(pyproject), pyproject.name)

    return Config()


def _read_toml(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except ValueError as error:  # bad TOML or bad UTF-8
        raise ValueError(f"{path.name}: {error}") from error


def _parse_config(data: dict[str, object], source: str) -> Config:
    """Validate the `[tool.reporisk]` table. `source` names the file in errors."""
    table: object = data
    for key in ("tool", "reporisk"):
        table = table.get(key, {})
        if not isinstance(table, dict):
            raise ValueError(f"{source}: {key!r} must be a table")

    unknown = sorted(table.keys() - {"exclude", "max_file_size"})
    if unknown:
        raise ValueError(f"{source}: unknown key(s) in [tool.reporisk]: {', '.join(unknown)}")

    exclude = table.get("exclude", list(Config.exclude))
    if not isinstance(exclude, list) or not all(isinstance(glob, str) for glob in exclude):
        raise ValueError(f"{source}: exclude must be a list of strings")

    max_file_size = table.get("max_file_size", Config.max_file_size)
    # type() rather than isinstance(): bool is a subclass of int.
    if type(max_file_size) is not int or max_file_size <= 0:
        raise ValueError(f"{source}: max_file_size must be a positive integer")

    return Config(exclude=tuple(exclude), max_file_size=max_file_size)
