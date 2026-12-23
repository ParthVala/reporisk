"""Load scan settings from the scanned repository."""

from __future__ import annotations

import re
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
    Raises ValueError for invalid TOML, unknown keys, bad values and a symlinked config
    file. Its message never quotes the file, which can hold secrets.
    """
    own_file = root / ".reporisk.toml"
    if _is_config_file(own_file):
        data = _read_toml(own_file)
        # A setting outside [tool] would otherwise be silently ignored.
        if data.keys() - {"tool"}:
            raise ValueError(f"{own_file.name}: settings belong under [tool.reporisk]")
        return _parse_config(data, own_file.name)

    pyproject = root / "pyproject.toml"
    if _is_config_file(pyproject):
        return _parse_config(_read_toml(pyproject), pyproject.name)

    return Config()


def _is_config_file(path: Path) -> bool:
    """True if there's a config file to read. Raises ValueError for a symlink.

    A link can point outside the repository. Ignoring it would silently change the
    settings, so the scan stops instead.
    """
    if path.is_symlink():
        raise ValueError(f"{path.name}: symlinked config files are not followed")
    return path.is_file()


def _read_toml(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except ValueError as error:  # bad TOML or bad UTF-8
        # `from None`: the original message can quote the file.
        raise ValueError(f"{path.name}: {_describe_error(error)}") from None


def _describe_error(error: ValueError) -> str:
    """The error's type and position, without its message."""
    name = type(error).__name__
    if isinstance(error, UnicodeDecodeError):
        return f"{name} at byte {error.start}"
    # tomllib puts the position at the very end of the message. Anchoring there means
    # a key name in the message can't pass for one.
    position = re.search(r"\(at (line \d+, column \d+|end of document)\)\Z", str(error))
    return f"{name} at {position[1]}" if position else name


def _parse_config(data: dict[str, object], source: str) -> Config:
    """Validate the `[tool.reporisk]` table. `source` names the file in errors."""
    table: object = data
    for key in ("tool", "reporisk"):
        table = table.get(key, {})
        if not isinstance(table, dict):
            raise ValueError(f"{source}: {key!r} must be a table")

    if table.keys() - {"exclude", "max_file_size"}:
        raise ValueError(
            f"{source}: unknown key in [tool.reporisk] (allowed: exclude, max_file_size)"
        )

    exclude = table.get("exclude", list(Config.exclude))
    if not isinstance(exclude, list) or not all(isinstance(glob, str) for glob in exclude):
        raise ValueError(f"{source}: exclude must be a list of strings")

    max_file_size = table.get("max_file_size", Config.max_file_size)
    # type() rather than isinstance(): bool is a subclass of int.
    if type(max_file_size) is not int or max_file_size <= 0:
        raise ValueError(f"{source}: max_file_size must be a positive integer")

    return Config(exclude=tuple(exclude), max_file_size=max_file_size)
