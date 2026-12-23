import dataclasses

import pytest

from reporisk.config import Config, load_config

DEFAULT_MAX_FILE_SIZE = 1_048_576
CONFIG_FILES = [".reporisk.toml", "pyproject.toml"]


def write(root, name, text):
    (root / name).write_text(text, encoding="utf-8")


def test_defaults_without_config_files(tmp_path):
    config = load_config(tmp_path)
    assert config.exclude == ()
    assert config.max_file_size == DEFAULT_MAX_FILE_SIZE


def test_config_is_immutable():
    with pytest.raises(dataclasses.FrozenInstanceError):
        Config().max_file_size = 1


@pytest.mark.parametrize("name", CONFIG_FILES)
def test_reads_tool_reporisk_table(tmp_path, name):
    write(tmp_path, name, '[tool.reporisk]\nexclude = ["*.log", "vendor"]\nmax_file_size = 10\n')
    assert load_config(tmp_path) == Config(exclude=("*.log", "vendor"), max_file_size=10)


def test_other_tools_in_pyproject_are_ignored(tmp_path):
    write(
        tmp_path,
        "pyproject.toml",
        '[project]\nname = "x"\n[tool.ruff]\nline-length = 100\n[tool.reporisk]\nexclude = ["a"]\n',
    )
    assert load_config(tmp_path).exclude == ("a",)


def test_missing_key_keeps_its_default(tmp_path):
    write(tmp_path, ".reporisk.toml", '[tool.reporisk]\nexclude = ["a"]\n')
    assert load_config(tmp_path) == Config(exclude=("a",), max_file_size=DEFAULT_MAX_FILE_SIZE)


def test_reporisk_toml_wins_over_pyproject(tmp_path):
    write(tmp_path, ".reporisk.toml", '[tool.reporisk]\nexclude = ["a"]\n')
    write(tmp_path, "pyproject.toml", '[tool.reporisk]\nexclude = ["b"]\nmax_file_size = 10\n')
    assert load_config(tmp_path) == Config(exclude=("a",))


def test_empty_reporisk_toml_still_wins(tmp_path):
    write(tmp_path, ".reporisk.toml", "")
    write(tmp_path, "pyproject.toml", '[tool.reporisk]\nexclude = ["b"]\n')
    assert load_config(tmp_path) == Config()


@pytest.mark.parametrize("text", ['[project]\nname = "x"\n', "[tool.ruff]\nline-length = 100\n"])
def test_pyproject_without_reporisk_table_gives_defaults(tmp_path, text):
    write(tmp_path, "pyproject.toml", text)
    assert load_config(tmp_path) == Config()


@pytest.mark.parametrize("name", CONFIG_FILES)
@pytest.mark.parametrize("content", [b"[tool.reporisk\n", b"\xff\xfe"])
def test_unreadable_toml_raises_and_names_the_file(tmp_path, name, content):
    (tmp_path / name).write_bytes(content)
    with pytest.raises(ValueError, match=name):
        load_config(tmp_path)


@pytest.mark.parametrize("name", CONFIG_FILES)
def test_unknown_key_raises(tmp_path, name):
    write(tmp_path, name, '[tool.reporisk]\nexlude = ["a"]\n')
    with pytest.raises(ValueError, match=r"unknown key in \[tool\.reporisk\]"):
        load_config(tmp_path)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("max_file_size", '"big"'),
        ("max_file_size", "1.5"),
        ("max_file_size", "true"),
        ("max_file_size", "0"),
        ("max_file_size", "-1"),
        ("exclude", '"*.log"'),
        ("exclude", '["a", 1]'),
    ],
)
def test_wrong_type_or_value_raises(tmp_path, key, value):
    write(tmp_path, ".reporisk.toml", f"[tool.reporisk]\n{key} = {value}\n")
    with pytest.raises(ValueError, match=key):
        load_config(tmp_path)


@pytest.mark.parametrize("name", CONFIG_FILES)
@pytest.mark.parametrize("text", ["tool = 1\n", "[tool]\nreporisk = 1\n"])
def test_non_table_raises(tmp_path, name, text):
    write(tmp_path, name, text)
    with pytest.raises(ValueError, match="table"):
        load_config(tmp_path)


@pytest.mark.parametrize("text", ['exclude = ["a"]\n', "[reporisk]\nmax_file_size = 10\n"])
def test_top_level_key_in_reporisk_toml_raises(tmp_path, text):
    write(tmp_path, ".reporisk.toml", text)
    with pytest.raises(ValueError, match=r"\[tool\.reporisk\]"):
        load_config(tmp_path)


# Made-up values, built from parts so that this file holds no secret-shaped string.
KEY_ID = "AKIA" + "IOSFODNN7" + "EXAMPLE"
BARE_SECRET = "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY"

# (file content, a piece of the expected message)
QUOTING_CONFIGS = {
    "unknown key": (f"[tool.reporisk]\n{KEY_ID} = 1\n", "unknown key"),
    "table declared twice": (f'["{BARE_SECRET}"]\n["{BARE_SECRET}"]\n', "line 2, column"),
    "key set twice": (f'"{BARE_SECRET}" = 1\n"{BARE_SECRET}" = 1\n', "line 2, column"),
}


def config_error(root):
    with pytest.raises(ValueError) as caught:
        load_config(root)
    return str(caught.value)


@pytest.mark.parametrize("name", CONFIG_FILES)
@pytest.mark.parametrize("case", QUOTING_CONFIGS)
def test_errors_never_quote_the_file(tmp_path, name, case):
    content, expected = QUOTING_CONFIGS[case]
    write(tmp_path, name, content)

    message = config_error(tmp_path)

    assert message.startswith(f"{name}: ")
    assert expected in message
    assert KEY_ID not in message
    assert BARE_SECRET not in message


def test_stray_table_error_does_not_name_it(tmp_path):
    write(tmp_path, ".reporisk.toml", f'"{BARE_SECRET}" = 1\n')
    message = config_error(tmp_path)
    assert message.startswith(".reporisk.toml: ")
    assert "[tool.reporisk]" in message
    assert BARE_SECRET not in message


def test_toml_error_reports_type_and_position_only(tmp_path):
    write(tmp_path, ".reporisk.toml", "[tool.reporisk\n")
    assert config_error(tmp_path) == ".reporisk.toml: TOMLDecodeError at line 1, column 15"


def test_encoding_error_reports_type_and_position_only(tmp_path):
    (tmp_path / ".reporisk.toml").write_bytes(b"a = 1\n\xff")
    assert config_error(tmp_path) == ".reporisk.toml: UnicodeDecodeError at byte 6"


def symlink_config(tmp_path, name, content=None):
    """A scan root whose config file is a symlink to a file outside it, or to nothing."""
    target = tmp_path / "outside.toml"
    if content is not None:
        target.write_text(content, encoding="utf-8")
    root = tmp_path / "repo"
    root.mkdir()
    (root / name).symlink_to(target)
    return root


@pytest.mark.parametrize("name", CONFIG_FILES)
@pytest.mark.parametrize(
    "content",
    ['[tool.reporisk]\nexclude = ["*"]\n', f'["{BARE_SECRET}"]\n', None],
    ids=["valid", "private", "dangling"],
)
def test_symlinked_config_is_refused(tmp_path, name, content):
    root = symlink_config(tmp_path, name, content)
    assert config_error(root) == f"{name}: symlinked config files are not followed"


def test_unused_symlinked_pyproject_is_ignored(tmp_path):
    # Guard: .reporisk.toml wins, so pyproject.toml is never opened.
    root = symlink_config(tmp_path, "pyproject.toml", "[tool.reporisk\n")
    write(root, ".reporisk.toml", '[tool.reporisk]\nexclude = ["a"]\n')
    assert load_config(root) == Config(exclude=("a",))
