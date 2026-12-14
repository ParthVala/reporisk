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
def test_unknown_key_raises_and_names_the_key(tmp_path, name):
    write(tmp_path, name, '[tool.reporisk]\nexlude = ["a"]\n')
    with pytest.raises(ValueError, match="exlude"):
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
