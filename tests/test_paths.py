import pytest

from sarif_merge.errors import InputError
from sarif_merge.paths import PathIndex, compile_glob, glob_match, normalize_uri


def test_normalize_file_uri_and_dot_segments() -> None:
    assert normalize_uri("file:///github/workspace/src/api/orders.py") == (
        "/github/workspace/src/api/orders.py"
    )
    assert normalize_uri("file://localhost/github/workspace/src/api/orders.py") == (
        "/github/workspace/src/api/orders.py"
    )
    assert normalize_uri("src/api/./orders.py") == "src/api/orders.py"
    assert normalize_uri(".\\src\\api\\orders.py") == "src/api/orders.py"
    assert normalize_uri("src/api/../api/orders.py") == "src/api/orders.py"
    assert normalize_uri("src//api/orders.py") == "src/api/orders.py"


def test_longest_relative_suffix_wins() -> None:
    index = PathIndex(
        [
            "/repo/src/api/orders.py",
            "src/api/orders.py",
            "api/orders.py",
        ]
    )
    assert index.canonical("/repo/src/api/orders.py") == "src/api/orders.py"
    assert index.canonical("src/api/orders.py") == "src/api/orders.py"
    assert index.canonical("api/orders.py") == "api/orders.py"


def test_basename_does_not_match_an_absolute_path() -> None:
    index = PathIndex(["/repo/src/api/orders.py", "orders.py"])
    assert index.canonical("/repo/src/api/orders.py") == "/repo/src/api/orders.py"
    assert index.canonical("orders.py") == "orders.py"


def test_strip_prefix_and_case() -> None:
    index = PathIndex(
        ["/Build/Src/Api/Orders.py"],
        strip_prefixes=("/Build",),
        ignore_case=True,
    )
    assert index.canonical("/build/src/api/orders.py") == "src/api/orders.py"


def test_globs() -> None:
    assert glob_match("src/**/*.py", "src/api/orders.py")
    assert glob_match("src/**/*.py", "src/orders.py")
    assert not glob_match("src/*.py", "src/api/orders.py")
    assert glob_match("src/*.py", "src/orders.py")
    assert glob_match("infra/**", "infra/main.tf")
    assert not glob_match("infra/**", ".env")
    assert glob_match("**/*.py", "src/api/orders.py")
    assert not glob_match("**/*.py", "infra/main.tf")


def test_bad_glob() -> None:
    with pytest.raises(InputError):
        compile_glob("")
    with pytest.raises(InputError):
        compile_glob("a\nb")
    with pytest.raises(InputError):
        compile_glob("x" * 513)
