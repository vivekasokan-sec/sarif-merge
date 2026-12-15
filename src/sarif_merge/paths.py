"""URI normalisation and operator-supplied path globs.

Identity uses the canonical path from :class:`PathIndex`, not the raw URI.
Two relative paths are equal only when normalisation makes them identical.
An absolute URI is folded onto a relative one only when the relative path is
the longest suffix of that absolute URI among the paths in the same index.
A one-segment relative path such as ``orders.py`` is never folded this way.
"""

from __future__ import annotations

import functools
import re
from urllib.parse import unquote

from sarif_merge.errors import InputError

_GLOB_LIMIT = 512


def is_absolute(path: str) -> bool:
    if path.startswith("/"):
        return True
    return len(path) >= 3 and path[0].isalpha() and path[1] == ":" and path[2] == "/"


def _file_uri_path(text: str) -> str | None:
    if not text.casefold().startswith("file:"):
        return None
    rest = text[5:]
    if rest.startswith("///"):
        return rest[2:]
    if rest.startswith("//"):
        host_path = rest[2:]
        slash = host_path.find("/")
        if slash == -1:
            return ""
        return host_path[slash:]
    if rest.startswith("/"):
        return rest
    return None


def _collapse(text: str) -> str:
    drive = ""
    absolute = text.startswith("/")
    body = text
    if not absolute and len(text) >= 2 and text[0].isalpha() and text[1] == ":":
        drive = text[:2]
        body = text[2:]
        if body.startswith("/"):
            absolute = True
            body = body[1:]
    elif absolute:
        body = text[1:]

    parts: list[str] = []
    for part in body.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            elif not absolute and not drive:
                parts.append("..")
            continue
        parts.append(part)
    joined = "/".join(parts)
    if drive:
        return f"{drive}/{joined}" if joined else f"{drive}/"
    if absolute:
        return f"/{joined}" if joined else "/"
    return joined


def normalize_uri(uri: str) -> str:
    """Return a posix path with ``file:`` stripped, ``.`` and ``..`` resolved."""
    text = uri.strip().replace("\\", "/")
    file_path = _file_uri_path(text)
    if file_path is not None:
        text = file_path
    text = unquote(text).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return _collapse(text)


def _apply_prefixes(path: str, prefixes: tuple[str, ...]) -> str:
    for prefix in prefixes:
        if not prefix:
            continue
        if path == prefix:
            return ""
        if path.startswith(prefix + "/"):
            return path[len(prefix) + 1 :]
    return path


class PathIndex:
    """Canonical paths for one merge, including the baseline when there is one."""

    def __init__(
        self,
        uris: tuple[str, ...] | list[str],
        *,
        strip_prefixes: tuple[str, ...] = (),
        ignore_case: bool = False,
    ) -> None:
        self._prefixes = tuple(
            normalize_uri(prefix).rstrip("/") for prefix in strip_prefixes if prefix.strip()
        )
        self._ignore_case = ignore_case
        if ignore_case:
            self._prefixes = tuple(prefix.casefold() for prefix in self._prefixes)
        prepared = [self.prepare(uri) for uri in uris if uri.strip()]
        self._parent: dict[str, str] = {path: path for path in prepared}
        relatives = [path for path in prepared if path and not is_absolute(path) and "/" in path]
        absolutes = [path for path in prepared if is_absolute(path)]
        for absolute in absolutes:
            matches = [rel for rel in relatives if absolute.endswith("/" + rel)]
            if not matches:
                continue
            best = max(matches, key=lambda rel: (len(rel), rel))
            self._union(absolute, best)
        groups: dict[str, list[str]] = {}
        for path in list(self._parent):
            groups.setdefault(self._find(path), []).append(path)
        self._label: dict[str, str] = {}
        for root, group in groups.items():
            pool = [item for item in group if not is_absolute(item)] or group
            label = min(pool, key=lambda item: (item.count("/"), len(item), item))
            for item in group:
                self._label[item] = label
            self._label[root] = label

    def prepare(self, uri: str) -> str:
        path = normalize_uri(uri)
        if self._ignore_case:
            path = path.casefold()
        return _apply_prefixes(path, self._prefixes)

    def canonical(self, uri: str) -> str:
        if not uri.strip():
            return ""
        prepared = self.prepare(uri)
        if not prepared:
            return ""
        if prepared not in self._parent:
            return prepared
        return self._label.get(self._find(prepared), prepared)

    def _find(self, path: str) -> str:
        while self._parent[path] != path:
            self._parent[path] = self._parent[self._parent[path]]
            path = self._parent[path]
        return path

    def _union(self, left: str, right: str) -> None:
        left_root = self._find(left)
        right_root = self._find(right)
        if left_root == right_root:
            return
        if left_root < right_root:
            self._parent[right_root] = left_root
        else:
            self._parent[left_root] = right_root


def location_token(uri: str, line: int | None, index: PathIndex) -> str:
    canonical = index.canonical(uri) if uri.strip() else ""
    if not canonical:
        canonical = "<no-path>"
    return f"{canonical}|{line or 0}"


@functools.lru_cache(maxsize=256)
def compile_glob(pattern: str) -> re.Pattern[str]:
    if not pattern or "\n" in pattern or "\x00" in pattern:
        raise InputError("path glob is empty or contains a newline or NUL")
    if len(pattern) > _GLOB_LIMIT:
        raise InputError(f"path glob is longer than {_GLOB_LIMIT} characters")
    parts = ["^"]
    cursor = 0
    while cursor < len(pattern):
        if pattern.startswith("**/", cursor):
            parts.append("(?:.*/)?")
            cursor += 3
            continue
        if pattern.startswith("**", cursor):
            parts.append(".*")
            cursor += 2
            continue
        char = pattern[cursor]
        if char == "*":
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(char))
        cursor += 1
    parts.append("$")
    return re.compile("".join(parts))


def glob_match(pattern: str, path: str) -> bool:
    return compile_glob(pattern).fullmatch(path) is not None
