"""Field-by-field comparison of the config a replica was checked against.

Promotion rewrites specific fields (port mapping, egress proxy, discovery
domain) and may also change unrelated ones.  We need to know *which* paths
changed so that only the checks bound to those paths are invalidated, and so a
reviewer can see the difference rather than a boolean.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence, Tuple

from .canon import canonical


_MISSING = object()


def _walk(node: Any, prefix: Tuple[str, ...]) -> Iterable[Tuple[Tuple[str, ...], Any]]:
    if isinstance(node, Mapping):
        if not node:
            yield prefix, {}
            return
        for key in sorted(node):
            yield from _walk(node[key], prefix + (str(key),))
        return
    if isinstance(node, (list, tuple)):
        if not node:
            yield prefix, []
            return
        for index, item in enumerate(node):
            yield from _walk(item, prefix + (str(index),))
        return
    yield prefix, node


def _at(root: Any, path: Sequence[str]) -> Any:
    node = root
    for part in path:
        if isinstance(node, Mapping):
            if part not in node:
                return _MISSING
            node = node[part]
        elif isinstance(node, (list, tuple)):
            try:
                node = node[int(part)]
            except (ValueError, IndexError):
                return _MISSING
        else:
            return _MISSING
    return node


def _dot(path: Sequence[str]) -> str:
    return ".".join(path) if path else "<root>"


def value_at(root: Any, path: str) -> Any:
    """Resolve a dotted path against a nested config.

    Raises ``KeyError`` when any segment is absent, so a check bound to a path
    that no longer exists fails loudly instead of passing vacuously.
    """
    node = root
    for part in (path.split(".") if path else []):
        if isinstance(node, Mapping) and part in node:
            node = node[part]
        elif isinstance(node, (list, tuple)) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            raise KeyError(path)
    return node


@dataclass(frozen=True)
class ConfigDelta:
    """One leaf-level difference between two configurations."""

    path: str
    before: Any
    after: Any
    kind: str  # "changed" | "added" | "removed"

    @property
    def top_level(self) -> str:
        return self.path.split(".", 1)[0] if self.path != "<root>" else "<root>"


@dataclass(frozen=True)
class Diff:
    before_hash: str
    after_hash: str
    deltas: Tuple[ConfigDelta, ...]

    @property
    def changed(self) -> bool:
        return bool(self.deltas)

    @property
    def paths(self) -> Tuple[str, ...]:
        return tuple(delta.path for delta in self.deltas)

    @property
    def top_level(self) -> Tuple[str, ...]:
        return tuple(sorted({delta.top_level for delta in self.deltas}))

    def touching(self, prefixes: Sequence[str]) -> Tuple[ConfigDelta, ...]:
        """Deltas whose path is at or under any of ``prefixes``."""
        found = []
        for delta in self.deltas:
            for prefix in prefixes:
                if delta.path == prefix or delta.path.startswith(prefix + "."):
                    found.append(delta)
                    break
        return tuple(found)

    def render(self) -> str:
        if not self.deltas:
            return f"no config change ({self.before_hash[:15]} = {self.after_hash[:15]})"
        lines = [f"{len(self.deltas)} config change(s):"]
        for delta in self.deltas:
            if delta.kind == "added":
                lines.append(f"  + {delta.path} = {delta.after!r}")
            elif delta.kind == "removed":
                lines.append(f"  - {delta.path} (was {delta.before!r})")
            else:
                lines.append(f"  ~ {delta.path}: {delta.before!r} -> {delta.after!r}")
        return "\n".join(lines)


def compare_configs(before: Mapping[str, Any], after: Mapping[str, Any],
                    before_hash: str, after_hash: str) -> Diff:
    """Compare every leaf, including additions and removals."""
    flat_before = dict(_walk(before, ()))
    flat_after = dict(_walk(after, ()))

    deltas = []
    for path in sorted(set(flat_before) | set(flat_after)):
        old = flat_before.get(path, _MISSING)
        new = flat_after.get(path, _MISSING)
        if old is _MISSING:
            deltas.append(ConfigDelta(_dot(path), None, new, "added"))
        elif new is _MISSING:
            deltas.append(ConfigDelta(_dot(path), old, None, "removed"))
        elif canonical(old) != canonical(new):
            deltas.append(ConfigDelta(_dot(path), old, new, "changed"))
    return Diff(before_hash=before_hash, after_hash=after_hash, deltas=tuple(deltas))


def diff(before: Mapping[str, Any], after: Mapping[str, Any],
         before_hash: str | None = None, after_hash: str | None = None) -> Diff:
    """Convenience wrapper that hashes the two configs if hashes are omitted."""
    from .canon import fingerprint

    return compare_configs(
        before,
        after,
        before_hash or fingerprint(before),
        after_hash or fingerprint(after),
    )
