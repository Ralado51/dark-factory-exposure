from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Union

ECOSYSTEMS = frozenset(("plain", "wren", "heron", "crane"))

_NUM_PAT = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"({_NUM_PAT})\.({_NUM_PAT})\.({_NUM_PAT})", re.ASCII)
_WREN_IDENT_RE = re.compile(r"[0-9A-Za-z-]+", re.ASCII)
_DIGITS_ONLY_RE = re.compile(r"[0-9]+", re.ASCII)
_NUM_RE = re.compile(_NUM_PAT, re.ASCII)

_HERON_RE = re.compile(
    rf"(?:(?P<epoch>{_NUM_PAT})!)?"
    rf"(?P<release>{_NUM_PAT}(?:\.{_NUM_PAT}){{0,4}})"
    rf"(?:(?P<suf_kind>a|b|rc|\.post|\.dev)(?P<suf_num>{_NUM_PAT}))?",
    re.ASCII,
)
_HERON_SUFFIX_RANK = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}

_CRANE_RE = re.compile(
    rf"(?:(?P<epoch>{_NUM_PAT}):)?"
    rf"(?P<upstream>[0-9][0-9A-Za-z.+~]*)"
    rf"(?:-(?P<revision>[0-9A-Za-z.+~]+))?",
    re.ASCII,
)

# Crane non-digit character order:
# '~' (0) < end-of-run (1) < 'A'..'Z' (2..27) < 'a'..'z' (28..53) < '.' (54) < '+' (55)
_CRANE_CHAR_RANK: dict[str, int] = {"~": 0, ".": 54, "+": 55}
for _i in range(26):
    _CRANE_CHAR_RANK[chr(ord("A") + _i)] = 2 + _i
    _CRANE_CHAR_RANK[chr(ord("a") + _i)] = 28 + _i

_CRANE_EMPTY_PAIR: tuple[tuple[int, ...], int] = ((1,), 0)
_ASCII_DIGITS = frozenset("0123456789")

CranePart = tuple[tuple[tuple[int, ...], int], ...]


def _cmp_crane_part(a: CranePart, b: CranePart) -> int:
    if a == b:
        return 0
    la = len(a)
    lb = len(b)
    if la == lb:
        return -1 if a < b else 1
    m = la if la < lb else lb
    for i in range(m):
        ai = a[i]
        bi = b[i]
        if ai != bi:
            return -1 if ai < bi else 1
    if la < lb:
        for i in range(m, lb):
            bi = b[i]
            if _CRANE_EMPTY_PAIR != bi:
                return -1 if _CRANE_EMPTY_PAIR < bi else 1
    else:
        for i in range(m, la):
            ai = a[i]
            if ai != _CRANE_EMPTY_PAIR:
                return -1 if ai < _CRANE_EMPTY_PAIR else 1
    return 0


@dataclass(frozen=True, slots=True)
class CraneVersionKey:
    epoch: int
    upstream: CranePart
    revision: CranePart

    def _cmp(self, other: CraneVersionKey) -> int:
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        c = _cmp_crane_part(self.upstream, other.upstream)
        if c != 0:
            return c
        return _cmp_crane_part(self.revision, other.revision)

    def __lt__(self, other: object) -> bool:
        if type(other) is not CraneVersionKey:
            return NotImplemented
        if self.epoch != other.epoch:
            return self.epoch < other.epoch
        su = self.upstream
        ou = other.upstream
        if su != ou:
            if len(su) == len(ou):
                return su < ou
            return _cmp_crane_part(su, ou) < 0
        sr = self.revision
        or_ = other.revision
        if sr != or_:
            if len(sr) == len(or_):
                return sr < or_
            return _cmp_crane_part(sr, or_) < 0
        return False

    def __le__(self, other: object) -> bool:
        if not isinstance(other, CraneVersionKey):
            return NotImplemented
        return self._cmp(other) <= 0

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, CraneVersionKey):
            return NotImplemented
        return self._cmp(other) > 0

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, CraneVersionKey):
            return NotImplemented
        return self._cmp(other) >= 0


PlainVersionKey = tuple[int, int, int]
WrenVersionKey = tuple[int, int, int, int, tuple[tuple[int, Union[int, str]], ...]]
HeronVersionKey = tuple[int, tuple[int, int, int, int, int], int, int]
VersionKey = Union[PlainVersionKey, WrenVersionKey, HeronVersionKey, CraneVersionKey]


def _parse_crane_part(part: str) -> CranePart:
    pairs: list[tuple[tuple[int, ...], int]] = []
    i = 0
    n = len(part)
    while i < n:
        nd_ranks: list[int] = []
        while i < n and part[i] not in _ASCII_DIGITS:
            ch = part[i]
            rank = _CRANE_CHAR_RANK.get(ch)
            if rank is None:
                raise ValueError(f"invalid crane character: {ch!r}")
            nd_ranks.append(rank)
            i += 1
        nd_ranks.append(1)  # end-of-run sentinel

        d_start = i
        while i < n and part[i] in _ASCII_DIGITS:
            i += 1
        d_len = i - d_start
        if d_len > 9:
            raise ValueError("crane digit run exceeds 9 digits")
        d_val = int(part[d_start:i]) if d_len > 0 else 0
        pairs.append((tuple(nd_ranks), d_val))

    while pairs and pairs[-1] == _CRANE_EMPTY_PAIR:
        pairs.pop()
    return tuple(pairs)


@lru_cache(maxsize=8192)
def _parse_version_cached(ecosystem: str, version: str) -> VersionKey:
    if ecosystem == "plain":
        m = _PLAIN_RE.fullmatch(version)
        if not m:
            raise ValueError(f"invalid plain version: {version}")
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))

    if ecosystem == "wren":
        # Split optional build metadata '+' first
        plus_idx = version.find("+")
        if plus_idx != -1:
            before_build = version[:plus_idx]
            build_str = version[plus_idx + 1 :]
            if not build_str:
                raise ValueError("empty wren build metadata")
            for ident in build_str.split("."):
                if not _WREN_IDENT_RE.fullmatch(ident):
                    raise ValueError(f"invalid wren build identifier: {ident}")
        else:
            before_build = version

        # Split optional pre-release '-'
        dash_idx = before_build.find("-")
        if dash_idx != -1:
            core_str = before_build[:dash_idx]
            pre_str = before_build[dash_idx + 1 :]
            if not pre_str:
                raise ValueError("empty wren pre-release")
            pre_idents: list[tuple[int, Union[int, str]]] = []
            for ident in pre_str.split("."):
                if not _WREN_IDENT_RE.fullmatch(ident):
                    raise ValueError(f"invalid wren pre-release identifier: {ident}")
                if _DIGITS_ONLY_RE.fullmatch(ident):
                    if not _NUM_RE.fullmatch(ident):
                        raise ValueError(f"invalid numeric wren pre-release identifier: {ident}")
                    # Numeric identifier is newer than alphanumeric -> rank 1 > 0
                    pre_idents.append((1, int(ident)))
                else:
                    pre_idents.append((0, ident))
            no_pre = 0
            pre_tuple = tuple(pre_idents)
        else:
            core_str = before_build
            no_pre = 1
            pre_tuple = ()

        m = _PLAIN_RE.fullmatch(core_str)
        if not m:
            raise ValueError(f"invalid wren core version: {version}")
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)), no_pre, pre_tuple)

    if ecosystem == "heron":
        m = _HERON_RE.fullmatch(version)
        if not m:
            raise ValueError(f"invalid heron version: {version}")
        epoch = int(m.group("epoch")) if m.group("epoch") is not None else 0
        rel_parts = [int(x) for x in m.group("release").split(".")]
        while len(rel_parts) < 5:
            rel_parts.append(0)
        rel_tuple = (rel_parts[0], rel_parts[1], rel_parts[2], rel_parts[3], rel_parts[4])
        suf_kind = m.group("suf_kind")
        suf_rank = _HERON_SUFFIX_RANK[suf_kind]
        suf_num = int(m.group("suf_num")) if m.group("suf_num") is not None else 0
        return (epoch, rel_tuple, suf_rank, suf_num)

    if ecosystem == "crane":
        m = _CRANE_RE.fullmatch(version)
        if not m:
            raise ValueError(f"invalid crane version: {version}")
        epoch = int(m.group("epoch")) if m.group("epoch") is not None else 0
        upstream = _parse_crane_part(m.group("upstream"))
        rev_str = m.group("revision")
        revision = _parse_crane_part(rev_str) if rev_str is not None else ()
        return CraneVersionKey(epoch=epoch, upstream=upstream, revision=revision)

    raise ValueError(f"unknown ecosystem: {ecosystem}")


def parse_version(ecosystem: str, version: str) -> VersionKey:
    """Parse and validate a version string in the given ecosystem.

    Raises ValueError if invalid.
    """
    if type(version) is not str or len(version) == 0 or len(version) > 64:
        raise ValueError("version must be a non-empty string of at most 64 characters")
    if type(ecosystem) is not str:
        raise ValueError(f"unknown ecosystem: {ecosystem}")
    return _parse_version_cached(ecosystem, version)


def version_canon_str(key: VersionKey) -> str:
    """Deterministic injective string representation of a VersionKey (within an ecosystem)."""
    if isinstance(key, CraneVersionKey):
        payload: Any = [key.epoch, key.upstream, key.revision]
    else:
        payload = key
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
