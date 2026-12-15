from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.versions import parse_version, version_canon_str


def assert_strict_order(ecosystem: str, chain: list[str]) -> None:
    keys = [parse_version(ecosystem, v) for v in chain]
    for i in range(len(keys)):
        assert keys[i] == keys[i]
        assert not (keys[i] < keys[i])
        for j in range(i + 1, len(keys)):
            assert keys[i] < keys[j], f"{ecosystem}: expected {chain[i]} < {chain[j]}"
            assert keys[j] > keys[i], f"{ecosystem}: expected {chain[j]} > {chain[i]}"
            assert keys[i] <= keys[j]
            assert keys[j] >= keys[i]
            assert keys[i] != keys[j]
            assert version_canon_str(keys[i]) != version_canon_str(keys[j])


def assert_equal_versions(ecosystem: str, versions: list[str]) -> None:
    keys = [parse_version(ecosystem, v) for v in versions]
    for i in range(len(keys)):
        for j in range(len(keys)):
            assert keys[i] == keys[j], f"{ecosystem}: expected {versions[i]} == {versions[j]}"
            assert not (keys[i] < keys[j])
            assert not (keys[i] > keys[j])
            assert hash(keys[i]) == hash(keys[j])
            assert version_canon_str(keys[i]) == version_canon_str(keys[j])


def test_plain_versions() -> None:
    assert_strict_order(
        "plain",
        ["0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.9.0", "1.10.0", "999999999.999999999.999999999"],
    )
    for bad in [
        "",
        "1.0",
        "1.0.0.0",
        "01.0.0",
        "1.00.0",
        "1.0.0-rc1",
        "1.0.0+build",
        "1000000000.0.0",
        "1.2.a",
        " 1.0.0",
        "1.0.0\n",
    ]:
        with pytest.raises(ValueError):
            parse_version("plain", bad)


def test_wren_versions() -> None:
    # CRITICAL stage-2 rule: numeric pre-release identifier is NEWER than alphanumeric!
    assert_strict_order(
        "wren",
        [
            "1.0.0--",
            "1.0.0-01a",
            "1.0.0-A",
            "1.0.0-Z",
            "1.0.0-a",
            "1.0.0-alpha",
            "1.0.0-alpha.beta",
            "1.0.0-alpha.0",
            "1.0.0-alpha.1",
            "1.0.0-alpha.2",
            "1.0.0-alpha.11",
            "1.0.0-beta",
            "1.0.0-rc.1",
            "1.0.0-rc.2",
            "1.0.0-rc.10",
            "1.0.0-z",
            "1.0.0-0",
            "1.0.0-1",
            "1.0.0-2",
            "1.0.0-10",
            "1.0.0",
            "1.0.1-alpha",
            "1.0.1",
            "1.4.0-rc.2+exp.7",
            "1.4.0+exp.7",
        ],
    )
    assert_equal_versions("wren", ["1.4.0", "1.4.0+exp.7", "1.4.0+001.20261215999999"])
    assert_equal_versions("wren", ["1.4.0-rc.2", "1.4.0-rc.2+exp.7", "1.4.0-rc.2+a-b.000"])
    # Build metadata with hyphens when no pre-release
    assert_equal_versions("wren", ["1.4.0", "1.4.0+a-b"])

    # Length limit 64
    v64 = "1.0.0+" + ("a" * 58)
    assert len(v64) == 64
    parse_version("wren", v64)
    with pytest.raises(ValueError):
        parse_version("wren", v64 + "a")

    for bad in [
        "",
        "1.0",
        "01.0.0",
        "1.0.0-",
        "1.0.0+",
        "1.0.0-01",
        "1.0.0-00",
        "1.0.0-1234567890",
        "1.0.0-a..b",
        "1.0.0-.a",
        "1.0.0-a.",
        "1.0.0+a..b",
        "1.0.0+a+b",
        "1.0.0-a_b",
        "1.0.0+a_b",
    ]:
        with pytest.raises(ValueError):
            parse_version("wren", bad)


def test_heron_versions() -> None:
    assert_strict_order(
        "heron",
        [
            "0.1.dev0",
            "0.1.dev1",
            "0.1a0",
            "0.1a1",
            "0.1b0",
            "0.1rc0",
            "0.1rc1",
            "0.1",
            "0.1.post0",
            "0.1.post1",
            "1.4.2",
            "2.0rc1",
            "2.0",
            "2.0.post3",
            "2.0.0.0.1",
            "3.1.dev0",
            "3.1",
            "1!0.1.dev0",
            "1!0.3",
            "2!0",
        ],
    )
    assert_equal_versions("heron", ["2", "2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0", "0!2.0"])
    assert_equal_versions("heron", ["1!2.0rc1", "1!2.0.0rc1", "1!2rc1"])
    assert_equal_versions("heron", ["0!0.0.dev0", "0.dev0"])

    for bad in [
        "",
        "01!1.0",
        "1!01.0",
        "1.2.3.4.5.6",
        "2.0a",
        "2.0a01",
        "2.0.a1",
        "2.0post1",
        "2.0dev0",
        "2.0a1.post1",
        "2.0.post1.dev0",
        "2.0RC1",
        "1000000000!1.0",
        "1.0.post1000000000",
        "1.0-1",
    ]:
        with pytest.raises(ValueError):
            parse_version("heron", bad)


def test_crane_versions() -> None:
    # Check ~ < end-of-run < A..Z < a..z < . < +
    assert_strict_order(
        "crane",
        [
            "0~~",
            "0~",
            "0~a",
            "0",
            "0A",
            "0Z",
            "0a",
            "0z",
            "0.0",
            "0+",
            "1.0~~",
            "1.0~",
            "1.0~rc1",
            "1.0~rc2",
            "1.0-~",
            "1.0-0~",
            "1.0",
            "1.0-0a",
            "1.0-1",
            "1.0-2",
            "1.0-10",
            "1.0a",
            "1.0.0~a",
            "1.0.0",
            "1.0.0.0~",
            "1.0.0.0",
            "1.0+a",
            "1.2",
            "1.2-3",
            "1.9",
            "1.10",
            "1.10+dfsg.1",
            "1:0.0~",
            "2:0.9~rc1-1",
            "2:0.9-1",
        ],
    )
    assert_equal_versions("crane", ["1.2", "1.2-0", "0:1.2", "0:1.2-00", "1.02-000"])
    assert_equal_versions("crane", ["0", "00", "0-0", "0:000-000"])
    assert_equal_versions("crane", ["1a", "1a0", "1a00", "0:1a-0"])
    assert_equal_versions("crane", ["01.002+003-004", "1.2+3-4"])

    # Leading zeros up to 9 digits allowed, 10 digits rejected
    parse_version("crane", "000000001.000000000-000000009")
    with pytest.raises(ValueError):
        parse_version("crane", "0000000001")
    with pytest.raises(ValueError):
        parse_version("crane", "1.0-0000000000")

    for bad in [
        "",
        "a1.0",
        "~1.0",
        ".1.0",
        ":1.0",
        "01:1.0",
        "1:2:3",
        "1.0-",
        "1.0-1-2",
        "1.0_1",
        "1000000000:1.0",
        "1." + ("a" * 63),
    ]:
        with pytest.raises(ValueError):
            parse_version("crane", bad)
