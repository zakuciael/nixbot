"""Use Nix to parse flake settings without evaluating inputs or outputs."""

from __future__ import annotations

import asyncio
import shutil
from typing import TYPE_CHECKING

import pytest

from nixbot.executor import BuildSettings, build_nix_command
from nixbot.project_cache import cache_args

from .support import mk_job

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.skipif(shutil.which("nix") is None, reason="nix not installed")


async def test_project_cache_is_per_build(tmp_path: Path) -> None:
    key = "test-1:" + "A" * 43 + "="
    source = """
    {
      outputs = throw "not evaluated";
      nixConfig = {
        extra-substituters = [ "https://one.test" "https://two.test/cache/" ];
        extra-trusted-public-keys = [ "KEY" ];
        require-sigs = false;
      };
    }
    """.replace("KEY", key)
    first, second = await asyncio.gather(
        cache_args(source),
        cache_args('{ nixConfig.extra-substituters = "https://other.test"; }'),
    )
    assert first == (
        "--option",
        "extra-substituters",
        "https://one.test https://two.test/cache/",
        "--option",
        "extra-trusted-public-keys",
        key,
    )
    settings = BuildSettings(log_dir=tmp_path)
    for args in (first, second, ()):
        cmd = build_nix_command(mk_job(), settings, tmp_path / "out", args)
        assert cmd[-1].endswith(".drv^*")
        assert (key in cmd) == (args == first)
        assert ("https://other.test" in cmd) == (args == second)


async def test_reject_unsafe_values() -> None:
    assert await cache_args("{}") == ()
    assert (
        await cache_args("""
        { nixConfig = {
            extra-substituters = [ "file:///tmp" "https://example.test?trusted=1"
                                   "https://name:password@example.test" ];
            extra-trusted-public-keys = ["bogus"];
        }; }
    """)
        == ()
    )
