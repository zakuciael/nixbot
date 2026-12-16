"""Carry the project's approved flake caches into separate drv builds."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .events import RepoInfo
    from .orchestrator import Orchestrator

logger = logging.getLogger(__name__)

# Read only literal flake settings. Do not evaluate outputs or resolve inputs.
_SELECT = """flake: let c = flake.nixConfig or {}; in {
  urls = c.extra-substituters or [];
  keys = c.extra-trusted-public-keys or [];
}"""
_URL = re.compile(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[a-zA-Z0-9._~/-]*)?")
_KEY = re.compile(r"[A-Za-z0-9._-]+:[A-Za-z0-9+/]{43}=")


def _values(value: object, pattern: re.Pattern[str]) -> list[str]:
    if isinstance(value, str):
        value = value.split()
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str) and pattern.fullmatch(v)]


async def cache_args(source: str) -> tuple[str, ...]:
    """Nix build on a drv never opens flake.nix, even with --accept-flake-config."""
    if "nixConfig" not in source:
        return ()
    proc = await asyncio.create_subprocess_exec(
        "nix",
        "eval",
        "--extra-experimental-features",
        "nix-command",
        "--pure-eval",
        "--no-allow-import-from-derivation",
        "--json",
        "--expr",
        source,
        "--apply",
        _SELECT,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        async with asyncio.timeout(15):
            stdout, _ = await proc.communicate()
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.communicate()
    if proc.returncode:
        msg = "could not read flake cache settings"
        raise ValueError(msg)
    config = json.loads(stdout)
    urls = _values(config["urls"], _URL)
    keys = _values(config["keys"], _KEY)
    args = []
    if urls:
        args.extend(("--option", "extra-substituters", " ".join(urls)))
    if keys:
        args.extend(("--option", "extra-trusted-public-keys", " ".join(keys)))
    return tuple(args)


async def project_cache_args(o: Orchestrator, repo: RepoInfo) -> tuple[str, ...]:
    # Same trust anchor as effects. Never let a PR choose the flake directory
    # or add a signing key to a trusted build client through its worktree.
    config = await o.default_branch_repo_config(repo)
    directory = PurePosixPath(config.flake_dir)
    if directory.is_absolute() or ".." in directory.parts:
        return ()
    source = await o.repos.show_file(
        repo.key, f"refs/heads/{repo.default_branch}", str(directory / "flake.nix")
    )
    try:
        return await cache_args(source or "")
    except (OSError, ValueError, TimeoutError):
        logger.warning(
            "Using baseline caches for %s: flake cache lookup failed", repo.key
        )
        return ()
