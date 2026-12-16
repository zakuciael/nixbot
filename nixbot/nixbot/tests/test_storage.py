from __future__ import annotations

import base64
import hashlib
import json
import os
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nixbot import storage
from nixbot.storage import (
    GIB,
    Budget,
    Space,
    Storage,
    candidates,
    capacity,
    nix32,
    release,
    restorable,
)

if TYPE_CHECKING:
    from pathlib import Path

    from nixbot.service import CIService


def test_private_resumption_and_inode_limits() -> None:
    work = Space(GIB, 50_000)
    assert capacity(Space(15 * GIB, 250_000), work, paused=False)
    assert not capacity(Space(14 * GIB, 250_000), work, paused=False)
    assert not capacity(Space(39 * GIB, 250_000), work, paused=True)
    assert capacity(Space(40 * GIB, 250_000), work, paused=True)
    assert not capacity(Space(64 * GIB, 1), work, paused=False)
    assert not capacity(Space(64 * GIB, 250_000), Space(GIB, 1), paused=False)


def test_refresh_and_foreign_paths_are_protected(tmp_path: Path) -> None:
    root = tmp_path / "github/a/b"
    root.mkdir(parents=True)
    (root / "out").symlink_to("/nix/store/output")
    (root / "foreign").symlink_to("/etc")
    (tmp_path / "other").symlink_to(root)
    [(stamp, link, _, target)] = candidates(tmp_path, {"github/a/b", "other"})
    assert not release(link, target, stamp - 1)
    assert not release(link, "/nix/store/changed", stamp)
    assert release(link, target, stamp)
    assert (root / "foreign").is_symlink()


TARGET = f"/nix/store/{'a' * 32}-target"
DEP = f"/nix/store/{'b' * 32}-dep"
DIGEST = hashlib.sha256(b"nar").digest()
# nix hash convert --to nix32 sha256-<base64 of DIGEST>
DIGEST32 = "0gsyc3g0w8wacg97wwm1iirigsl96k36iijdxiadn8cqcjmx18y1"


def narinfo(path: str, signer: Ed25519PrivateKey, references: list[str]) -> str:
    fingerprint = f"1;{path};sha256:{DIGEST32};3;{','.join(references)}"
    signature = base64.b64encode(signer.sign(fingerprint.encode())).decode()
    names = " ".join(ref.removeprefix("/nix/store/") for ref in references)
    return (
        f"StorePath: {path}\nURL: nar/x.nar.zst\nNarHash: sha256:{DIGEST32}\n"
        f"NarSize: 3\nReferences: {names}\nSig: other:AAAA\nSig: test:{signature}\n"
    )


def test_nix32_matches_nix() -> None:
    assert nix32(DIGEST) == DIGEST32


@pytest.mark.parametrize(
    "failure", ["missing", "archive", "hash", "signature", "offline", None]
)
async def test_closure_split_across_caches(
    monkeypatch: pytest.MonkeyPatch, failure: str | None
) -> None:
    signer = Ed25519PrivateKey.generate()
    served = {
        ("one.example", "a" * 32): narinfo(TARGET, signer, [DEP]),
        ("two.example", "b" * 32): narinfo(
            DEP, Ed25519PrivateKey.generate() if failure == "signature" else signer, []
        ),
    }
    if failure == "missing":
        del served["two.example", "b" * 32]

    async def command(*args: str) -> bytes:
        if args[0] == "config":
            raw = signer.public_key().public_bytes_raw()
            return {
                "substituters": b"https://one.example/ daemon https://two.example",
                "trusted-public-keys": b"test:" + base64.b64encode(raw),
            }[args[2]]
        digest = hashlib.sha256(b"other").digest() if failure == "hash" else DIGEST
        nar = {
            "narHash": f"sha256-{base64.b64encode(digest).decode()}",
            "narSize": 3,
        }
        return json.dumps(
            {TARGET: nar | {"references": [DEP]}, DEP: nar | {"references": []}}
        ).encode()

    def respond(request: httpx.Request) -> httpx.Response:
        if failure == "offline" and request.url.host == "two.example":
            msg = "offline"
            raise httpx.ConnectError(msg)
        if request.method == "HEAD":
            return httpx.Response(404 if failure == "archive" else 200)
        name = request.url.path.removeprefix("/").removesuffix(".narinfo")
        body = served.get((request.url.host, name))
        return httpx.Response(404 if body is None else 200, text=body or "")

    monkeypatch.setattr(storage, "nix", command)
    proven = await restorable(TARGET, (), set(), httpx.MockTransport(respond))
    assert proven == (failure is None)


class FakeService:
    def __init__(self, base: Path) -> None:
        self.config = SimpleNamespace(state_dir=base, gcroots_dir=base / "roots")
        self.repo_store = SimpleNamespace(enabled_repos=self.enabled_repos)
        self.orchestrator = None
        self.pool = SimpleNamespace(fetchval=self.fetchval)
        self.busy = False

    async def enabled_repos(self) -> list[str]:
        return ["github/a/b"]

    async def fetchval(self, _query: str) -> bool:
        return self.busy


@pytest.fixture
def pressured(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Storage:
    """Ten pressured GiB, three roots worth ten GiB each, only `b` cached."""
    roots = tmp_path / "roots/github/a/b"
    roots.mkdir(parents=True)
    for age, name in enumerate("cba"):
        link = roots / name
        link.symlink_to(f"/nix/store/{name}")
        os.utime(link, (1000 - age, 1000 - age), follow_symlinks=False)

    async def args(*_: object) -> tuple[str, ...]:
        return ()

    async def proven(target: str, *_: object) -> bool:
        return target.endswith("/b")

    async def collect(_self: Storage) -> None:
        return

    def sample(_self: Storage) -> tuple[Space, Space]:
        free = 10 + 15 * (3 - len(list(roots.iterdir())))
        return Space(free * GIB, 10**6), Space(8 * GIB, 10**6)

    monkeypatch.setattr(storage, "repo_info", lambda key: SimpleNamespace(key=key))
    monkeypatch.setattr(storage, "project_cache_args", args)
    monkeypatch.setattr(storage, "restorable", proven)
    monkeypatch.setattr(storage, "collecting", lambda: False)
    monkeypatch.setattr(Storage, "collect", collect)
    monkeypatch.setattr(Storage, "sample", sample)
    result = Storage(cast("CIService", FakeService(tmp_path)))
    result.paused = True
    return result


def names(store: Storage) -> set[str]:
    base = store.service.config.gcroots_dir / "github/a/b"
    return {link.name for link in base.iterdir()}


def test_admission_accounts_for_incremental_peak() -> None:
    store = Space(16 * GIB, 2_000_000)
    work = Space(6 * GIB, 300_000)
    assert not Budget(54 * GIB, 1_100_000, GIB, 50_000).fits(store, work)
    assert Budget(GIB, 100, GIB, 50_000).fits(store, work)
    assert not Budget(GIB, 2_000_000, GIB, 50_000).fits(store, work)


async def test_uncached_roots_survive_repeated_pressure(pressured: Storage) -> None:
    for _ in range(3):
        await pressured.reclaim()
        assert names(pressured) == {"a", "c"}


async def test_pending_uploads_block_eviction(pressured: Storage) -> None:
    cast("FakeService", pressured.service).busy = True
    await pressured.reclaim()
    assert names(pressured) == {"a", "b", "c"}


async def test_republish_alone_cannot_release(
    pressured: Storage, monkeypatch: pytest.MonkeyPatch
) -> None:
    uploaded = []

    async def upload(paths: list[str]) -> SimpleNamespace:
        uploaded.extend(paths)
        return SimpleNamespace(success=True)

    fake = cast("FakeService", pressured.service)
    monkeypatch.setattr(
        fake,
        "orchestrator",
        SimpleNamespace(uploaders=[SimpleNamespace(name="niks3", upload=upload)]),
    )
    monkeypatch.setenv("NIXBOT_REPUBLISH", "niks3")
    await pressured.reclaim()
    assert uploaded == ["/nix/store/a", "/nix/store/c"]
    assert names(pressured) == {"a", "c"}
