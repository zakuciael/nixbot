"""Private-store admission. The dispatcher is the sole reservation owner."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .project_cache import project_cache_args
from .repos import repo_info

if TYPE_CHECKING:
    from .service import CIService
    from .work_queue import WorkItem

logger = logging.getLogger(__name__)
GIB = 1024**3
STORE_INODES = 250_000
WORK_INODES = 50_000
EVICTION_PASS = 900

_NIX32 = "0123456789abcdfghijklmnpqrsvwxyz"


@dataclass(frozen=True)
class Space:
    free: int
    inodes: int

    @classmethod
    def read(cls, path: Path) -> Space:
        fs = path.stat().st_dev
        if fs == Path("/").stat().st_dev:
            msg = f"missing private mount: {path}"
            raise OSError(msg)
        stat = os.statvfs(path)
        return cls(stat.f_bavail * stat.f_frsize, stat.f_favail)


def capacity(store: Space, workspace: Space, paused: bool) -> bool:
    return (
        store.free >= (40 if paused else 15) * GIB
        and store.inodes >= STORE_INODES
        and workspace.free >= GIB
        and workspace.inodes >= WORK_INODES
    )


@dataclass(frozen=True)
class Budget:
    store: int
    inodes: int
    work: int
    work_inodes: int

    def fits(self, store: Space, work: Space) -> bool:
        return (
            store.free >= self.store + 5 * GIB
            and store.inodes >= self.inodes + STORE_INODES
            and self.workspace_fits(work)
        )

    def workspace_fits(self, work: Space) -> bool:
        return (
            work.free >= self.work + GIB
            and work.inodes >= self.work_inodes + WORK_INODES
        )


def workload(kind: str, payload: dict[str, Any]) -> str:
    if kind == "change":
        return f"{kind}:{payload.get('forge')}:{payload.get('forge_repo_id')}"
    return kind


def collecting() -> bool:
    # The daemon creates a root-only file. Never open or remove it.
    lock = Path("/nix/var/nix/gc.lock")
    if not lock.exists():
        return False
    stat = lock.stat()
    key = f"{os.major(stat.st_dev):02x}:{os.minor(stat.st_dev):02x}:{stat.st_ino}"
    return any(
        key in line.split() for line in Path("/proc/locks").read_text().splitlines()
    )


async def nix(*args: str, deadline: int = 180) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        "nix", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
    )
    try:
        async with asyncio.timeout(deadline):
            result, _ = await proc.communicate()
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.communicate()
    if proc.returncode:
        msg = f"nix {args[0]} failed"
        raise OSError(msg)
    return result


async def trusted_caches(
    args: tuple[str, ...],
) -> tuple[list[str], dict[str, Ed25519PublicKey]]:
    """Caches and signers the project's own build commands would use."""
    urls, keys = [
        (await nix("config", "show", name, *args)).decode().split()
        for name in ("substituters", "trusted-public-keys")
    ]
    return (
        [url.rstrip("/") for url in urls if url.startswith("https://")],
        {
            name: Ed25519PublicKey.from_public_bytes(base64.b64decode(key))
            for name, _, key in (entry.partition(":") for entry in keys)
        },
    )


def nix32(digest: bytes) -> str:
    number = int.from_bytes(digest, "little")
    length = (len(digest) * 8 - 1) // 5 + 1
    return "".join(
        _NIX32[(number >> (5 * index)) & 31] for index in reversed(range(length))
    )


def matches(
    body: str, path: str, local: dict[str, Any], keys: dict[str, Ed25519PublicKey]
) -> bool:
    """Whether a narinfo describes the local path and a trusted key signed it."""
    fields = [line.partition(": ")[::2] for line in body.splitlines()]
    info = dict(fields)
    digest = nix32(base64.b64decode(local["narHash"].removeprefix("sha256-")))
    references = sorted(local["references"])
    if (
        info.get("StorePath") != path
        or info.get("NarHash") != f"sha256:{digest}"
        or info.get("NarSize") != str(local["narSize"])
        or sorted(f"/nix/store/{ref}" for ref in info.get("References", "").split())
        != references
    ):
        return False
    fingerprint = f"1;{path};sha256:{digest};{local['narSize']};{','.join(references)}"
    for field, value in fields:
        signer, _, signature = value.partition(":")
        if field != "Sig" or signer not in keys:
            continue
        with contextlib.suppress(InvalidSignature, ValueError):
            keys[signer].verify(base64.b64decode(signature), fingerprint.encode())
            return True
    return False


async def archive_available(client: httpx.AsyncClient, url: str, body: str) -> bool:
    archive = dict(line.partition(": ")[::2] for line in body.splitlines()).get(
        "URL", ""
    )
    if not archive.startswith("nar/") or ".." in archive:
        return False
    try:
        probe = await client.head(f"{url}/{archive}")
    except httpx.HTTPError:
        return False
    return probe.status_code == httpx.codes.OK


async def restorable(
    target: str,
    args: tuple[str, ...],
    verified: set[tuple[tuple[str, ...], str]],
    transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    """Whether trusted caches can currently restore the whole closure.

    Different caches may hold different parts. An upload acknowledgement is
    no proof: the cache expires objects independently. `nix path-info` walks
    a remote closure one request at a time, which takes minutes per system.
    """
    local = json.loads(
        await nix("path-info", "--json", "--json-format", "1", "--recursive", target)
    )
    if not local.get(target):
        return False
    urls, keys = await trusted_caches(args)
    limit = asyncio.Semaphore(32)

    async def available(client: httpx.AsyncClient, path: str, info: Any) -> bool:
        if (args, path) in verified:
            return True
        name = path.removeprefix("/nix/store/")[:32]
        for url in urls:
            try:
                async with limit:
                    response = await client.get(f"{url}/{name}.narinfo")
            except httpx.HTTPError:
                continue
            if response.status_code == httpx.codes.OK and matches(
                response.text, path, info, keys
            ):
                async with limit:
                    present = await archive_available(client, url, response.text)
                if present:
                    verified.add((args, path))
                    return True
        return False

    async with (
        asyncio.timeout(600),
        httpx.AsyncClient(
            timeout=30, follow_redirects=True, transport=transport
        ) as client,
    ):
        # The target first: an expired root needs one request, not thousands.
        if not await available(client, target, local[target]):
            return False
        return all(
            await asyncio.gather(
                *(available(client, path, info) for path, info in local.items())
            )
        )


def candidates(base: Path, keys: set[str]) -> list[tuple[int, Path, str, str]]:
    roots = []
    for key in keys:
        parent = base / key
        if (
            not parent.is_dir()
            or parent.resolve() != parent
            or not parent.is_relative_to(base)
        ):
            continue
        for link in parent.iterdir():
            if link.is_symlink():
                target = link.readlink()
                if target.parent == Path("/nix/store"):
                    roots.append((link.lstat().st_mtime_ns, link, key, str(target)))
    return sorted(roots)


class Storage:
    """One heavy queue item at a time, including prefetch, effects and retries."""

    def __init__(self, service: CIService) -> None:
        self.service = service
        self.workspace = service.config.state_dir / "worktrees"
        self.paused = False
        self.next_check = 0.0
        self.offset = 0
        self.required: Budget | None = None
        self.peaks: dict[str, Budget] = {}
        self.cold = Budget(
            int(os.getenv("NIXBOT_COLD_GIB", "90")) * GIB, 2_000_000, 3 * GIB, 100_000
        )
        self.maintenance: asyncio.Task[None] | None = None

    def sample(self) -> tuple[Space, Space]:
        store = Path("/nix")
        if store.stat().st_dev == self.workspace.stat().st_dev:
            msg = "store and workspace share a device"
            raise OSError(msg)
        return Space.read(store), Space.read(self.workspace)

    def estimate(self, key: str) -> Budget:
        if key in self.peaks:
            return self.peaks[key]
        if key in {
            "effect",
            "effects",
            "event-restart",
            "deliver",
            "refresh-schedules",
        }:
            return Budget(10 * GIB, 250_000, GIB, 50_000)
        return self.cold

    async def measure(self, item: WorkItem, task: asyncio.Task) -> None:
        key = workload(item.kind, item.payload)
        start, work = await asyncio.to_thread(self.sample)
        peak = Budget(0, 0, 0, 0)
        while True:
            await asyncio.wait([task], timeout=2)
            now, tmp = await asyncio.to_thread(self.sample)
            peak = Budget(
                max(peak.store, start.free - now.free),
                max(peak.inodes, start.inodes - now.inodes),
                max(peak.work, work.free - tmp.free),
                max(peak.work_inodes, work.inodes - tmp.inodes),
            )
            if task.done():
                break
        if key.startswith("change:") and await self.service.pool.fetchval(
            "SELECT status = 'done' FROM work_queue WHERE id = $1", item.id
        ):
            self.peaks[key] = peak
            logger.info(
                "observed private build peak",
                extra={"workload": key, "peak": str(peak)},
            )

    async def admitted(self) -> list[int]:
        if self.maintenance is not None:
            if not self.maintenance.done():
                return []
            task, self.maintenance = self.maintenance, None
            task.result()
        store, workspace = await asyncio.to_thread(self.sample)
        self.paused = not capacity(store, workspace, self.paused)
        pending = await self.service.pool.fetch(
            "SELECT id, kind, payload FROM work_queue WHERE status = 'pending' "
            "AND kind <> 'report' AND (not_before IS NULL OR not_before <= now()) "
            "ORDER BY created_at, id"
        )
        self.required = None
        admitted = []
        for row in pending:
            budget = self.estimate(workload(row["kind"], json.loads(row["payload"])))
            if budget.fits(store, workspace):
                admitted.append(row["id"])
            elif self.required is None:
                self.required = budget
        if time.monotonic() >= self.next_check and (
            store.free < 40 * GIB or self.paused or (self.required and not admitted)
        ):
            self.next_check = time.monotonic() + 300
            self.maintenance = self.service._spawn(self.reclaim())  # noqa: SLF001
            return []
        return [] if self.paused else admitted

    def enough(self, store: Space, work: Space) -> bool:
        return capacity(store, work, self.paused) and (
            self.required is None or self.required.fits(store, work)
        )

    async def collect(self) -> None:
        if not await asyncio.to_thread(collecting):
            before, _ = await asyncio.to_thread(self.sample)
            await nix(
                "store",
                "gc",
                "--max",
                str(max(GIB, 64 * GIB - before.free)),
                deadline=1800,
            )
            after, _ = await asyncio.to_thread(self.sample)
            logger.info(
                "private GC complete",
                extra={
                    "free": after.free,
                    "inodes": after.inodes,
                    "reclaimed": after.free - before.free,
                },
            )

    async def reclaim(self) -> None:
        if await asyncio.to_thread(collecting):
            return
        await self.collect()
        store, workspace = await asyncio.to_thread(self.sample)
        if self.enough(store, workspace):
            return
        logger.warning(
            "CI storage pressure",
            extra={"store": store.free, "workspace": workspace.free},
        )
        if await self.busy():
            return
        required = self.required or Budget(0, 0, 0, 0)
        if not required.workspace_fits(workspace):
            await self.clean_workspace()
            store, workspace = await asyncio.to_thread(self.sample)
        if not required.workspace_fits(workspace):
            logger.error("workspace cannot fit pending work")
            return
        if not self.enough(store, workspace):
            await self.evict()

    async def busy(self) -> bool:
        return await self.service.pool.fetchval(
            "SELECT EXISTS(SELECT FROM upload_queue) OR EXISTS("
            "SELECT FROM work_queue WHERE status = 'running' AND kind <> 'report')"
        )

    async def clean_workspace(self) -> None:
        """Drop leaked checkouts, then download and evaluation caches. Nothing
        uses them here: the dispatcher starts no heavy work during reclaim."""
        await self.service.orchestrator.repos.cleanup()
        state = self.service.config.state_dir
        for cache in (state / "cache" / "nix", state / ".cache" / "nix"):
            await asyncio.to_thread(shutil.rmtree, cache, ignore_errors=True)

    async def evict(self) -> None:
        """Keep the link until all its paths have trusted cache signatures."""
        service = self.service
        repos = {
            info.key: info
            for info in map(repo_info, await service.repo_store.enabled_repos())
        }
        roots = await asyncio.to_thread(
            candidates, service.config.gcroots_dir, set(repos)
        )
        verified: set[tuple[tuple[str, ...], str]] = set()
        deadline = time.monotonic() + EVICTION_PASS
        for root in roots[self.offset :] + roots[: self.offset]:
            if time.monotonic() >= deadline or await self.busy():
                return
            self.offset = (self.offset + 1) % len(roots)
            _, _, key, target = root
            args = await project_cache_args(service.orchestrator, repos[key])
            try:
                proven = await restorable(target, args, verified)
                if not proven and os.getenv("NIXBOT_REPUBLISH"):
                    for uploader in service.orchestrator.uploaders:
                        if uploader.name == os.environ["NIXBOT_REPUBLISH"]:
                            async with asyncio.timeout(180):
                                result = await uploader.upload([target])
                            if result.success:
                                proven = await restorable(target, args, set())
                            break
            except (OSError, ValueError, TimeoutError):
                logger.warning("root verification failed", exc_info=True)
                continue
            if proven and not await self.busy() and await self.drop(root):
                return
        logger.error("no more verified roots available for pending work")

    async def drop(self, root: tuple[int, Path, str, str]) -> bool:
        """Release one root and collect. Returns whether work can resume."""
        stamp, link, _, target = root
        if not await asyncio.to_thread(release, link, target, stamp):
            return False
        logger.warning("released CI root", extra={"root": str(link)})
        await self.collect()
        store, workspace = await asyncio.to_thread(self.sample)
        self.peaks.clear()
        return self.enough(store, workspace)


def release(link: Path, target: str, stamp: int) -> bool:
    if link.lstat().st_mtime_ns != stamp or str(link.readlink()) != target:
        return False
    link.unlink()
    return True
