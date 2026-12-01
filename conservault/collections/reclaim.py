from __future__ import annotations

import os
import stat

from .. import codec as c
from ..files import safeio
from ..files.vault import TEMP
from ..registry import audit
from . import staff

MAX_SAMPLE = 45


def protected_digests(desk):
    mentioned = set()
    for row in desk.list("SELECT spec FROM tray WHERE state='queued'"):
        mentioned.update(file["digest"] for file in c.decode(row["spec"])["files"])
    return mentioned


def unused_blob(desk, digest, retained):
    return digest not in retained and desk.row("SELECT 1 FROM blob WHERE digest=?", (digest,)) is None


def file_identity(meta):
    return {
        "device": str(meta.st_dev), "inode": str(meta.st_ino), "length": meta.st_size,
        "mtime": str(meta.st_mtime_ns), "ctime": str(meta.st_ctime_ns),
    }


def blob_candidate(desk, vault, digest, retained):
    if not unused_blob(desk, digest, retained):
        return None
    with vault.object_directory(digest) as desc:
        file = safeio.read_at(desc, digest, private=True)
        c.required(file.digest == digest, "blob_integrity", "待处理对象与其命名不符", digest=digest)
        meta = os.stat(digest, dir_fd=desc, follow_symlinks=False)
        shape = file_identity(meta)
    return {"digest": digest, "identity": shape, "token": c.checksum({"digest": digest, **shape})}


def inspect(desk, vault, actor, after, limit):
    staff.require(desk, actor, "curator")
    retained = protected_digests(desk)
    stale = []
    for digest in vault.object_names():
        if digest <= after:
            continue
        entry = blob_candidate(desk, vault, digest, retained)
        if entry is not None:
            stale.append(entry)
            if len(stale) > limit:
                break
    selected = stale[:limit]
    return {"unattached": selected, "next": selected[-1]["digest"] if len(stale) > limit else None}


def discard(desk, vault, actor, requests):
    staff.require(desk, actor, "curator")
    workload = c.array(
        lambda value: c.data_object(value, {"digest": c.sha, "token": c.sha}), 1, MAX_SAMPLE, unique=True,
    )(requests)
    if len({row["digest"] for row in workload}) != len(workload):
        raise c.invalid("待清理指纹重复")
    retained = protected_digests(desk)
    validated = []
    for candidate in workload:
        digest = candidate["digest"]
        entry = blob_candidate(desk, vault, digest, retained)
        c.required(entry is not None and entry["token"] == candidate["token"], "reclaim_changed",
                   "待清理对象已经变化、已入库或被待件引用", digest=digest)
        validated.append(entry)
    removed = []
    for item in validated:
        digest = item["digest"]
        with vault.object_directory(digest) as folder:
            actual = os.stat(digest, dir_fd=folder, follow_symlinks=False)
            c.required(file_identity(actual) == item["identity"], "reclaim_changed", "待清理对象状态发生变化")
            safeio.unlink(folder, digest)
        audit(desk, "unattached_removed", actor, digest, {"token": item["token"]})
        removed.append(digest)
    return {"removed": removed}


def temporary_entries(vault):
    with vault.space("blobs") as base:
        for prefix in sorted(os.listdir(base)):
            if len(prefix) != 2 or any(char not in "0123456789abcdef" for char in prefix):
                raise c.Error("unsafe_vault", "无法识别对象分区")
            with safeio.directory(base, prefix, private=True) as folder:
                for name in sorted(os.listdir(folder)):
                    if TEMP.fullmatch(name):
                        yield ("blobs", prefix, name)
    for zone in ("packets", "quarantine"):
        with vault.space(zone) as base:
            for name in sorted(os.listdir(base)):
                if TEMP.fullmatch(name):
                    yield (zone, None, name)


def validate_temporary(folder, name):
    entry = os.stat(name, dir_fd=folder, follow_symlinks=False)
    c.required(stat.S_ISREG(entry.st_mode) and entry.st_uid == os.geteuid()
               and not entry.st_mode & 0o077 and 1 <= entry.st_nlink <= 2,
               "unsafe_temporary", "临时文件类型或权限异常", entry=name)


def clean(desk, vault, actor, limit):
    staff.require(desk, actor, "curator")
    cleared = []
    for zone, partition, relative in temporary_entries(vault):
        container = vault.object_directory(partition + "0" * 62) if partition else vault.space(zone)
        with container as folder:
            validate_temporary(folder, relative)
            safeio.unlink(folder, relative)
        cleared.append({"zone": zone, "partition": partition, "name": relative})
        if len(cleared) == limit:
            break
    if cleared:
        audit(desk, "temporary_files_removed", actor, "vault", {"count": len(cleared)})
    return {"cleared": cleared}
