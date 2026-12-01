from __future__ import annotations

import hashlib
import os
import re
from contextlib import contextmanager
from pathlib import Path

from .. import codec as c
from . import safeio

SPACES = ("blobs", "packets", "quarantine")
PACKET_LIMIT = 100 * 1024 * 1024
TEMP = re.compile(r"\.writing-[0-9a-f]{24}")


class Vault:
    def __init__(self, folder: Path):
        self.root = folder

    def initialize(self):
        if not self.root.exists():
            parent = self.root.parent
            with safeio.open_root(parent) as desc:
                safeio.mkdir_at(desc, self.root.name)
        with safeio.open_root(self.root, private=True) as desc:
            for name in SPACES:
                safeio.mkdir_at(desc, name)

    @contextmanager
    def space(self, name):
        if name not in SPACES:
            raise ValueError("保管区域不存在")
        with safeio.open_root(self.root, private=True) as desc, safeio.directory(desc, name, private=True) as folder:
            yield folder

    @contextmanager
    def object_directory(self, digest, *, create=False):
        prefix = c.sha(digest)[:2]
        with self.space("blobs") as base:
            if create:
                safeio.mkdir_at(base, prefix)
            with safeio.directory(base, prefix, private=True) as folder:
                yield folder

    def check_blob(self, digest, length):
        try:
            with self.object_directory(digest) as folder:
                result = safeio.read_at(folder, digest, private=True)
        except c.Error as exc:
            raise c.Error("blob_integrity", "内容仓对象缺失或属性不符", digest=digest) from exc
        if result.digest != digest or result.size != length:
            raise c.Error("blob_integrity", "内容仓对象与封存指纹不符", digest=digest)
        return result.bytes_

    def store_blob(self, digest, value):
        c.sha(digest)
        c.required(hashlib.sha256(value).hexdigest() == digest, "blob_integrity", "写入内容与指纹不符")
        with self.object_directory(digest, create=True) as folder:
            if not safeio.exists_at(folder, digest):
                try:
                    safeio.install_bytes(folder, digest, value)
                except FileExistsError:
                    pass
        return self.check_blob(digest, len(value))

    def replace_blob(self, digest, value):
        c.sha(digest)
        c.required(hashlib.sha256(value).hexdigest() == digest, "blob_integrity", "替换原件与指纹不符", digest=digest)
        with self.object_directory(digest, create=True) as folder:
            safeio.install_bytes(folder, digest, value, replace=True)
        self.check_blob(digest, len(value))

    def packet_name(self, export_id):
        return c.identifier(export_id) + ".zip"

    def packet_file(self, export_id):
        return self.root / "packets" / self.packet_name(export_id)

    def cache_packet(self, export_id, data):
        c.required(len(data) <= PACKET_LIMIT, "export_too_large", "交付包超出容量限制")
        name = self.packet_name(export_id)
        with self.space("packets") as folder:
            if not safeio.exists_at(folder, name):
                try:
                    safeio.install_bytes(folder, name, data)
                except FileExistsError:
                    pass
            stored = safeio.read_at(folder, name, max_size=PACKET_LIMIT, private=True)
        if stored.bytes_ != data:
            raise c.Error("export_conflict", "已有交付文件与本次准备内容不同", export=export_id)
        return stored

    def packet_status(self, export_id):
        name = self.packet_name(export_id)
        with self.space("packets") as folder:
            if not safeio.exists_at(folder, name):
                return None
            return safeio.read_at(folder, name, max_size=PACKET_LIMIT, private=True)

    def withdraw_packet(self, export_id):
        name = self.packet_name(export_id)
        with self.space("packets") as folder:
            safeio.unlink(folder, name)

    def isolate_packet(self, export_id, fingerprint):
        name = self.packet_name(export_id)
        safe = c.sha(fingerprint)
        with self.space("packets") as folder, self.space("quarantine") as quarantine:
            if not safeio.exists_at(folder, name):
                return False
            data = safeio.read_at(folder, name, max_size=PACKET_LIMIT, private=True)
            c.required(data.digest == safe, "export_changed", "交付文件在复核过程中已改变")
            target = f"{export_id}-{safe}.zip"
            if safeio.exists_at(quarantine, target):
                existing = safeio.read_at(quarantine, target, max_size=PACKET_LIMIT, private=True)
                c.required(existing.digest == safe, "quarantine_conflict", "隔离文件指纹冲突")
            else:
                safeio.install_bytes(quarantine, target, data.bytes_)
            safeio.unlink(folder, name)
        return True

    def object_names(self):
        with self.space("blobs") as base:
            for prefix in sorted(os.listdir(base)):
                if not re.fullmatch("[a-f0-9]{2}", prefix):
                    raise c.Error("unsafe_vault", "对象仓含有未知目录", name=prefix)
                with safeio.directory(base, prefix, private=True) as folder:
                    for name in sorted(os.listdir(folder)):
                        if TEMP.fullmatch(name):
                            continue
                        if not c.HASH.fullmatch(name) or not name.startswith(prefix):
                            raise c.Error("unsafe_vault", "对象名称与存放位置不符", name=name)
                        yield name

    def packet_names(self):
        with self.space("packets") as folder:
            for name in sorted(os.listdir(folder)):
                if TEMP.fullmatch(name):
                    continue
                suffix = ".zip"
                if not name.endswith(suffix) or not c.ID.fullmatch(name.removesuffix(suffix)):
                    raise c.Error("unsafe_vault", "交付区含未识别文件", name=name)
                yield name.removesuffix(suffix)
