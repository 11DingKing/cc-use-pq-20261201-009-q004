from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .. import codec as c

DIR_BITS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_BITS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", re.ASCII)
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1,10)), *(f"lpt{i}" for i in range(1,10))}
MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 96 * 1024 * 1024
MAX_ITEMS = 180


def parts(value):
    if type(value) is not str or not 1 <= len(value) <= 220:
        raise c.invalid("材料路径无效")
    names = value.split("/")
    if not 1 <= len(names) <= 7:
        raise c.invalid("材料路径层级超出范围")
    for name in names:
        if not PART.fullmatch(name) or name.endswith(".") or name.split(".", 1)[0].lower() in RESERVED:
            raise c.invalid("路径只允许可移植的正常文件名")
    return names


def relative(value):
    parts(value)
    return value


def fs_error(exc, path):
    if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENOENT):
        return c.Error("unsafe_path", "路径缺失、类型不符或含链接", path=path)
    return c.Error("filesystem", "无法安全访问指定材料", path=path)


@contextmanager
def open_root(path: Path, *, private=False):
    absolute = Path(os.path.abspath(path))
    desc = os.open("/", DIR_BITS)
    try:
        for segment in absolute.parts[1:]:
            try:
                next_desc = os.open(segment, DIR_BITS, dir_fd=desc)
            except OSError as exc:
                raise fs_error(exc, str(path)) from None
            os.close(desc)
            desc = next_desc
        if private:
            demand_private(desc, str(path))
        yield desc
    finally:
        os.close(desc)


def demand_private(desc: int, label: str):
    info = os.fstat(desc)
    c.required(info.st_uid == os.geteuid() and not info.st_mode & 0o077, "unsafe_permissions",
               "保管路径须仅由当前运行用户使用", path=label)


@contextmanager
def directory(parent: int, name: str, *, private=False):
    try:
        desc = os.open(name, DIR_BITS, dir_fd=parent)
    except OSError as exc:
        raise fs_error(exc, name) from None
    try:
        if private:
            demand_private(desc, name)
        yield desc
    finally:
        os.close(desc)


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class Read:
    bytes_: bytes
    digest: str
    mode: int

    @property
    def size(self):
        return len(self.bytes_)


def read_at(parent: int, name: str, *, max_size=MAX_FILE, private=False):
    try:
        entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
        c.required(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1,
                   "unsafe_file", "只接收没有其他硬链接的普通文件", path=name)
        desc = os.open(name, FILE_BITS, dir_fd=parent)
    except OSError as exc:
        raise fs_error(exc, name) from None
    with os.fdopen(desc, "rb") as source:
        before = os.fstat(desc)
        c.required(fingerprint(entry) == fingerprint(before), "source_changed", "入口在打开时发生变化", path=name)
        c.required(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                   "unsafe_file", "只接收没有其他硬链接的普通文件", path=name)
        if private:
            demand_private(desc, name)
        c.required(before.st_size <= max_size, "file_too_large", "文件超出大小限制", path=name)
        data = source.read(max_size + 1)
        after = os.fstat(desc)
        try:
            entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except OSError as exc:
            raise fs_error(exc, name) from None
        c.required(fingerprint(before) == fingerprint(after) == fingerprint(entry) and len(data) == before.st_size,
                   "source_changed", "文件在读取时发生变化", path=name)
        return Read(data, hashlib.sha256(data).hexdigest(), stat.S_IMODE(before.st_mode))


def mkdir_at(parent: int, name: str):
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent)
    except FileExistsError:
        pass
    with directory(parent, name, private=True):
        pass


def exists_at(parent: int, name: str):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def install_bytes(parent: int, name: str, data: bytes, *, replace=False):
    from secrets import token_hex
    temp = ".writing-" + token_hex(12)
    desc = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        with os.fdopen(desc, "wb") as writer:
            writer.write(data)
            writer.flush()
            os.fsync(writer.fileno())
        if replace:
            os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
        else:
            os.link(temp, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
            os.unlink(temp, dir_fd=parent)
        os.fsync(parent)
    finally:
        if exists_at(parent, temp):
            os.unlink(temp, dir_fd=parent)


def unlink(parent: int, name: str):
    if exists_at(parent, name):
        if not stat.S_ISREG(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
            raise c.Error("unsafe_file", "待清理项目不是普通文件", path=name)
        os.unlink(name, dir_fd=parent)
        os.fsync(parent)


def read_tree(root: int, *, permitted: set[str]) -> dict[str, Read]:
    result = {}
    casing = set()
    total = 0
    visible = 0
    def visit(parent, tail):
        nonlocal total, visible
        previous = os.fstat(parent)
        for name in sorted(os.listdir(parent)):
            path = tail + (name,)
            joined = relative("/".join(path))
            folded = joined.casefold()
            c.required(folded not in casing, "path_collision", "材料路径大小写冲突", path=joined)
            casing.add(folded)
            visible += 1
            c.required(visible <= MAX_ITEMS * 3, "too_many_entries", "目录项目超出上限")
            meta = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if stat.S_ISDIR(meta.st_mode):
                c.required(any(entry.startswith(joined + "/") for entry in permitted),
                           "unexpected_entry", "目录没有对应已申报材料", path=joined)
                with directory(parent, name) as opened:
                    c.required(fingerprint(meta) == fingerprint(os.fstat(opened)),
                               "source_changed", "子目录在读取时发生变化", path=joined)
                    visit(opened, path)
            else:
                c.required(joined in permitted, "unexpected_entry", "发现未申报材料", path=joined)
                value = read_at(parent, name)
                c.required(not value.mode & 0o7111, "unsafe_permissions", "提交材料不能有执行或特殊权限", path=joined)
                total += value.size
                c.required(total <= MAX_TOTAL, "too_much_data", "材料总量超出限制")
                result[joined] = value
        c.required(fingerprint(previous) == fingerprint(os.fstat(parent)),
                   "source_changed", "目录在读取时发生变化")
    visit(root, ())
    c.required(set(result) == permitted, "missing_entries", "提交目录中缺少申报材料",
               missing=sorted(permitted - set(result)))
    return result
