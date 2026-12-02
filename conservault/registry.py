from __future__ import annotations

import os
import sqlite3
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import codec as c
from .files import safeio

VERSION = 903
LEGACY_VERSIONS = (902,)
DB = "catalog.sqlite"


@dataclass(frozen=True)
class Desk:
    db: sqlite3.Connection
    now: int

    def run(self, query, args=()):
        return self.db.execute(query, args)

    def row(self, query, args=()):
        return self.run(query, args).fetchone()

    def list(self, query, args=()):
        return self.run(query, args).fetchall()


class Registry:
    def __init__(self, root: Path):
        self.root = root

    def open(self, create=False):
        with safeio.open_root(self.root, private=True) as folder:
            if create and not safeio.exists_at(folder, DB):
                try:
                    os.close(os.open(DB, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder))
                except FileExistsError:
                    pass
            for name in (DB, DB + "-wal", DB + "-shm"):
                if safeio.exists_at(folder, name):
                    desc = os.open(name, safeio.FILE_BITS, dir_fd=folder)
                    try:
                        safeio.demand_private(desc, name)
                        info = os.fstat(desc)
                        c.required(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                                   "unsafe_database", "数据库文件类型或链接不符")
                    finally:
                        os.close(desc)
        mode = "rwc" if create else "rw"
        db = sqlite3.connect((self.root.absolute() / DB).as_uri() + "?mode=" + mode,
                             uri=True, isolation_level=None, timeout=5)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA trusted_schema=OFF")
        except BaseException:
            db.close()
            raise
        return db

    def initialize(self):
        db = self.open(create=True)
        try:
            value = db.execute("PRAGMA user_version").fetchone()[0]
            c.required(value in (0, *LEGACY_VERSIONS, VERSION), "wrong_database", "保管目录的数据库版本无效")
            db.execute("PRAGMA journal_mode=WAL")
            schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
            db.executescript("BEGIN IMMEDIATE;\n" + schema)
            db.execute(f"PRAGMA user_version={VERSION}")
            db.commit()
        finally:
            db.close()

    @contextmanager
    def transaction(self, now, *, writable=True):
        current = c.stamp(now)
        db = self.open()
        try:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            c.required(version == VERSION, "wrong_database", "请初始化当前保管目录")
            db.execute("BEGIN IMMEDIATE" if writable else "BEGIN")
            if not writable:
                db.execute("PRAGMA query_only=ON")
            floor = db.execute("SELECT tick FROM clock WHERE id=1").fetchone()["tick"]
            current = max(floor, current)
            if writable and current > floor:
                db.execute("UPDATE clock SET tick=? WHERE id=1", (current,))
            if writable:
                db.execute("SAVEPOINT business")
            try:
                yield Desk(db, current)
            except c.Error:
                if writable:
                    db.execute("ROLLBACK TO business")
                    db.commit()
                raise
            db.commit()
        except sqlite3.OperationalError as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 0xff
            if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise c.Error("busy", "有其他操作正在修改索引，请稍后再试") from None
            raise
        finally:
            db.close()


def audit(desk, action, actor, subject, detail):
    return desk.run("INSERT INTO audit(tick,action,actor,subject,detail) VALUES(?,?,?,?,?)",
                    (desk.now, action, actor, subject, c.serialize(detail))).lastrowid
