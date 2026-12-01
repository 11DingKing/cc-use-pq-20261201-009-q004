from __future__ import annotations

import hashlib
import io
import stat
import zipfile

from .. import codec as c
from . import safeio

SUM_FILES = safeio.MAX_ITEMS + 1
INDEX = "catalog.json"
ZIP_STAMP = (1980, 1, 1, 0, 0, 0)


def entry_info(name):
    info = zipfile.ZipInfo(filename=name, date_time=ZIP_STAMP)
    info.create_system = 3
    info.compress_type = zipfile.ZIP_STORED
    info.external_attr = (stat.S_IFREG | 0o600) << 16
    return info


def content_manifest(packet, chosen):
    envelope = {
        "format": 1, "item": packet["item"], "revision": packet["revision"],
        "audience": packet["audience"], "packet": packet["id"],
        "files": [],
    }
    for file in chosen:
        keys = ["path", "length", "digest", "display", "classification"]
        if packet["audience"] == "archive":
            keys.append("derived_from")
        envelope["files"].append({key: file[key] for key in keys})
    return envelope


def bundle(packet, chosen, vault):
    envelope = content_manifest(packet, chosen)
    with io.BytesIO() as buffer, zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(entry_info(INDEX), c.encode(envelope) + b"\n")
        for item in chosen:
            raw = vault.check_blob(item["digest"], item["length"])
            archive.writestr(entry_info(item["path"]), raw)
        archive.close()
        return buffer.getvalue()


def check_archive(data, expected):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            actual = archive.infolist()
            c.required(0 < len(actual) <= SUM_FILES, "archive_layout", "交付包项目数异常")
            wanted = {INDEX: (None, None)}
            wanted.update({row["path"]: (row["length"], row["digest"]) for row in expected["files"]})
            names = [entry.filename for entry in actual]
            c.required(len(names) == len(wanted) and set(names) == set(wanted), "archive_layout", "交付包清单不匹配")
            for entry in actual:
                c.required(entry.compress_type == zipfile.ZIP_STORED and entry.flag_bits & 1 == 0,
                           "archive_layout", "交付包文件格式不受支持")
                c.required((entry.external_attr >> 16) == (stat.S_IFREG | 0o600),
                           "archive_layout", "交付包文件含不安全的属性")
                if entry.filename == INDEX:
                    c.required(entry.file_size <= c.MAX_BYTES, "archive_layout", "交付清单超限")
                    c.required(c.read_json(archive.read(entry)) == expected, "archive_layout", "交付清单内容被改变")
                    continue
                size, digest = wanted[entry.filename]
                c.required(size == entry.file_size and digest == hashlib.sha256(archive.read(entry)).hexdigest(),
                           "archive_layout", "交付文件内容与清单不符", path=entry.filename)
    except (ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        if isinstance(exc, c.Error):
            raise
        raise c.Error("archive_layout", "交付包无法解析或校验失败") from None
