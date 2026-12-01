from __future__ import annotations

import math
import unicodedata
from pathlib import PurePosixPath

from .. import codec as c
from . import safeio

CLASSES = ("scan", "preview", "provenance")
DRAFT = "draft"
FORMAT = 1
PREVIEW_LIMIT = 256 * 1024


def entry(value):
    row = c.data_object(value, {
        "path": safeio.relative, "classification": c.options(*CLASSES),
        "digest": c.sha, "length": c.integer(1, safeio.MAX_FILE),
        "display": c.text(160),
        "derived_from": c.Optional(lambda value: None if value is None else safeio.relative(value), None),
    })
    path = safeio.parts(row["path"])
    if len(path) < 2 or path[0] != row["classification"]:
        raise c.invalid("材料必须位于其分类同名目录")
    if row["classification"] == "preview":
        if row["derived_from"] is None or row["length"] > PREVIEW_LIMIT:
            raise c.invalid("预览需要原始材料依据且不能超长")
        if PurePosixPath(row["path"]).suffix not in (".txt", ".xyz"):
            raise c.invalid("课堂预览仅接受文本或坐标点")
    elif row["derived_from"] is not None:
        raise c.invalid("只有预览材料可以绑定来源路径")
    return row


def declaration(raw):
    packet = c.data_object(raw, {
        "format": c.integer(FORMAT, FORMAT), "item": c.identifier,
        "parent": c.cursor, "submission": c.identifier, "reason": c.text(240),
        "files": c.array(entry, 1, safeio.MAX_ITEMS, unique=True),
    })
    seen = {}
    for item in packet["files"]:
        folded = item["path"].casefold()
        if folded in seen:
            raise c.Error("path_collision", "清单包含大小写冲突的路径", path=item["path"])
        seen[folded] = item
    for item in packet["files"]:
        path = item["path"]
        parents = path.split("/")[:-1]
        if any("/".join(parents[:i]).casefold() in seen for i in range(1, len(parents)+1)):
            raise c.Error("path_collision", "申报文件同时充当目录", path=path)
        source = item["derived_from"]
        if source:
            prior = seen.get(source.casefold())
            if prior is None or prior["path"] != source or prior["classification"] != "scan":
                raise c.Error("invalid_provenance", "预览须指向同一版本明确申报的原件", path=path)
    if not any(item["classification"] == "scan" for item in packet["files"]):
        raise c.invalid("一个修复版本应包含至少一件原始扫描")
    packet["files"].sort(key=lambda x: x["path"])
    return packet


def preview_data(row, content: safeio.Read):
    try:
        parsed = content.bytes_.decode("utf-8")
    except UnicodeDecodeError:
        raise c.Error("preview_format", "课堂预览需要 UTF-8 文本", path=row["path"]) from None
    if any(char not in "\n\r\t" and unicodedata.category(char).startswith("C") for char in parsed):
        raise c.Error("preview_format", "课堂预览含不可见控制字符", path=row["path"])
    if not row["path"].endswith(".xyz"):
        return
    points = 0
    for lineno, line in enumerate(parsed.splitlines(), 1):
        if not line.strip():
            continue
        fields = line.split()
        try:
            coordinates = tuple(float(x) for x in fields if x.isascii() and len(x) <= 32)
        except ValueError:
            coordinates = ()
        if len(fields) != 3 or len(coordinates) != 3 or any(not math.isfinite(x) or abs(x) > 1e12 for x in coordinates):
            raise c.Error("preview_format", "坐标文件行需要三个有限坐标", path=row["path"], line=lineno)
        points += 1
    if not points:
        raise c.Error("preview_format", "坐标文件为空", path=row["path"])


def load(raw, root):
    document = declaration(raw)
    wanted = {row["path"] for row in document["files"]}
    with safeio.open_root(root) as folder:
        content = safeio.read_tree(folder, permitted=wanted)
    for row in document["files"]:
        item = content[row["path"]]
        if (item.digest, item.size) != (row["digest"], row["length"]):
            raise c.Error("file_mismatch", "实际文件与所申报的内容不符", path=row["path"])
        if row["classification"] == "preview":
            preview_data(row, item)
    return document, content
