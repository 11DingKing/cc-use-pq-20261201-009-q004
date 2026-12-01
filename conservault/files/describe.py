from __future__ import annotations

from .. import codec as c
from . import manifest, safeio


def metadata(raw):
    return c.data_object(raw, {
        "path": safeio.relative,
        "classification": c.options(*manifest.CLASSES),
        "display": c.text(160),
        "derived_from": c.Optional(lambda value: None if value is None else safeio.relative(value), None),
    })


def outline(value):
    form = c.data_object(value, {
        "item": c.identifier,
        "parent": c.cursor,
        "submission": c.identifier,
        "reason": c.text(240),
        "files": c.array(metadata, 1, safeio.MAX_ITEMS, unique=True),
    })
    expected = {file["path"].casefold() for file in form["files"]}
    if len(expected) != len(form["files"]):
        raise c.Error("path_collision", "编目路径存在重复")
    return form


def produce(raw, directory):
    form = outline(raw)
    expected = {file["path"] for file in form["files"]}
    with safeio.open_root(directory) as folder:
        material = safeio.read_tree(folder, permitted=expected)
    entries = [{
        **file, "digest": material[file["path"]].digest, "length": material[file["path"]].size,
    } for file in form["files"]]
    statement = manifest.declaration({**form, "format": 1, "files": entries})
    for row in statement["files"]:
        if row["classification"] == "preview":
            manifest.preview_data(row, material[row["path"]])
    return statement
