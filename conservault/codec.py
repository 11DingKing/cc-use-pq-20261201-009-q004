from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable

MAX_BYTES = 2 * 1024 * 1024
MAX_ID = 2 ** 53 - 1
ID = re.compile(r"[a-z][a-z0-9-]{1,49}", re.ASCII)
HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)


class Error(ValueError):
    def __init__(self, code: str, message: str, **details):
        super().__init__(message)
        self.code = code
        self.details = details

    def result(self):
        return {"error": {"code": self.code, "message": str(self), "details": self.details}}


def invalid(message: str):
    return Error("invalid_input", message)


def required(condition, code, message, **details):
    if not condition:
        raise Error(code, message, **details)


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise invalid("JSON 包含重复字段")
        value[key] = item
    return value


def no_float(_value):
    raise invalid("只接受整数数值")


def read_json(data):
    if len(data) > MAX_BYTES:
        raise invalid("JSON 超出长度限制")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_pairs,
                          parse_float=no_float, parse_constant=no_float)
    except Error:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise invalid("输入需要有效的 UTF-8 JSON") from None


def encode(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise invalid("值无法编码为 UTF-8 JSON") from None


def serialize(value):
    return encode(value).decode("utf-8")


def decode(value):
    return read_json(value.encode("utf-8"))


def checksum(value):
    return hashlib.sha256(encode(value)).hexdigest()


def identifier(value):
    if type(value) is not str or not ID.fullmatch(value):
        raise invalid("编号须由小写字母、数字或连字符组成")
    return value


def sha(value):
    if type(value) is not str or not HASH.fullmatch(value):
        raise invalid("需要 64 位小写十六进制指纹")
    return value


def integer(low, high):
    def parse(value):
        if type(value) is not int or not low <= value <= high:
            raise invalid(f"需要 {low} 至 {high} 的整数")
        return value
    return parse


sequence = integer(1, MAX_ID)
cursor = integer(0, MAX_ID)
stamp = integer(0, 253402300799)


def options(*available):
    def parse(value):
        if type(value) is not str or value not in available:
            raise invalid("超出可选范围")
        return value
    return parse


def text(maximum):
    def parse(value):
        if type(value) is not str:
            raise invalid("需要字符串")
        result = unicodedata.normalize("NFC", value.strip())
        if not 1 <= len(result) <= maximum or any(unicodedata.category(x).startswith("C") for x in result):
            raise invalid("文本超长、为空或包含控制字符")
        return result
    return parse


def array(parser, minimum, maximum, *, unique=False):
    def parse(value):
        if type(value) is not list or not minimum <= len(value) <= maximum:
            raise invalid(f"需要 {minimum} 至 {maximum} 项")
        result = []
        seen = set()
        for count, raw in enumerate(value, 1):
            try:
                item = parser(raw)
            except Error as exc:
                raise invalid(f"第 {count} 项：{exc}") from None
            if unique:
                key = encode(item)
                if key in seen:
                    raise invalid("数组内容重复")
                seen.add(key)
            result.append(item)
        return result
    return parse


@dataclass(frozen=True)
class Optional:
    parser: Callable
    default: object


def data_object(value, schema):
    if type(value) is not dict or set(value) - set(schema):
        raise invalid("需要对象且只能包含约定字段")
    record = {}
    for field, validator in schema.items():
        opt = isinstance(validator, Optional)
        if field not in value:
            if not opt:
                raise invalid(f"缺少 {field}")
            record[field] = validator.default
            continue
        parser = validator.parser if opt else validator
        try:
            record[field] = parser(value[field])
        except Error as exc:
            raise invalid(f"{field}：{exc}") from None
    return record
