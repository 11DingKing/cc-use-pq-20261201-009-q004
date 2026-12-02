"""纯标准库的 Ed25519（RFC 8032）签名与规范文档密封。

保管仓与接收馆都在同一套受控工具内运行；接收方的身份凭据是预先核实并
登记公钥的 Ed25519 密钥对。所有跨馆文书都用本模块的规范编码签名，
验证方只信任事先登记的公钥。实现使用 twisted Edwards 曲线的仿射坐标，
只依赖 hashlib 与 secrets。
"""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import Tuple

from . import codec as c

ALGORITHM = "ed25519"
PUBLIC_BYTES = 32
SEED_BYTES = 32
SIGNATURE_BYTES = 64

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493


def _inverse(value: int) -> int:
    return pow(value % P, P - 2, P)


_D = (-121665 * _inverse(121666)) % P
_SQRT_MINUS_ONE = pow(2, (P - 1) // 4, P)


def _x_recover(y: int) -> int:
    xx = (y * y - 1) * _inverse(_D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * _SQRT_MINUS_ONE % P
    if x % 2 != 0:
        x = P - x
    return x


_BASE_Y = 4 * _inverse(5) % P
_BASE_X = _x_recover(_BASE_Y)
_BASE: Tuple[int, int] = (_BASE_X, _BASE_Y)


def _add(point_a, point_b):
    x1, y1 = point_a
    x2, y2 = point_b
    x3 = (x1 * y2 + x2 * y1) * _inverse(1 + _D * x1 * x2 * y1 * y2) % P
    y3 = (y1 * y2 + x1 * x2) * _inverse(1 - _D * x1 * x2 * y1 * y2) % P
    return x3, y3


def _scalar_multiply(point, scalar: int):
    result = (0, 1)
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _encode(point) -> bytes:
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(data: bytes):
    if len(data) != PUBLIC_BYTES:
        raise ValueError("bad point length")
    raw = int.from_bytes(data, "little")
    y = raw & ((1 << 255) - 1)
    x = _x_recover(y)
    if (x & 1) != (raw >> 255):
        x = P - x
    return x, y


def generate_seed() -> bytes:
    return secrets.token_bytes(SEED_BYTES)


def _clamped_scalar(seed: bytes) -> int:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar


def public_from_seed(seed: bytes) -> bytes:
    c.required(len(seed) == SEED_BYTES, "invalid_credential", "Ed25519 种子长度不符")
    return _encode(_scalar_multiply(_BASE, _clamped_scalar(seed)))


def generate_keypair(seed: bytes | None = None) -> Tuple[bytes, bytes]:
    seed = seed or generate_seed()
    return seed, public_from_seed(seed)


def sign(seed: bytes, message: bytes) -> bytes:
    c.required(len(seed) == SEED_BYTES, "invalid_credential", "Ed25519 种子长度不符")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    public = _encode(_scalar_multiply(_BASE, scalar))
    nonce = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little") % L
    r_point = _encode(_scalar_multiply(_BASE, nonce))
    challenge = int.from_bytes(
        hashlib.sha512(r_point + public + message).digest(), "little"
    ) % L
    response = (nonce + challenge * scalar) % L
    return r_point + response.to_bytes(32, "little")


def verify(signature: bytes, message: bytes, public: bytes) -> bool:
    if len(signature) != SIGNATURE_BYTES or len(public) != PUBLIC_BYTES:
        return False
    try:
        r_point = _decode(signature[:32])
        a_point = _decode(public)
        response = int.from_bytes(signature[32:], "little")
        if response >= L:
            return False
        challenge = int.from_bytes(
            hashlib.sha512(signature[:32] + public + message).digest(), "little"
        ) % L
        expected = _encode(_scalar_multiply(_BASE, response))
        actual = _encode(_add(r_point, _scalar_multiply(a_point, challenge)))
        return expected == actual
    except (ValueError, OverflowError):
        return False


def canonical_bytes(document: dict) -> bytes:
    """对不含 signature 字段的文书做规范编码，作为签名与哈希的输入。"""
    return c.encode(document)


SIGNATURE_HEX = re.compile(r"[0-9a-f]{128}", re.ASCII)


def seal(document: dict, seed_hex: str) -> dict:
    """返回带 signature 的新文书；签名覆盖除 signature 外的全部字段。"""
    seed = bytes.fromhex(seed_hex)
    unsigned = {key: value for key, value in document.items() if key != "signature"}
    signature = sign(seed, canonical_bytes(unsigned))
    sealed = dict(unsigned)
    sealed["signature"] = signature.hex()
    return sealed


def open_document(document: dict, public_hex: str) -> dict:
    """验签并返回去掉 signature 的文书；失败抛出 invalid_signature。"""
    signature = document.get("signature")
    c.required(type(signature) is str and SIGNATURE_HEX.fullmatch(signature) is not None,
               "invalid_signature", "文书缺少有效签名")
    c.required(c.HASH.fullmatch(public_hex) is not None, "invalid_credential",
                "登记的公钥格式不符")
    public = bytes.fromhex(public_hex)
    unsigned = {key: value for key, value in document.items() if key != "signature"}
    c.required(verify(bytes.fromhex(signature), canonical_bytes(unsigned), public),
               "invalid_signature", "文书签名与登记凭据不符")
    return unsigned
