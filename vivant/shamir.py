"""GF(2^8) 上の (k, n) シャミア秘密分散法 (Shamir's Secret Sharing).

有限体 GF(2^8)（既約多項式 x^8 + x^4 + x^3 + x + 1 = 0x11B, AES標準と同一）上で
バイト単位の (k-1) 次ランダム多項式を構成し、任意の秘密バイト列を n 個のシェアに分散する。
- 任意の k 個以上のシェアが揃えばラグランジュ補間により元の秘密を完全に復元可能。
- k-1 個以下のシェアからは、情報理論的に元の秘密について 1 ビットの情報も漏洩しない。
- 各シェアはバイナリ/テキスト形式にシリアライズでき、`memokey.py` で買い物メモ化も可能。
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import Sequence

from .crypto_core import secure_random

# AES (Rijndael) と同一の GF(2^8) 既約多項式: x^8 + x^4 + x^3 + x + 1
_GF_POLY = 0x11B
_SHARE_VERSION = 1
_SHARE_TEXT_PREFIX = "VVNT-S1"


class ShamirError(Exception):
    """シャミア秘密分散法の例外."""


# =============================================================================
# GF(2^8) 有限体演算（定数構造・高速乗算/逆元テーブル）
# =============================================================================


def _gf_mul_raw(a: int, b: int) -> int:
    """GF(2^8) 乗算（ロシア農民法, mod 0x11B）."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= _GF_POLY & 0xFF
        b >>= 1
    return res


def _gf_pow(base: int, exp: int) -> int:
    res = 1
    b = base
    e = exp
    while e > 0:
        if e & 1:
            res = _gf_mul_raw(res, b)
        b = _gf_mul_raw(b, b)
        e >>= 1
    return res


# 0..255 の逆元テーブル（フェルマーの小定理: a^(-1) = a^254 in GF(2^8)）
_GF_INV_TABLE: tuple[int, ...] = tuple(0 if x == 0 else _gf_pow(x, 254) for x in range(256))


def gf_add(a: int, b: int) -> int:
    return a ^ b


def gf_sub(a: int, b: int) -> int:
    return a ^ b


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _gf_mul_raw(a, b)


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Division by zero in GF(2^8)")
    return _GF_INV_TABLE[a]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("Division by zero in GF(2^8)")
    if a == 0:
        return 0
    return _gf_mul_raw(a, _GF_INV_TABLE[b])


# =============================================================================
# シェア構造 & (k, n) 分散 / 復元
# =============================================================================


@dataclass(frozen=True)
class ShamirShare:
    """シャミア秘密分散の1シェア."""

    index: int  # x座標 (1..255)
    threshold: int  # 復元しきい値 k (2..255)
    data: bytes  # 各バイト位置における f(index) の値

    def to_bytes(self) -> bytes:
        """シェアを自己検証可能なコンパクトバイナリ形式に直列化する.

        形式: `[version:1B][threshold:1B][index:1B][data:N B][crc32:4B]`
        """
        body = struct.pack(">BBB", _SHARE_VERSION, self.threshold, self.index) + self.data
        crc = zlib.crc32(body) & 0xFFFFFFFF
        return body + struct.pack(">I", crc)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "ShamirShare":
        if len(raw) < 8:
            raise ShamirError("Serialized share is too short")
        body = raw[:-4]
        stored_crc = struct.unpack(">I", raw[-4:])[0]
        actual_crc = zlib.crc32(body) & 0xFFFFFFFF
        if stored_crc != actual_crc:
            raise ShamirError("Share checksum mismatch (corrupted or tampered share)")
        version, threshold, index = struct.unpack(">BBB", body[:3])
        if version != _SHARE_VERSION:
            raise ShamirError(f"Unsupported share version: {version}")
        if not (1 <= index <= 255) or not (2 <= threshold <= 255):
            raise ShamirError("Invalid share index or threshold")
        return cls(index=index, threshold=threshold, data=body[3:])

    def to_token(self) -> str:
        """人間が扱いやすいトークン文字列 (`VVNT-S1:<k>:<idx>:<hex>:<crc8>`) に変換する."""
        raw_hex = self.data.hex()
        payload = f"{_SHARE_TEXT_PREFIX}:{self.threshold}:{self.index}:{raw_hex}"
        crc = zlib.crc32(payload.encode("ascii")) & 0xFFFF
        return f"{payload}:{crc:04x}"

    @classmethod
    def from_token(cls, token: str) -> "ShamirShare":
        parts = token.strip().split(":")
        if len(parts) != 5 or parts[0] != _SHARE_TEXT_PREFIX:
            raise ShamirError("Invalid Shamir share token format")
        prefix, k_s, idx_s, hex_data, crc_s = parts
        check_target = f"{prefix}:{k_s}:{idx_s}:{hex_data}"
        expected_crc = f"{zlib.crc32(check_target.encode('ascii')) & 0xFFFF:04x}"
        if crc_s.lower() != expected_crc:
            raise ShamirError("Shamir token checksum verification failed")
        try:
            k = int(k_s)
            idx = int(idx_s)
            data = bytes.fromhex(hex_data)
        except ValueError as exc:
            raise ShamirError("Malformed Shamir token fields") from exc
        if not (1 <= idx <= 255) or not (2 <= k <= 255):
            raise ShamirError("Invalid share index or threshold")
        return cls(index=idx, threshold=k, data=data)


def _eval_poly(coeffs: Sequence[int], x: int) -> int:
    """ホーナー法で GF(2^8) 上の多項式 f(x) を評価する."""
    result = 0
    for c in reversed(coeffs):
        result = gf_mul(result, x) ^ c
    return result


def split_secret(secret: bytes, threshold: int, total_shares: int) -> list[ShamirShare]:
    """任意の秘密バイト列を GF(2^8) 上の (k, n) シェアに分散する."""
    if not secret:
        raise ShamirError("Secret must not be empty")
    if not (2 <= threshold <= total_shares <= 255):
        raise ShamirError(
            f"Invalid threshold parameters: require 2 <= k ({threshold}) <= n ({total_shares}) <= 255"
        )

    secret_len = len(secret)
    share_buffers = [bytearray(secret_len) for _ in range(total_shares)]

    # 各バイトごとに独立な (k-1) 次ランダム多項式を構成（定数項 c0 = secret[pos]）
    # CSPRNG から一括取得して高速化
    rand_coeffs = secure_random(secret_len * (threshold - 1))
    stride = threshold - 1

    for pos, secret_byte in enumerate(secret):
        offset = pos * stride
        coeffs = [secret_byte] + list(rand_coeffs[offset : offset + stride])
        for i in range(total_shares):
            x = i + 1
            share_buffers[i][pos] = _eval_poly(coeffs, x)

    return [
        ShamirShare(index=i + 1, threshold=threshold, data=bytes(buf))
        for i, buf in enumerate(share_buffers)
    ]


def combine_shares(shares: Sequence[ShamirShare]) -> bytes:
    """k 個以上のシェアからラグランジュ補間により元の秘密バイト列を復元する."""
    if not shares:
        raise ShamirError("No shares provided")

    threshold = shares[0].threshold
    secret_len = len(shares[0].data)
    seen_indices: set[int] = set()
    unique_shares: list[ShamirShare] = []

    for s in shares:
        if s.threshold != threshold:
            raise ShamirError("Shares have mismatched threshold values")
        if len(s.data) != secret_len:
            raise ShamirError("Shares have mismatched payload lengths")
        if not (1 <= s.index <= 255):
            raise ShamirError(f"Invalid share index: {s.index}")
        if s.index in seen_indices:
            raise ShamirError(f"Duplicate share index detected: {s.index}")
        seen_indices.add(s.index)
        unique_shares.append(s)

    if len(unique_shares) < threshold:
        raise ShamirError(
            f"Insufficient shares: need at least {threshold}, got {len(unique_shares)}"
        )

    # 先頭 k 個を使用して x=0 でのラグランジュ基底多項式係数を事前計算
    chosen = unique_shares[:threshold]
    xs = [s.index for s in chosen]
    lagrange_weights: list[int] = []

    for j, xj in enumerate(xs):
        num = 1
        den = 1
        for m, xm in enumerate(xs):
            if m == j:
                continue
            # x = 0 評価: (0 - xm) / (xj - xm) = xm / (xj ^ xm) in GF(2^8)
            num = gf_mul(num, xm)
            den = gf_mul(den, xj ^ xm)
        lagrange_weights.append(gf_div(num, den))

    recovered = bytearray(secret_len)
    for pos in range(secret_len):
        val = 0
        for s, weight in zip(chosen, lagrange_weights):
            val ^= gf_mul(s.data[pos], weight)
        recovered[pos] = val

    return bytes(recovered)
