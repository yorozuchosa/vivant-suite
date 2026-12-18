"""暗号コアモジュール (AES-256-GCM / Argon2id / HKDF-SHA256 / CSPRNG / 安全ゼロクリア).

標準暗号プリミティブのみを使用し、独自暗号アルゴリズムは一切使用しない:
- 認証付き共通鍵暗号: AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`)
- パスワード鍵導出: Argon2id (`argon2.low_level.hash_secret_raw`, Type.ID)
- 鍵結合・導出: HKDF-SHA256 (`cryptography.hazmat.primitives.kdf.hkdf.HKDF`)
- 乱数生成: OS CSPRNG (`secrets.token_bytes`)
"""

from __future__ import annotations

import ctypes
import math
import os
import secrets
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Union

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_LEN = 32  # 256-bit AES key
NONCE_LEN = 12  # 96-bit GCM nonce
SALT_LEN = 16  # 128-bit Argon2id salt
TAG_LEN = 16  # 128-bit GCM authentication tag


class CryptoError(Exception):
    """暗号処理全般の基底例外."""


class CryptoAuthError(CryptoError):
    """復号・認証タグ検証失敗（鍵不一致またはデータ改ざん）."""


@dataclass(frozen=True)
class Argon2Params:
    """Argon2id パラメータ設定."""

    time_cost: int = 3
    memory_cost: int = 65536  # 64 MiB (KiB単位)
    parallelism: int = 4
    hash_len: int = KEY_LEN


# 標準運用プロファイル（OWASP推奨水準バランス型）
ARGON2_STANDARD = Argon2Params(time_cost=3, memory_cost=65536, parallelism=4)
# 高強度プロファイル（128 MiB）
ARGON2_HIGH = Argon2Params(time_cost=4, memory_cost=131072, parallelism=4)
# 自動テスト専用高速プロファイル（本番では使用しないこと）
ARGON2_FAST_TEST = Argon2Params(time_cost=1, memory_cost=8192, parallelism=1)

DEFAULT_KDF_PARAMS = ARGON2_STANDARD


def secure_random(n: int) -> bytes:
    """OSの暗号論的擬似乱数生成器(CSPRNG)から n バイトを取得する."""
    if n < 0:
        raise ValueError("n must be non-negative")
    return secrets.token_bytes(n)


def secure_zero(buf: Union[bytearray, memoryview]) -> None:
    """可変バッファのメモリ領域を ctypes.memset でゼロクリアする.

    注意: Python の `bytes` はイミュータブルであり GC 回収までメモリに残留するため、
    鍵マテリアルや復号直後の平文は可能な限り `bytearray` / `SecretBuffer` で扱い、
    使用終了時に本関数で上書き消去する。
    """
    if isinstance(buf, memoryview):
        if buf.readonly:
            raise TypeError("Cannot zero a read-only memoryview")
        if buf.nbytes == 0:
            return
        buf[:] = b"\x00" * buf.nbytes
        return

    if not isinstance(buf, bytearray):
        raise TypeError(f"Expected bytearray or writable memoryview, got {type(buf).__name__}")

    length = len(buf)
    if length == 0:
        return

    c_buf = (ctypes.c_char * length).from_buffer(buf)
    ctypes.memset(ctypes.addressof(c_buf), 0, length)


class SecretBuffer:
    """使用後に自動的にメモリをゼロクリアする機密バッファのコンテキストマネージャ."""

    def __init__(self, data: Union[bytes, bytearray, memoryview]) -> None:
        self._buf = bytearray(data)
        self._wiped = False

    @property
    def data(self) -> bytearray:
        if self._wiped:
            raise RuntimeError("SecretBuffer has already been wiped")
        return self._buf

    @property
    def is_wiped(self) -> bool:
        return self._wiped

    def __len__(self) -> int:
        return len(self._buf)

    def __bytes__(self) -> bytes:
        return bytes(self.data)

    def wipe(self) -> None:
        if not self._wiped:
            secure_zero(self._buf)
            self._wiped = True

    def __enter__(self) -> "SecretBuffer":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass


def derive_password_key(
    password: Union[str, bytes, bytearray],
    salt: bytes,
    params: Argon2Params = DEFAULT_KDF_PARAMS,
) -> SecretBuffer:
    """Argon2id でパスワードから 256-bit 鍵を導出する."""
    if len(salt) < 8:
        raise ValueError("Salt must be at least 8 bytes")

    pw_buf = bytearray(password.encode("utf-8") if isinstance(password, str) else password)
    try:
        raw_key = hash_secret_raw(
            secret=bytes(pw_buf),
            salt=salt,
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=params.hash_len,
            type=Type.ID,
        )
        return SecretBuffer(raw_key)
    finally:
        secure_zero(pw_buf)


def combine_keys(
    password_key: Union[bytes, bytearray, SecretBuffer],
    usb_key: Union[bytes, bytearray, SecretBuffer, None],
    salt: bytes,
    context: bytes = b"vivant-v1-master-key",
) -> SecretBuffer:
    """パスワード由来鍵とUSBハードウェア鍵を HKDF-SHA256 で安全に結合する.

    ドメイン分離子 (`:usb` / `:pw`) により、USB鍵必須データとパスワード単独データの
    鍵空間を暗号学的に完全分離する。
    """
    pw_bytes = bytes(password_key.data if isinstance(password_key, SecretBuffer) else password_key)
    ikm = bytearray(pw_bytes)
    try:
        if usb_key is not None:
            uk_bytes = bytes(usb_key.data if isinstance(usb_key, SecretBuffer) else usb_key)
            if len(uk_bytes) < 16:
                raise ValueError("USB key must be at least 16 bytes")
            ikm.extend(uk_bytes)
            info = context + b":usb"
        else:
            info = context + b":pw"

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=salt,
            info=info,
        )
        derived = hkdf.derive(bytes(ikm))
        return SecretBuffer(derived)
    finally:
        secure_zero(ikm)


def derive_master_key(
    password: Union[str, bytes, bytearray],
    salt: bytes,
    usb_key: Union[bytes, bytearray, SecretBuffer, None] = None,
    params: Argon2Params = DEFAULT_KDF_PARAMS,
    context: bytes = b"vivant-v1-master-key",
) -> SecretBuffer:
    """パスワード (+ 任意でUSB鍵) からマスターAES-256鍵を一括導出する."""
    with derive_password_key(password, salt, params=params) as pw_key:
        return combine_keys(pw_key, usb_key, salt=salt, context=context)


def aes_gcm_encrypt(
    key: Union[bytes, bytearray, SecretBuffer],
    plaintext: Union[bytes, bytearray],
    aad: bytes = b"",
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """AES-256-GCM で認証付き暗号化を行い `(nonce, ciphertext_with_tag)` を返す."""
    raw_key = bytes(key.data if isinstance(key, SecretBuffer) else key)
    if len(raw_key) != KEY_LEN:
        raise ValueError(f"AES-256 key must be {KEY_LEN} bytes, got {len(raw_key)}")

    actual_nonce = secure_random(NONCE_LEN) if nonce is None else nonce
    if len(actual_nonce) != NONCE_LEN:
        raise ValueError(f"GCM nonce must be {NONCE_LEN} bytes, got {len(actual_nonce)}")

    aesgcm = AESGCM(raw_key)
    ciphertext = aesgcm.encrypt(actual_nonce, bytes(plaintext), aad)
    return actual_nonce, ciphertext


def aes_gcm_decrypt(
    key: Union[bytes, bytearray, SecretBuffer],
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes = b"",
) -> SecretBuffer:
    """AES-256-GCM で復号・認証タグ検証を行い、平文を SecretBuffer として返す."""
    raw_key = bytes(key.data if isinstance(key, SecretBuffer) else key)
    if len(raw_key) != KEY_LEN:
        raise ValueError(f"AES-256 key must be {KEY_LEN} bytes, got {len(raw_key)}")
    if len(nonce) != NONCE_LEN:
        raise CryptoAuthError("Invalid nonce length")
    if len(ciphertext) < TAG_LEN:
        raise CryptoAuthError("Ciphertext shorter than GCM tag")

    aesgcm = AESGCM(raw_key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoAuthError("Authentication failed: invalid key or tampered data") from exc
    return SecretBuffer(plaintext)


def shannon_entropy(data: bytes) -> float:
    """バイト列のシャノンエントロピー (0.0 〜 8.0 bits/byte) を計算する."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / n
        entropy -= p * math.log2(p)
    return entropy


def byte_chi_square(data: bytes) -> float:
    """バイト分布の一様性カイ二乗統計量（256ビン, 期待値≈255）を計算する."""
    n = len(data)
    if n == 0:
        return 0.0
    expected = n / 256.0
    counts = Counter(data)
    return sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256))


def secure_shred_file(path: Union[str, Path], passes: int = 3, unlink: bool = False) -> None:
    """ファイルをインプレースでCSPRNG乱数により複数回上書き消去する.

    `unlink=False` の場合はファイルサイズを維持したまま高エントロピー乱数で上書きし、
    「自爆した痕跡すら残さない」サイレント消去を行う。
    """
    target = Path(path)
    if not target.exists():
        return

    size = target.stat().st_size
    if size > 0:
        chunk_size = 65536
        with open(target, "r+b") as f:
            for _ in range(max(1, passes)):
                f.seek(0)
                remaining = size
                while remaining > 0:
                    step = min(chunk_size, remaining)
                    f.write(secure_random(step))
                    remaining -= step
                f.flush()
                os.fsync(f.fileno())

    if unlink:
        target.unlink(missing_ok=True)
