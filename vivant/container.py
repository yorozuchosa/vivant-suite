"""Core Stealth Blob および `.vivant` コンテナ規格の生成・復号・サイレント自爆モジュール.

設計思想:
1. Core Stealth Blob (完全ステルス・ブロブ):
   `[salt: 16B][nonce: 12B][AES-256-GCM(inner_frame, aad)]`
   平文ヘッダやマジックバイトを一切持たず、先頭から末尾まで CSPRNG 乱数と
   統計的に区別不能（エントロピー ≈ 7.99 bits/byte）な暗号塊。
   PNGポリグロットやLSBステガノグラフィへの埋め込みにもそのまま使用する。

2. `.vivant` コンテナ:
   - 先頭32バイトにランダムマスクされたステルス・エンベロープを持つ（平文マジック無し）。
   - 本物ペイロード（Core Stealth Blob）＋ 任意でダミー/強要時ペイロード（Plausible Deniability）。
   - 誤パスワード試行回数上限超過・有効期限切れ・強要パスワード入力・焼却フラグ時に、
     ファイルサイズと高エントロピーを維持したまま本物暗号領域を CSPRNG 乱数で
     インプレース上書きする「サイレント自爆」を実行する。
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union

from .crypto_core import (
    DEFAULT_KDF_PARAMS,
    NONCE_LEN,
    SALT_LEN,
    TAG_LEN,
    Argon2Params,
    CryptoAuthError,
    SecretBuffer,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    byte_chi_square,
    derive_master_key,
    secure_random,
    secure_zero,
    shannon_entropy,
)

# 暗号文内部にのみ存在するマジックバイト（平文ファイルには一切出力されない）
INNER_MAGIC = b"VVNT"
FORMAT_VERSION = 1

PAYLOAD_BINARY = 0
PAYLOAD_TEXT = 1
PAYLOAD_IMAGE = 2

PAYLOAD_TYPE_TO_CODE = {
    "binary": PAYLOAD_BINARY,
    "text": PAYLOAD_TEXT,
    "image": PAYLOAD_IMAGE,
}
CODE_TO_PAYLOAD_TYPE = {v: k for k, v in PAYLOAD_TYPE_TO_CODE.items()}

# コンテナフラグ（AAD にバインドされ改ざん不能）
FLAG_HAS_DECOY = 0x01
FLAG_REQUIRE_USB = 0x02
FLAG_BURN_AFTER_READ = 0x04
FLAG_SILENT_DESTRUCT = 0x08
FLAG_DURESS_WIPES_REAL = 0x10

ENVELOPE_NONCE_LEN = 16
ENVELOPE_BODY_LEN = 16
ENVELOPE_TOTAL_LEN = ENVELOPE_NONCE_LEN + ENVELOPE_BODY_LEN
ENVELOPE_MASK_DOMAIN = b"vivant-stealth-envelope-v1"

# ヘッダ本体: version(B), flags(B), max_attempts(B), fail_count(B), real_len(I), decoy_len(I), crc32(I)
_ENVELOPE_STRUCT = struct.Struct(">BBBBIII")
# AAD に含める不変メタデータ（fail_count は試行ごとに更新するため除外）
_AAD_STRUCT = struct.Struct(">BBBII")


class ContainerError(Exception):
    """`.vivant` コンテナ処理の基底例外."""


class ContainerTamperedError(ContainerError):
    """コンテナ構造の破損または改ざんを検知."""


class AuthenticationFailedError(ContainerError):
    """認証失敗（パスワード誤り・USB鍵不足・改ざん・自爆済み等）."""

    def __init__(
        self,
        message: str,
        *,
        destroyed: bool = False,
        attempts_remaining: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.destroyed = destroyed
        self.attempts_remaining = attempts_remaining


class ContainerExpiredError(ContainerError):
    """有効期限切れ（必要に応じてサイレント自爆済み）."""

    def __init__(self, message: str, *, destroyed: bool = False) -> None:
        super().__init__(message)
        self.destroyed = destroyed


@dataclass
class DecryptedPayload:
    """復号済みペイロード."""

    data: bytes
    payload_type: str = "binary"
    filename: str = "secret.bin"
    metadata: dict[str, Any] = field(default_factory=dict)
    is_decoy: bool = False
    burned: bool = False
    destroyed: bool = False

    def as_text(self) -> str:
        return self.data.decode("utf-8", errors="replace")


@dataclass
class EnvelopeInfo:
    """ステルス・エンベロープの復号済み情報（内部/デバッグ用）."""

    version: int
    flags: int
    max_attempts: int
    fail_count: int
    real_blob_len: int
    decoy_blob_len: int

    @property
    def has_decoy(self) -> bool:
        return bool(self.flags & FLAG_HAS_DECOY)

    @property
    def require_usb(self) -> bool:
        return bool(self.flags & FLAG_REQUIRE_USB)

    @property
    def burn_after_read(self) -> bool:
        return bool(self.flags & FLAG_BURN_AFTER_READ)

    @property
    def silent_destruct(self) -> bool:
        return bool(self.flags & FLAG_SILENT_DESTRUCT)

    @property
    def duress_wipes_real(self) -> bool:
        return bool(self.flags & FLAG_DURESS_WIPES_REAL)

    def immutable_aad(self) -> bytes:
        return _AAD_STRUCT.pack(
            self.version,
            self.flags,
            self.max_attempts,
            self.real_blob_len,
            self.decoy_blob_len,
        )


def _envelope_mask(env_nonce: bytes) -> bytes:
    return hashlib.sha256(env_nonce + ENVELOPE_MASK_DOMAIN).digest()[:ENVELOPE_BODY_LEN]


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _pack_envelope(info: EnvelopeInfo) -> bytes:
    env_nonce = secure_random(ENVELOPE_NONCE_LEN)
    body_prefix = struct.pack(
        ">BBBBII",
        info.version,
        info.flags,
        info.max_attempts,
        info.fail_count,
        info.real_blob_len,
        info.decoy_blob_len,
    )
    crc = zlib.crc32(body_prefix) & 0xFFFFFFFF
    plain_body = body_prefix + struct.pack(">I", crc)
    masked_body = _xor_bytes(plain_body, _envelope_mask(env_nonce))
    return env_nonce + masked_body


def _unpack_envelope(raw: bytes) -> EnvelopeInfo:
    if len(raw) < ENVELOPE_TOTAL_LEN:
        raise ContainerTamperedError("Container is truncated or corrupted")
    env_nonce = raw[:ENVELOPE_NONCE_LEN]
    masked_body = raw[ENVELOPE_NONCE_LEN:ENVELOPE_TOTAL_LEN]
    plain_body = _xor_bytes(masked_body, _envelope_mask(env_nonce))
    version, flags, max_attempts, fail_count, real_len, decoy_len, stored_crc = _ENVELOPE_STRUCT.unpack(
        plain_body
    )
    expected_crc = zlib.crc32(plain_body[:12]) & 0xFFFFFFFF
    if stored_crc != expected_crc or version != FORMAT_VERSION:
        raise ContainerTamperedError("Invalid or tampered .vivant container envelope")
    if ENVELOPE_TOTAL_LEN + real_len + decoy_len > len(raw):
        raise ContainerTamperedError("Container payload bounds exceed file size")
    return EnvelopeInfo(
        version=version,
        flags=flags,
        max_attempts=max_attempts,
        fail_count=fail_count,
        real_blob_len=real_len,
        decoy_blob_len=decoy_len,
    )


def _guess_payload_type(filename: str, data: bytes) -> str:
    ext = Path(filename).suffix.lower()
    if ext in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico"}:
        return "image"
    if ext in {".txt", ".md", ".json", ".csv", ".log", ".py", ".xml", ".yaml", ".yml"}:
        return "text"
    # マジック判定（PNG/JPEG）
    if data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"\xff\xd8\xff"):
        return "image"
    try:
        data.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def _build_inner_frame(
    data: bytes,
    *,
    filename: str = "secret.bin",
    payload_type: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    compress: bool = True,
    pad_min: int = 32,
    pad_max: int = 256,
) -> bytearray:
    """暗号化対象の内部フレームを構築する（平文長を隠蔽するランダムパディング付き）."""
    resolved_type = payload_type or _guess_payload_type(filename, data)
    type_code = PAYLOAD_TYPE_TO_CODE.get(resolved_type, PAYLOAD_BINARY)

    meta = dict(metadata or {})
    meta.setdefault("filename", filename)
    meta.setdefault("created_at", int(time.time()))
    meta_bytes = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    compressed_flag = 0
    stored_data = data
    if compress and len(data) > 64:
        candidate = zlib.compress(data, level=6)
        if len(candidate) < len(data):
            stored_data = candidate
            compressed_flag = 1

    pad_len = pad_min + (int.from_bytes(secure_random(2), "big") % max(1, (pad_max - pad_min + 1)))
    padding = secure_random(pad_len)

    header = struct.pack(
        ">4sBBBBII",
        INNER_MAGIC,
        FORMAT_VERSION,
        type_code,
        compressed_flag,
        0,
        len(meta_bytes),
        len(stored_data),
    )
    frame = bytearray()
    frame.extend(header)
    frame.extend(meta_bytes)
    frame.extend(stored_data)
    frame.extend(struct.pack(">H", pad_len))
    frame.extend(padding)
    return frame


def _parse_inner_frame(raw: Union[bytes, bytearray]) -> DecryptedPayload:
    if len(raw) < 16:
        raise CryptoAuthError("Decrypted frame too short")
    magic, version, type_code, compressed_flag, _res, meta_len, data_len = struct.unpack(
        ">4sBBBBII", raw[:16]
    )
    if magic != INNER_MAGIC or version != FORMAT_VERSION:
        raise CryptoAuthError("Decrypted frame inner signature mismatch")

    meta_start = 16
    meta_end = meta_start + meta_len
    data_end = meta_end + data_len
    if data_end + 2 > len(raw):
        raise CryptoAuthError("Decrypted frame bounds invalid")

    meta = json.loads(bytes(raw[meta_start:meta_end]).decode("utf-8"))
    payload_raw = bytes(raw[meta_end:data_end])
    if compressed_flag == 1:
        payload_data = zlib.decompress(payload_raw)
    elif compressed_flag == 0:
        payload_data = payload_raw
    else:
        raise CryptoAuthError("Unknown compression flag")

    payload_type = CODE_TO_PAYLOAD_TYPE.get(type_code, "binary")
    filename = str(meta.get("filename", "secret.bin"))
    return DecryptedPayload(
        data=payload_data,
        payload_type=payload_type,
        filename=filename,
        metadata=meta,
    )


# =============================================================================
# Core Stealth Blob API (完全ヘッダレス高エントロピー暗号ブロブ)
# =============================================================================


def seal_stealth_blob(
    data: Union[bytes, str],
    password: str,
    *,
    filename: str = "secret.bin",
    payload_type: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    usb_key: Optional[Union[bytes, bytearray, SecretBuffer]] = None,
    aad_prefix: bytes = b"",
    kdf_params: Argon2Params = DEFAULT_KDF_PARAMS,
    compress: bool = True,
) -> bytes:
    """平文を完全ステルス・ブロブ (`[salt:16][nonce:12][AES-GCM ciphertext+tag]`) に暗号化する."""
    raw_bytes = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if isinstance(data, str) and payload_type is None:
        payload_type = "text"

    salt = secure_random(SALT_LEN)
    nonce = secure_random(NONCE_LEN)
    frame = _build_inner_frame(
        raw_bytes,
        filename=filename,
        payload_type=payload_type,
        metadata=metadata,
        compress=compress,
    )
    try:
        with derive_master_key(password, salt, usb_key=usb_key, params=kdf_params) as key:
            aad = aad_prefix + salt + nonce
            _, ciphertext = aes_gcm_encrypt(key, frame, aad=aad, nonce=nonce)
            return salt + nonce + ciphertext
    finally:
        secure_zero(frame)


def open_stealth_blob(
    blob: bytes,
    password: str,
    *,
    usb_key: Optional[Union[bytes, bytearray, SecretBuffer]] = None,
    aad_prefix: bytes = b"",
    kdf_params: Argon2Params = DEFAULT_KDF_PARAMS,
) -> DecryptedPayload:
    """完全ステルス・ブロブを復号して DecryptedPayload を返す."""
    min_len = SALT_LEN + NONCE_LEN + TAG_LEN
    if len(blob) < min_len:
        raise CryptoAuthError("Stealth blob too short")

    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN : SALT_LEN + NONCE_LEN]
    ciphertext = blob[SALT_LEN + NONCE_LEN :]
    aad = aad_prefix + salt + nonce

    with derive_master_key(password, salt, usb_key=usb_key, params=kdf_params) as key:
        with aes_gcm_decrypt(key, nonce, ciphertext, aad=aad) as plaintext_buf:
            return _parse_inner_frame(plaintext_buf.data)


# =============================================================================
# `.vivant` コンテナ API
# =============================================================================


def create_vivant(
    output_path: Union[str, Path],
    data: Union[bytes, str],
    password: str,
    *,
    filename: str = "secret.txt",
    payload_type: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    usb_key: Optional[Union[bytes, bytearray, SecretBuffer]] = None,
    decoy_data: Optional[Union[bytes, str]] = None,
    decoy_password: Optional[str] = None,
    decoy_filename: str = "memo.txt",
    duress_wipes_real: bool = True,
    burn_after_read: bool = False,
    silent_destruct: bool = True,
    max_attempts: int = 3,
    expires_in_seconds: Optional[int] = None,
    expires_at: Optional[int] = None,
    min_container_size: int = 4096,
    kdf_params: Argon2Params = DEFAULT_KDF_PARAMS,
) -> Path:
    """`.vivant` コンテナファイルを生成する."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    meta = dict(metadata or {})
    if expires_in_seconds is not None:
        meta["expires_at"] = int(time.time()) + int(expires_in_seconds)
    elif expires_at is not None:
        meta["expires_at"] = int(expires_at)
    meta["burn_after_read"] = bool(burn_after_read)
    meta["max_attempts"] = int(max_attempts)
    meta["require_usb"] = usb_key is not None

    has_decoy = decoy_data is not None and decoy_password is not None
    if (decoy_data is None) != (decoy_password is None):
        raise ValueError("decoy_data and decoy_password must both be provided or both omitted")

    if not (0 <= max_attempts <= 255):
        raise ValueError("max_attempts must be between 0 and 255")

    flags = 0
    if has_decoy:
        flags |= FLAG_HAS_DECOY
        if duress_wipes_real:
            flags |= FLAG_DURESS_WIPES_REAL
    if usb_key is not None:
        flags |= FLAG_REQUIRE_USB
    if burn_after_read:
        flags |= FLAG_BURN_AFTER_READ
    if silent_destruct and max_attempts > 0:
        flags |= FLAG_SILENT_DESTRUCT

    # ブロブ長確定のため2段階で構築するか、先に仮AADを使わず長さを決定する:
    # AES-GCM は平文長 + 16B タグ = 暗号文長が完全に決定的なため、
    # 先にフレームサイズを計算するか、パディング長を決定してから AAD に長さを焼き込む。
    raw_real = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    resolved_real_type = payload_type or ("text" if isinstance(data, str) else _guess_payload_type(filename, raw_real))
    real_frame = _build_inner_frame(
        raw_real,
        filename=filename,
        payload_type=resolved_real_type,
        metadata=meta,
    )
    real_blob_len = SALT_LEN + NONCE_LEN + len(real_frame) + TAG_LEN

    decoy_frame: Optional[bytearray] = None
    decoy_blob_len = 0
    if has_decoy:
        raw_decoy = decoy_data.encode("utf-8") if isinstance(decoy_data, str) else bytes(decoy_data)  # type: ignore[arg-type]
        decoy_type = "text" if isinstance(decoy_data, str) else _guess_payload_type(decoy_filename, raw_decoy)
        decoy_frame = _build_inner_frame(
            raw_decoy,
            filename=decoy_filename,
            payload_type=decoy_type,
            metadata={"filename": decoy_filename, "is_decoy_slot": True},
        )
        decoy_blob_len = SALT_LEN + NONCE_LEN + len(decoy_frame) + TAG_LEN

    info = EnvelopeInfo(
        version=FORMAT_VERSION,
        flags=flags,
        max_attempts=max_attempts,
        fail_count=0,
        real_blob_len=real_blob_len,
        decoy_blob_len=decoy_blob_len,
    )
    immutable_aad = info.immutable_aad()

    try:
        # Real blob 暗号化
        real_salt = secure_random(SALT_LEN)
        real_nonce = secure_random(NONCE_LEN)
        with derive_master_key(password, real_salt, usb_key=usb_key, params=kdf_params) as real_key:
            _, real_ct = aes_gcm_encrypt(
                real_key,
                real_frame,
                aad=b"REAL:" + immutable_aad + real_salt + real_nonce,
                nonce=real_nonce,
            )
        real_blob = real_salt + real_nonce + real_ct
        assert len(real_blob) == real_blob_len

        decoy_blob = b""
        if has_decoy and decoy_frame is not None and decoy_password is not None:
            decoy_salt = secure_random(SALT_LEN)
            decoy_nonce = secure_random(NONCE_LEN)
            with derive_master_key(decoy_password, decoy_salt, usb_key=None, params=kdf_params) as decoy_key:
                _, decoy_ct = aes_gcm_encrypt(
                    decoy_key,
                    decoy_frame,
                    aad=b"DECOY:" + immutable_aad + decoy_salt + decoy_nonce,
                    nonce=decoy_nonce,
                )
            decoy_blob = decoy_salt + decoy_nonce + decoy_ct
            assert len(decoy_blob) == decoy_blob_len
    finally:
        secure_zero(real_frame)
        if decoy_frame is not None:
            secure_zero(decoy_frame)

    envelope_bytes = _pack_envelope(info)
    # 末尾ランダムノイズパディング（ファイルサイズ指紋の緩和 & 均一高エントロピー維持）
    base_len = len(envelope_bytes) + len(real_blob) + len(decoy_blob)
    min_pad = max(16, min_container_size - base_len)
    jitter = int.from_bytes(secure_random(1), "big") % 128
    tail_pad = secure_random(min_pad + jitter)

    with open(out, "wb") as f:
        f.write(envelope_bytes)
        f.write(real_blob)
        f.write(decoy_blob)
        f.write(tail_pad)
        f.flush()
        os.fsync(f.fileno())

    return out


def _overwrite_region_inplace(path: Path, offset: int, length: int, passes: int = 3) -> None:
    """ファイル内の指定オフセット範囲を CSPRNG 乱数でインプレース複数回上書きする."""
    if length <= 0 or not path.exists():
        return
    chunk = 65536
    with open(path, "r+b") as f:
        for _ in range(max(1, passes)):
            f.seek(offset)
            remaining = length
            while remaining > 0:
                step = min(chunk, remaining)
                f.write(secure_random(step))
                remaining -= step
            f.flush()
            os.fsync(f.fileno())


def _rewrite_envelope_inplace(path: Path, info: EnvelopeInfo) -> None:
    """ステルス・エンベロープ（先頭32B）を新しいランダムマスクでインプレース更新する."""
    new_env = _pack_envelope(info)
    with open(path, "r+b") as f:
        f.seek(0)
        f.write(new_env)
        f.flush()
        os.fsync(f.fileno())


def silent_destruct_vivant(path: Union[str, Path], *, wipe_entire_file: bool = False, passes: int = 3) -> bool:
    """`.vivant` コンテナをサイレント自爆させる.

    ファイルサイズと高エントロピー（≈7.99 bits/byte）を維持したまま、
    暗号ペイロード領域を CSPRNG 乱数でインプレース上書きし、数学的に復元不能にする。
    """
    target = Path(path)
    if not target.exists():
        return False

    size = target.stat().st_size
    if wipe_entire_file or size < ENVELOPE_TOTAL_LEN:
        _overwrite_region_inplace(target, 0, size, passes=passes)
        return True

    raw_head = target.read_bytes()[:ENVELOPE_TOTAL_LEN]
    try:
        info = _unpack_envelope(target.read_bytes())
    except ContainerTamperedError:
        _overwrite_region_inplace(target, 0, size, passes=passes)
        return True

    # 本物ブロブ領域をインプレース乱数上書き（ダミーがある場合はダミーの生存余地を残しつつ本物を完全消滅）
    _overwrite_region_inplace(target, ENVELOPE_TOTAL_LEN, info.real_blob_len, passes=passes)
    # エンベロープノンスも更新し、バイナリ差分から「何が起きたか」を推測困難にする
    updated = EnvelopeInfo(
        version=info.version,
        flags=info.flags,
        max_attempts=info.max_attempts,
        fail_count=info.max_attempts if info.max_attempts > 0 else info.fail_count,
        real_blob_len=info.real_blob_len,
        decoy_blob_len=info.decoy_blob_len,
    )
    _rewrite_envelope_inplace(target, updated)
    return True


def open_vivant(
    path: Union[str, Path],
    password: str,
    *,
    usb_key: Optional[Union[bytes, bytearray, SecretBuffer]] = None,
    burn_on_open: bool = True,
    kdf_params: Argon2Params = DEFAULT_KDF_PARAMS,
) -> DecryptedPayload:
    """`.vivant` コンテナを復号する（誤試行カウント・サイレント自爆・ダミー復号・期限検証・焼却対応）."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Container not found: {target}")

    raw = target.read_bytes()
    info = _unpack_envelope(raw)
    immutable_aad = info.immutable_aad()

    real_start = ENVELOPE_TOTAL_LEN
    real_end = real_start + info.real_blob_len
    decoy_start = real_end
    decoy_end = decoy_start + info.decoy_blob_len

    real_blob = raw[real_start:real_end]
    decoy_blob = raw[decoy_start:decoy_end]

    # 1. 本物スロット復号試行（USB必須かつUSB鍵未提供の場合は暗号学的に必ず失敗するため直接ダミー検証へ）
    real_payload: Optional[DecryptedPayload] = None
    if not (info.require_usb and usb_key is None):
        try:
            real_payload = open_stealth_blob(
                real_blob,
                password,
                usb_key=usb_key if info.require_usb else None,
                aad_prefix=b"REAL:" + immutable_aad,
                kdf_params=kdf_params,
            )
        except CryptoAuthError:
            real_payload = None

    if real_payload is not None:
        # 有効期限チェック
        expires_at = real_payload.metadata.get("expires_at")
        if expires_at is not None and int(time.time()) > int(expires_at):
            destroyed = False
            if info.silent_destruct:
                silent_destruct_vivant(target, wipe_entire_file=True)
                destroyed = True
            raise ContainerExpiredError(
                "Container has expired and can no longer be decrypted.",
                destroyed=destroyed,
            )

        # 成功時: fail_count リセット
        if info.fail_count > 0:
            reset_info = EnvelopeInfo(
                version=info.version,
                flags=info.flags,
                max_attempts=info.max_attempts,
                fail_count=0,
                real_blob_len=info.real_blob_len,
                decoy_blob_len=info.decoy_blob_len,
            )
            _rewrite_envelope_inplace(target, reset_info)

        # Burn-After-Read 焼却
        if info.burn_after_read and burn_on_open:
            silent_destruct_vivant(target, wipe_entire_file=True)
            real_payload.burned = True

        return real_payload

    # 2. ダミー/強要パスワードスロットの検証（Plausible Deniability）
    if info.has_decoy and decoy_blob:
        try:
            decoy_payload = open_stealth_blob(
                decoy_blob,
                password,
                usb_key=None,
                aad_prefix=b"DECOY:" + immutable_aad,
                kdf_params=kdf_params,
            )
            destroyed = False
            if info.duress_wipes_real:
                # 強要パスワード検知: ダミーを自然に返しつつ、裏で本物領域をサイレント消滅させる
                silent_destruct_vivant(target, wipe_entire_file=False)
                destroyed = True
            decoy_payload.is_decoy = True
            decoy_payload.destroyed = destroyed
            return decoy_payload
        except CryptoAuthError:
            pass

    # 3. 認証失敗 -> 誤試行カウント更新 / 上限到達でサイレント自爆
    if info.silent_destruct and info.max_attempts > 0:
        new_fail = min(255, info.fail_count + 1)
        if new_fail >= info.max_attempts:
            silent_destruct_vivant(target, wipe_entire_file=False)
            raise AuthenticationFailedError(
                "Authentication failed.",
                destroyed=True,
                attempts_remaining=0,
            )
        updated = EnvelopeInfo(
            version=info.version,
            flags=info.flags,
            max_attempts=info.max_attempts,
            fail_count=new_fail,
            real_blob_len=info.real_blob_len,
            decoy_blob_len=info.decoy_blob_len,
        )
        _rewrite_envelope_inplace(target, updated)
        raise AuthenticationFailedError(
            "Authentication failed.",
            destroyed=False,
            attempts_remaining=info.max_attempts - new_fail,
        )

    raise AuthenticationFailedError("Authentication failed.", destroyed=False)


# =============================================================================
# 動画撮影・フォレンジック解析ツール (`inspect_vivant`)
# =============================================================================

_KNOWN_SIGNATURES: list[tuple[str, bytes]] = [
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("JPEG", b"\xff\xd8\xff"),
    ("ZIP/DOCX", b"PK\x03\x04"),
    ("PDF", b"%PDF-"),
    ("GZIP", b"\x1f\x8b"),
    ("ELF", b"\x7fELF"),
    ("PE/EXE", b"MZ"),
    ("VIVANT_PLAINTEXT", b"VIVANT"),
    ("VVNT_INNER", b"VVNT"),
]


def inspect_vivant(path: Union[str, Path], *, include_envelope_debug: bool = False) -> dict[str, Any]:
    """任意のファイル（`.vivant` や PNG 擬態ファイル）のフォレンジック指標を解析する."""
    target = Path(path)
    raw = target.read_bytes()
    size = len(raw)
    entropy = shannon_entropy(raw)
    chi2 = byte_chi_square(raw)

    printable_count = sum(1 for b in raw if 0x20 <= b <= 0x7E)
    printable_ratio = (printable_count / size) if size else 0.0

    # 既知のマジックシグネチャ検出
    detected_signatures: list[str] = []
    for name, sig in _KNOWN_SIGNATURES:
        if raw.startswith(sig) or (len(sig) >= 4 and sig in raw):
            detected_signatures.append(name)

    # 連続する4文字以上のASCII文字列数（strings コマンド相当の指標）
    ascii_runs = 0
    current_run = 0
    for b in raw:
        if 0x20 <= b <= 0x7E:
            current_run += 1
        else:
            if current_run >= 6:
                ascii_runs += 1
            current_run = 0
    if current_run >= 6:
        ascii_runs += 1

    # ステルス判定
    if entropy >= 7.90 and not detected_signatures:
        verdict = "PURE_NOISE_INDISTINGUISHABLE (高エントロピー・シグネチャ皆無)"
    elif entropy >= 7.50 and not detected_signatures:
        verdict = "HIGH_ENTROPY_OPAQUE (高エントロピー・正体不明バイナリ)"
    else:
        verdict = "STRUCTURED_OR_DISGUISED (構造化データまたは擬態ファイル)"

    result: dict[str, Any] = {
        "path": str(target),
        "size_bytes": size,
        "shannon_entropy": round(entropy, 6),
        "chi_square_uniformity": round(chi2, 2),
        "printable_ascii_ratio": round(printable_ratio, 4),
        "ascii_strings_6plus": ascii_runs,
        "detected_signatures": detected_signatures,
        "head_hex": raw[:32].hex(" "),
        "verdict": verdict,
    }

    if include_envelope_debug:
        try:
            env = _unpack_envelope(raw)
            result["envelope_debug"] = {
                "version": env.version,
                "has_decoy": env.has_decoy,
                "require_usb": env.require_usb,
                "burn_after_read": env.burn_after_read,
                "silent_destruct": env.silent_destruct,
                "duress_wipes_real": env.duress_wipes_real,
                "max_attempts": env.max_attempts,
                "fail_count": env.fail_count,
                "real_blob_len": env.real_blob_len,
                "decoy_blob_len": env.decoy_blob_len,
            }
        except ContainerTamperedError:
            result["envelope_debug"] = None

    return result
