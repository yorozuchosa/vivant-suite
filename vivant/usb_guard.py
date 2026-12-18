"""USB デッドマンズスイッチ (USB Dead Man's Switch) モジュール.

物理USBメモリ（またはテスト/デモ用の仮想USBディレクトリ）上のハードウェア鍵ファイル
(`.vivant_key`) を管理・自動検出し、閲覧中にUSBメモリが抜かれた瞬間にコールバックを
発火させてメモリ消去・画面ブラックアウト・ファイル焼却を実行する。
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import struct
import sys
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Sequence, Union

from .crypto_core import KEY_LEN, SecretBuffer, secure_random

USB_KEY_MAGIC = b"VK01"
DEFAULT_KEY_FILENAME = ".vivant_key"
DRIVE_REMOVABLE = 2
_USB_ENV_VAR = "VIVANT_USB_DIR"


class UsbGuardError(Exception):
    """USB鍵管理・デッドマンズスイッチの例外."""


@dataclass(frozen=True)
class UsbKeyInfo:
    """検出・読込済みUSBハードウェア鍵のメタデータ（鍵本体は保持しない）."""

    path: Path
    key_id: str
    fingerprint: str
    label: str = ""


def _parse_usb_keyfile(raw: bytes) -> tuple[str, str, bytes]:
    """USB鍵バイナリを検証・パースして `(key_id_hex, label, raw_32b_key)` を返す."""
    # 形式: [magic:4B][key_id:8B][key:32B][label_len:2B][label:UTF-8][crc32:4B]
    if len(raw) < 4 + 8 + KEY_LEN + 2 + 4:
        raise UsbGuardError("USB keyfile is truncated or invalid")
    body = raw[:-4]
    stored_crc = struct.unpack(">I", raw[-4:])[0]
    actual_crc = zlib.crc32(body) & 0xFFFFFFFF
    if stored_crc != actual_crc:
        raise UsbGuardError("USB keyfile checksum mismatch (corrupted keyfile)")

    magic = body[:4]
    if magic != USB_KEY_MAGIC:
        raise UsbGuardError("Invalid USB keyfile magic signature")

    key_id = body[4:12].hex()
    key_bytes = body[12 : 12 + KEY_LEN]
    label_len = struct.unpack(">H", body[12 + KEY_LEN : 14 + KEY_LEN])[0]
    label_bytes = body[14 + KEY_LEN : 14 + KEY_LEN + label_len]
    if len(label_bytes) != label_len:
        raise UsbGuardError("USB keyfile label bounds invalid")
    label = label_bytes.decode("utf-8", errors="replace")
    return key_id, label, key_bytes


def key_fingerprint(raw_key: Union[bytes, bytearray, SecretBuffer]) -> str:
    data = bytes(raw_key.data if isinstance(raw_key, SecretBuffer) else raw_key)
    return hashlib.sha256(b"vivant-usb-fp:" + data).hexdigest()[:16]


def create_usb_keyfile(
    target_path: Union[str, Path],
    *,
    label: str = "BEPPAN-TOKEN",
    overwrite: bool = False,
) -> UsbKeyInfo:
    """USBメモリ（または指定ディレクトリ/ファイルパス）に新しい 256-bit USB鍵を生成する."""
    dest = Path(target_path)
    if dest.is_dir():
        dest = dest / DEFAULT_KEY_FILENAME
    if dest.exists() and not overwrite:
        raise UsbGuardError(f"USB keyfile already exists: {dest} (use overwrite=True to replace)")

    dest.parent.mkdir(parents=True, exist_ok=True)
    key_id_bytes = secure_random(8)
    raw_key = secure_random(KEY_LEN)
    label_bytes = label.encode("utf-8")[:128]

    body = (
        USB_KEY_MAGIC
        + key_id_bytes
        + raw_key
        + struct.pack(">H", len(label_bytes))
        + label_bytes
    )
    crc = zlib.crc32(body) & 0xFFFFFFFF
    dest.write_bytes(body + struct.pack(">I", crc))

    # Windows で隠しファイル属性（FILE_ATTRIBUTE_HIDDEN = 0x02）を任意付与せず視認性を保つが、
    # ドットファイル名 `.vivant_key` により目立ちにくくする。
    return UsbKeyInfo(
        path=dest,
        key_id=key_id_bytes.hex(),
        fingerprint=key_fingerprint(raw_key),
        label=label,
    )


def load_usb_keyfile(path: Union[str, Path]) -> tuple[SecretBuffer, UsbKeyInfo]:
    """USB鍵ファイルを読み込み `(SecretBuffer(32B鍵), UsbKeyInfo)` を返す."""
    target = Path(path)
    if target.is_dir():
        target = target / DEFAULT_KEY_FILENAME
    if not target.exists():
        raise UsbGuardError(f"USB keyfile not found: {target}")

    raw = target.read_bytes()
    key_id, label, key_bytes = _parse_usb_keyfile(raw)
    buf = SecretBuffer(key_bytes)
    info = UsbKeyInfo(
        path=target,
        key_id=key_id,
        fingerprint=key_fingerprint(buf),
        label=label,
    )
    return buf, info


def detect_removable_drives() -> list[Path]:
    """OS上のリムーバブルドライブ（USBメモリ等）一覧を自動検出する."""
    drives: list[Path] = []

    # 環境変数での仮想USBパス指定があれば最優先で含める（テスト・動画デモ用）
    env_dir = os.environ.get(_USB_ENV_VAR)
    if env_dir:
        p = Path(env_dir)
        if p.exists() and p.is_dir():
            drives.append(p)

    if sys.platform == "win32":
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            bitmask = kernel32.GetLogicalDrives()
            for i in range(26):
                if bitmask & (1 << i):
                    letter = chr(ord("A") + i)
                    root = f"{letter}:\\"
                    drive_type = kernel32.GetDriveTypeW(root)
                    if drive_type == DRIVE_REMOVABLE:
                        drives.append(Path(root))
        except Exception:
            pass
    else:
        for mount_base in (Path("/media"), Path("/mnt"), Path("/Volumes")):
            if mount_base.exists():
                for child in mount_base.iterdir():
                    if child.is_dir():
                        drives.append(child)

    return drives


def find_usb_keyfiles(
    extra_search_dirs: Optional[Sequence[Union[str, Path]]] = None,
    filename: str = DEFAULT_KEY_FILENAME,
) -> list[UsbKeyInfo]:
    """接続中のリムーバブルドライブおよび追加検索ディレクトリから `.vivant_key` を自動探索する."""
    candidates: list[Path] = []
    seen: set[Path] = set()

    search_dirs: list[Path] = []
    if extra_search_dirs:
        search_dirs.extend(Path(d) for d in extra_search_dirs)
    search_dirs.extend(detect_removable_drives())

    for d in search_dirs:
        try:
            resolved = d.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)

        if resolved.is_file():
            candidates.append(resolved)
        elif resolved.is_dir():
            key_path = resolved / filename
            if key_path.exists() and key_path.is_file():
                candidates.append(key_path)

    found: list[UsbKeyInfo] = []
    for path in candidates:
        try:
            with load_usb_keyfile(path)[0]:
                _, info = load_usb_keyfile(path)
                found.append(info)
        except (UsbGuardError, OSError):
            continue
    return found


def auto_load_usb_key(
    key_path: Optional[Union[str, Path]] = None,
    extra_search_dirs: Optional[Sequence[Union[str, Path]]] = None,
) -> tuple[SecretBuffer, UsbKeyInfo]:
    """明示パスまたは自動検出で USB ハードウェア鍵を読み込む."""
    if key_path is not None:
        return load_usb_keyfile(key_path)

    discovered = find_usb_keyfiles(extra_search_dirs=extra_search_dirs)
    if not discovered:
        raise UsbGuardError(
            "USBハードウェア鍵が見つかりません。登録済みUSBメモリを挿入するか --usb-key で指定してください。"
        )
    return load_usb_keyfile(discovered[0].path)


def verify_usb_key_present(key_path: Union[str, Path], expected_fingerprint: str) -> bool:
    """指定USB鍵が現在も接続・読込可能であり指紋が一致するかを検証する."""
    try:
        buf, info = load_usb_keyfile(key_path)
        buf.wipe()
        return info.fingerprint == expected_fingerprint
    except (UsbGuardError, OSError):
        return False


class UsbDeadMansSwitch:
    """USB鍵の抜去をリアルタイム監視し、抜去瞬間に緊急コールバックを発火する監視スレッド."""

    def __init__(
        self,
        key_path: Union[str, Path],
        expected_fingerprint: str,
        on_removed: Callable[[], None],
        *,
        poll_interval_sec: float = 0.25,
    ) -> None:
        self.key_path = Path(key_path)
        self.expected_fingerprint = expected_fingerprint
        self.on_removed = on_removed
        self.poll_interval_sec = max(0.05, poll_interval_sec)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.triggered = False

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.triggered = False
        self._thread = threading.Thread(target=self._run, name="vivant-usb-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def _run(self) -> None:
        while not self._stop_event.is_set():
            if not verify_usb_key_present(self.key_path, self.expected_fingerprint):
                self.triggered = True
                try:
                    self.on_removed()
                finally:
                    self._stop_event.set()
                return
            self._stop_event.wait(self.poll_interval_sec)
