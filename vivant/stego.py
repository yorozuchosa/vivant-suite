"""擬態モジュール: PNGポリグロット生成 & LSBステガノグラフィ埋め込み/抽出/差分可視化.

2つの擬態手法を提供する:
1. PNGポリグロット (Polyglot PNG):
   PNGフォーマットの終端チャンク `IEND` の直後に Core Stealth Blob または `.vivant`
   データを無印で連結する。通常の画像ビューアでは完全に正常なPNG写真として表示される。
2. LSBステガノグラフィ (LSB Steganography):
   RGB各画素の最下位ビット（1bitまたは2bit）に、決定論的擬似乱数順列で画像全体へ
   均一散布しながら暗号ブロブを埋め込む。肉眼では元画像と全く区別がつかない。
   さらにYouTube技術解説向けに、差分を255倍増幅可視化する解析機能も備える。
"""

from __future__ import annotations

import hashlib
import math
import random
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Union

from PIL import Image, ImageDraw

from .crypto_core import shannon_entropy

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_LSB_HEADER_STRUCT = struct.Struct(">II")  # payload_len (4B), crc32 (4B)
_LSB_HEADER_BYTES = _LSB_HEADER_STRUCT.size  # 8 bytes


class StegoError(Exception):
    """擬態・ステガノグラフィ処理の例外."""


@dataclass
class LsbDiffReport:
    """LSB埋め込み前後の画像差分解析レポート."""

    width: int
    height: int
    total_pixels: int
    modified_pixels: int
    modified_pixel_ratio: float
    modified_channels: int
    total_channels: int
    mse: float
    psnr_db: float
    diff_image_path: Optional[str] = None


# =============================================================================
# PNG ポリグロット (IEND後連結)
# =============================================================================


def _find_png_iend_end(raw: bytes) -> int:
    """PNGチャンク列を厳密に走査し、IENDチャンク直後のオフセットを返す."""
    if not raw.startswith(PNG_SIGNATURE):
        raise StegoError("Input file is not a valid PNG (missing PNG signature)")

    pos = len(PNG_SIGNATURE)
    total = len(raw)
    while pos + 12 <= total:
        chunk_len = struct.unpack(">I", raw[pos : pos + 4])[0]
        chunk_type = raw[pos + 4 : pos + 8]
        chunk_end = pos + 12 + chunk_len
        if chunk_end > total:
            raise StegoError("Corrupted PNG chunk bounds")
        if chunk_type == b"IEND":
            return chunk_end
        pos = chunk_end
    raise StegoError("PNG is missing an IEND chunk")


def embed_polyglot_png(
    cover_png_path: Union[str, Path],
    payload: bytes,
    output_png_path: Union[str, Path],
) -> Path:
    """PNG画像の IEND 直後に暗号ペイロードを無印連結したポリグロットPNGを生成する."""
    cover_raw = Path(cover_png_path).read_bytes()
    iend_end = _find_png_iend_end(cover_raw)
    clean_png = cover_raw[:iend_end]

    out = Path(output_png_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(clean_png + payload)
    return out


def extract_polyglot_png(polyglot_png_path: Union[str, Path]) -> bytes:
    """ポリグロットPNGの IEND 以降に隠されたペイロードを抽出する."""
    raw = Path(polyglot_png_path).read_bytes()
    iend_end = _find_png_iend_end(raw)
    trailing = raw[iend_end:]
    if not trailing:
        raise StegoError("No hidden payload found after PNG IEND chunk")
    return trailing


def inspect_polyglot_png(png_path: Union[str, Path]) -> dict[str, Any]:
    """PNGのIEND境界と後続バイトをフォレンジック解析する."""
    path = Path(png_path)
    raw = path.read_bytes()
    iend_end = _find_png_iend_end(raw)
    trailing = raw[iend_end:]
    with Image.open(path) as img:
        width, height = img.size
        mode = img.mode
    return {
        "path": str(path),
        "dimensions": f"{width}x{height}",
        "mode": mode,
        "total_size": len(raw),
        "png_body_size": iend_end,
        "trailing_bytes": len(trailing),
        "has_polyglot_payload": len(trailing) > 0,
        "trailing_entropy": round(shannon_entropy(trailing), 6) if trailing else 0.0,
    }


# =============================================================================
# LSB ステガノグラフィ (RGB最下位ビット散布埋め込み)
# =============================================================================


def lsb_capacity_bytes(image_path: Union[str, Path], bits_per_channel: int = 1) -> int:
    """指定画像にLSB埋め込み可能な最大ペイロード長（バイト）を返す."""
    if bits_per_channel not in (1, 2):
        raise ValueError("bits_per_channel must be 1 or 2")
    with Image.open(image_path) as img:
        w, h = img.size
    total_bits = w * h * 3 * bits_per_channel
    usable = (total_bits // 8) - _LSB_HEADER_BYTES
    return max(0, usable)


def _channel_order(total_channels: int, width: int, height: int, stego_key: str, scatter: bool) -> list[int]:
    indices = list(range(total_channels))
    if not scatter:
        return indices
    seed_bytes = hashlib.sha256(
        f"vivant-lsb-v1:{width}x{height}:{stego_key}".encode("utf-8")
    ).digest()
    rng = random.Random(int.from_bytes(seed_bytes, "big"))
    rng.shuffle(indices)
    return indices


def _header_mask(width: int, height: int, stego_key: str) -> bytes:
    return hashlib.sha256(
        f"vivant-lsb-hdr-v1:{width}x{height}:{stego_key}".encode("utf-8")
    ).digest()[:_LSB_HEADER_BYTES]


def _bytes_to_chunks(data: bytes, bits_per_channel: int) -> list[int]:
    chunks: list[int] = []
    if bits_per_channel == 1:
        for b in data:
            for shift in range(7, -1, -1):
                chunks.append((b >> shift) & 1)
    elif bits_per_channel == 2:
        for b in data:
            for shift in (6, 4, 2, 0):
                chunks.append((b >> shift) & 0x03)
    else:
        raise ValueError("bits_per_channel must be 1 or 2")
    return chunks


def _chunks_to_bytes(chunks: list[int], bits_per_channel: int) -> bytes:
    out = bytearray()
    if bits_per_channel == 1:
        for i in range(0, len(chunks), 8):
            val = 0
            for bit in chunks[i : i + 8]:
                val = (val << 1) | (bit & 1)
            out.append(val)
    elif bits_per_channel == 2:
        for i in range(0, len(chunks), 4):
            val = 0
            for pair in chunks[i : i + 4]:
                val = (val << 2) | (pair & 0x03)
            out.append(val)
    else:
        raise ValueError("bits_per_channel must be 1 or 2")
    return bytes(out)


def embed_lsb_png(
    cover_image_path: Union[str, Path],
    payload: bytes,
    output_png_path: Union[str, Path],
    *,
    bits_per_channel: int = 1,
    stego_key: str = "",
    scatter: bool = True,
) -> Path:
    """RGB画素のLSBに暗号ペイロードを埋め込み、可逆PNGとして保存する."""
    if bits_per_channel not in (1, 2):
        raise ValueError("bits_per_channel must be 1 or 2")

    with Image.open(cover_image_path) as img:
        rgb = img.convert("RGB")
        width, height = rgb.size
        raw_channels = bytearray(rgb.tobytes())

    total_channels = len(raw_channels)
    max_bytes = (total_channels * bits_per_channel) // 8 - _LSB_HEADER_BYTES
    if len(payload) > max_bytes:
        raise StegoError(
            f"Payload too large for cover image: {len(payload)} bytes > capacity {max_bytes} bytes "
            f"({width}x{height}, {bits_per_channel} bpc)"
        )

    crc = zlib.crc32(payload) & 0xFFFFFFFF
    plain_header = _LSB_HEADER_STRUCT.pack(len(payload), crc)
    mask = _header_mask(width, height, stego_key)
    masked_header = bytes(a ^ b for a, b in zip(plain_header, mask))

    frame = masked_header + payload
    chunks = _bytes_to_chunks(frame, bits_per_channel)
    order = _channel_order(total_channels, width, height, stego_key, scatter)

    clear_mask = 0xFF ^ ((1 << bits_per_channel) - 1)
    for pos_idx, value in enumerate(chunks):
        ch_idx = order[pos_idx]
        raw_channels[ch_idx] = (raw_channels[ch_idx] & clear_mask) | value

    stego_img = Image.frombytes("RGB", (width, height), bytes(raw_channels))
    out = Path(output_png_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    stego_img.save(out, format="PNG")
    return out


def extract_lsb_png(
    stego_png_path: Union[str, Path],
    *,
    bits_per_channel: int = 1,
    stego_key: str = "",
    scatter: bool = True,
) -> bytes:
    """LSBステガノグラフィPNGから埋め込まれたペイロードを抽出・CRC検証する."""
    if bits_per_channel not in (1, 2):
        raise ValueError("bits_per_channel must be 1 or 2")

    with Image.open(stego_png_path) as img:
        rgb = img.convert("RGB")
        width, height = rgb.size
        raw_channels = rgb.tobytes()

    total_channels = len(raw_channels)
    order = _channel_order(total_channels, width, height, stego_key, scatter)
    bit_mask = (1 << bits_per_channel) - 1
    chunks_per_byte = 8 // bits_per_channel
    header_chunks_count = _LSB_HEADER_BYTES * chunks_per_byte

    if header_chunks_count > total_channels:
        raise StegoError("Image is too small to contain an LSB header")

    header_chunks = [raw_channels[order[i]] & bit_mask for i in range(header_chunks_count)]
    masked_header = _chunks_to_bytes(header_chunks, bits_per_channel)
    mask = _header_mask(width, height, stego_key)
    plain_header = bytes(a ^ b for a, b in zip(masked_header, mask))
    payload_len, expected_crc = _LSB_HEADER_STRUCT.unpack(plain_header)

    max_bytes = (total_channels * bits_per_channel) // 8 - _LSB_HEADER_BYTES
    if payload_len == 0 or payload_len > max_bytes:
        raise StegoError("No valid LSB steganography payload detected (invalid header or wrong stego_key)")

    payload_chunks_count = payload_len * chunks_per_byte
    start = header_chunks_count
    end = start + payload_chunks_count
    payload_chunks = [raw_channels[order[i]] & bit_mask for i in range(start, end)]
    payload = _chunks_to_bytes(payload_chunks, bits_per_channel)

    actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise StegoError("LSB payload integrity check failed (image re-encoded, cropped, or wrong stego_key)")

    return payload


def visualize_lsb_diff(
    original_image_path: Union[str, Path],
    stego_image_path: Union[str, Path],
    output_diff_path: Optional[Union[str, Path]] = None,
    *,
    amplify: int = 255,
) -> LsbDiffReport:
    """元画像とLSB埋め込み画像の差分を解析し、255倍増幅可視化PNGを出力する."""
    with Image.open(original_image_path) as orig_img:
        orig_rgb = orig_img.convert("RGB")
        w, h = orig_rgb.size
        orig_bytes = orig_rgb.tobytes()

    with Image.open(stego_image_path) as stego_img:
        stego_rgb = stego_img.convert("RGB")
        if stego_rgb.size != (w, h):
            raise StegoError("Original and stego images must have identical dimensions")
        stego_bytes = stego_rgb.tobytes()

    total_channels = len(orig_bytes)
    total_pixels = w * h
    diff_bytes = bytearray(total_channels)
    sq_err_sum = 0
    modified_channels = 0
    modified_pixels = 0

    for px in range(total_pixels):
        base = px * 3
        px_changed = False
        for c in range(3):
            d = abs(orig_bytes[base + c] - stego_bytes[base + c])
            if d > 0:
                px_changed = True
                modified_channels += 1
                sq_err_sum += d * d
                # ネオングリーン〜シアン系で視覚的に映える強調表示
                diff_bytes[base + c] = min(255, d * amplify)
        if px_changed:
            modified_pixels += 1

    mse = sq_err_sum / total_channels if total_channels else 0.0
    psnr = float("inf") if mse == 0 else (10.0 * math.log10((255.0 * 255.0) / mse))

    saved_path: Optional[str] = None
    if output_diff_path is not None:
        out = Path(output_diff_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        diff_img = Image.frombytes("RGB", (w, h), bytes(diff_bytes))
        diff_img.save(out, format="PNG")
        saved_path = str(out)

    return LsbDiffReport(
        width=w,
        height=h,
        total_pixels=total_pixels,
        modified_pixels=modified_pixels,
        modified_pixel_ratio=round(modified_pixels / total_pixels, 6) if total_pixels else 0.0,
        modified_channels=modified_channels,
        total_channels=total_channels,
        mse=round(mse, 6),
        psnr_db=round(psnr, 2) if math.isfinite(psnr) else 999.0,
        diff_image_path=saved_path,
    )


def extract_lsb_plane(image_path: Union[str, Path], output_path: Union[str, Path]) -> Path:
    """画像の最下位ビット(LSB)プレーンのみを抽出し、白黒/RGBノイズ可視化画像を生成する."""
    with Image.open(image_path) as img:
        rgb = img.convert("RGB")
        w, h = rgb.size
        raw = rgb.tobytes()
    plane = bytes(255 if (b & 1) else 0 for b in raw)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    Image.frombytes("RGB", (w, h), plane).save(out, format="PNG")
    return out


def create_sample_cover_png(output_path: Union[str, Path], width: int = 512, height: int = 384) -> Path:
    """デモ・テスト用の自然な風景風カバーPNGを生成する（夕焼け＋山並み＋湖面）."""
    img = Image.new("RGB", (width, height))
    pixels = img.load()
    for y in range(height):
        t = y / max(1, height - 1)
        if t < 0.58:
            # 夕暮れの空のグラデーション
            sky_t = t / 0.58
            r = int(28 + 185 * (sky_t**1.3))
            g = int(42 + 108 * (sky_t**1.6))
            b = int(95 + 60 * (1 - abs(sky_t - 0.5) * 2))
        else:
            # 湖面の反射グラデーション
            water_t = (t - 0.58) / 0.42
            r = int(165 * (1 - water_t * 0.75) + 18)
            g = int(110 * (1 - water_t * 0.7) + 28)
            b = int(115 * (1 - water_t * 0.45) + 45)
        for x in range(width):
            # わずかな水平テクスチャ
            wave = int(6 * math.sin((x + y * 2) * 0.04))
            pixels[x, y] = (
                max(0, min(255, r + wave)),
                max(0, min(255, g + wave // 2)),
                max(0, min(255, b - wave // 2)),
            )

    draw = ImageDraw.Draw(img)
    # 太陽
    sun_x, sun_y = int(width * 0.65), int(height * 0.44)
    draw.ellipse((sun_x - 32, sun_y - 32, sun_x + 32, sun_y + 32), fill=(255, 224, 150))
    # 遠景の山並み
    horizon = int(height * 0.58)
    draw.polygon(
        [
            (0, horizon),
            (int(width * 0.18), int(height * 0.38)),
            (int(width * 0.36), int(height * 0.50)),
            (int(width * 0.54), int(height * 0.34)),
            (int(width * 0.76), int(height * 0.52)),
            (int(width * 0.90), int(height * 0.41)),
            (width, horizon),
        ],
        fill=(34, 38, 58),
    )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out, format="PNG")
    return out


def create_manju_cover_png(output_path: Union[str, Path], width: int = 640, height: int = 480) -> Path:
    """動画演出・擬態デモ用の「別班まんじゅう」(manju.png) カバー画像を生成する."""
    img = Image.new("RGB", (width, height), (28, 22, 18))
    pixels = img.load()
    # 和風の温かみある木目テーブル背景
    for y in range(height):
        grain = int(6 * math.sin(y * 0.14) + 3 * math.cos(y * 0.04))
        base_r = max(0, min(255, 58 + grain))
        base_g = max(0, min(255, 40 + grain // 2))
        base_b = max(0, min(255, 28 + grain // 3))
        for x in range(width):
            vignette = 1.0 - 0.28 * (((x - width / 2) / (width / 2)) ** 2 + ((y - height / 2) / (height / 2)) ** 2)
            pixels[x, y] = (
                int(base_r * vignette),
                int(base_g * vignette),
                int(base_b * vignette),
            )

    draw = ImageDraw.Draw(img)
    cx, cy = width // 2, int(height * 0.56)

    # 懐紙（白い和紙のひし形）
    paper = [
        (cx, cy - 170),
        (cx + 225, cy - 15),
        (cx, cy + 145),
        (cx - 225, cy - 15),
    ]
    draw.polygon(paper, fill=(242, 238, 226), outline=(212, 204, 188))

    # 黒漆の銘々皿（楕円）
    draw.ellipse((cx - 175, cy - 88, cx + 175, cy + 108), fill=(26, 20, 22), outline=(92, 34, 38), width=5)
    draw.ellipse((cx - 154, cy - 72, cx + 154, cy + 92), fill=(34, 24, 26), outline=(140, 56, 44), width=2)

    # 影
    draw.ellipse((cx - 118, cy - 10, cx + 118, cy + 76), fill=(18, 12, 12))

    # ふっくらとした茶まんじゅう本体（立体グラデーション積層）
    for step in range(44, 0, -1):
        t = step / 44.0
        rx = int(112 * t)
        ry = int(82 * t)
        shift_y = int(-24 + (1.0 - t) * -28)
        r = int(138 + (1.0 - t) * 76)
        g = int(84 + (1.0 - t) * 68)
        b = int(42 + (1.0 - t) * 44)
        draw.ellipse((cx - rx, cy + shift_y - ry, cx + rx, cy + shift_y + ry), fill=(r, g, b))

    # 表面の焼き印（「V」別班焼印）
    mark_cx, mark_cy = cx, cy - 48
    mark_color = (96, 48, 20)
    draw.line([(mark_cx - 22, mark_cy - 18), (mark_cx, mark_cy + 18), (mark_cx + 22, mark_cy - 18)], fill=mark_color, width=6, joint="curve")
    draw.ellipse((mark_cx - 32, mark_cy - 26, mark_cx + 32, mark_cy + 26), outline=mark_color, width=3)

    # 右奥に小さな緑茶の湯呑み（雰囲気添え）
    tx, ty = int(width * 0.82), int(height * 0.24)
    draw.ellipse((tx - 46, ty - 28, tx + 46, ty + 28), fill=(48, 56, 52), outline=(96, 108, 100), width=3)
    draw.ellipse((tx - 36, ty - 20, tx + 36, ty + 20), fill=(92, 134, 62))

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out, format="PNG")
    return out
