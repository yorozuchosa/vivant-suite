"""カナリア・トラップ (Canary Trap) 漏洩元特定モジュール.

機密文書を複数の関係者へ配布する際、配布先ごとに視覚的に気づかれにくい
2層の固有フィンガープリントを自動埋め込みし、漏洩文書から流出元を特定する。

Layer 1 — ゼロ幅文字ステガノグラフィ (Zero-Width Unicode Watermark):
  - U+200B (ZWSP), U+200C (ZWNJ), U+200D (ZWJ), U+2060 (WJ) の4種で2bit/文字を符号化。
  - コピー＆ペーストでチャット・SNS・メールへ流出しても肉眼では完全に不可視のまま残存。
  - 文書内複数箇所に冗長配置するため、部分的なコピペでも特定可能。

Layer 2 — 日本語表記揺れ・類義語フィンガープリント (Orthography & Synonym Trap):
  - 「確認/チェック」「至急/大至急」「すべて/全て」「連絡/一報」等の自然な表記揺れを
    配布先ごとに一意なビットパターンで選択。
  - ゼロ幅文字を除去された場合や、スマホ撮影・手打ち転記された場合でも漏洩元を特定可能。
"""

from __future__ import annotations

import hashlib
import json
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence, Union

# Layer 1: ゼロ幅文字アルファベット (2 bits per character)
ZWC_CHARS: tuple[str, str, str, str] = (
    "\u200b",  # 00: ZERO WIDTH SPACE
    "\u200c",  # 01: ZERO WIDTH NON-JOINER
    "\u200d",  # 10: ZERO WIDTH JOINER
    "\u2060",  # 11: WORD JOINER
)
_ZWC_TO_BITS: dict[str, int] = {ch: idx for idx, ch in enumerate(ZWC_CHARS)}
_ZWC_SENTINEL = "\u200b\u2060\u200c\u200d"  # 開始/終了マーカ
_ZWC_PATTERN = re.compile(r"[\u200b\u200c\u200d\u2060]+")

# Layer 2: 自然な日本語表記揺れ・類義語ペア辞書 (正規形, 代替形)
ORTHOGRAPHY_PAIRS: tuple[tuple[str, str], ...] = (
    ("確認", "チェック"),
    ("至急", "大至急"),
    ("連絡", "一報"),
    ("行う", "実施する"),
    ("必要", "不可欠"),
    ("可能", "対応可能"),
    ("場合", "ケース"),
    ("すべて", "全て"),
    ("および", "及び"),
    ("または", "又は"),
    ("ため", "為"),
    ("ください", "下さい"),
    ("できる", "出来る"),
    ("さらに", "更に"),
    ("すでに", "既に"),
    ("なお", "尚"),
    ("ただし", "但し"),
    ("について", "に関して"),
    ("において", "にて"),
    ("予定", "計画"),
    ("対象", "ターゲット"),
    ("機密", "極秘"),
    ("報告", "レポート"),
    ("手順", "プロセス"),
    ("時刻", "時間"),
    ("完了", "終了"),
    ("開始", "着手"),
    ("直ちに", "速やかに"),
)

# 明示テンプレートスロット `{選択肢0|選択肢1}` もサポート
_SLOT_RE = re.compile(r"\{([^{}|]+)\|([^{}|]+)\}")


@dataclass
class CanaryDetectionResult:
    """漏洩元特定結果."""

    suspected_recipient: Optional[str]
    confidence: float
    detected_by_zwc: Optional[str] = None
    detected_by_orthography: Optional[str] = None
    zwc_intact: bool = False
    orthography_scores: dict[str, float] = field(default_factory=dict)
    matched_variants: list[str] = field(default_factory=list)
    details: str = ""


# =============================================================================
# Layer 1: ゼロ幅文字エンコード / デコード
# =============================================================================


def encode_zwc_tag(recipient_index: int, salt_hex: str) -> str:
    """配布先インデックス(2B) + 検証ハッシュ(2B)をゼロ幅文字列に変換する."""
    raw_id = recipient_index.to_bytes(2, "big")
    tag = hashlib.sha256(f"{salt_hex}:{recipient_index}".encode("utf-8")).digest()[:2]
    payload = raw_id + tag  # 4 bytes = 16 ZWC chars
    encoded_chars: list[str] = []
    for b in payload:
        encoded_chars.append(ZWC_CHARS[(b >> 6) & 0x03])
        encoded_chars.append(ZWC_CHARS[(b >> 4) & 0x03])
        encoded_chars.append(ZWC_CHARS[(b >> 2) & 0x03])
        encoded_chars.append(ZWC_CHARS[b & 0x03])
    return _ZWC_SENTINEL + "".join(encoded_chars) + _ZWC_SENTINEL


def decode_zwc_tags(text: str, salt_hex: str) -> list[int]:
    """文書内に残存するゼロ幅タグをすべて抽出し、検証通過した配布先インデックス一覧を返す."""
    found_indices: list[int] = []
    for m in _ZWC_PATTERN.finditer(text):
        run = m.group(0)
        start = run.find(_ZWC_SENTINEL)
        while start != -1:
            body_start = start + len(_ZWC_SENTINEL)
            body_end = body_start + 16
            end_sentinel = body_end + len(_ZWC_SENTINEL)
            if end_sentinel <= len(run) and run[body_end:end_sentinel] == _ZWC_SENTINEL:
                body = run[body_start:body_end]
                raw = bytearray()
                for i in range(0, 16, 4):
                    b = (
                        (_ZWC_TO_BITS[body[i]] << 6)
                        | (_ZWC_TO_BITS[body[i + 1]] << 4)
                        | (_ZWC_TO_BITS[body[i + 2]] << 2)
                        | _ZWC_TO_BITS[body[i + 3]]
                    )
                    raw.append(b)
                recipient_index = int.from_bytes(raw[:2], "big")
                expected_tag = hashlib.sha256(
                    f"{salt_hex}:{recipient_index}".encode("utf-8")
                ).digest()[:2]
                if bytes(raw[2:4]) == expected_tag:
                    found_indices.append(recipient_index)
            start = run.find(_ZWC_SENTINEL, start + 1)
    return found_indices


def strip_zero_width(text: str) -> str:
    """文書内のゼロ幅文字をすべて除去する（Layer 2 耐性検証・デモ用）."""
    return _ZWC_PATTERN.sub("", text)


def _inject_zwc_redundantly(text: str, zwc_token: str) -> str:
    """文書の句点・改行位置にゼロ幅タグを冗長埋め込みする."""
    # 各段落・文の句点（。）直前に埋め込む。句点がなければ末尾に追加。
    positions = [m.start() for m in re.finditer(r"[。\n]", text)]
    if not positions:
        return text + zwc_token

    # 最大4箇所に均等分散して埋め込む
    if len(positions) <= 4:
        chosen = positions
    else:
        step = max(1, len(positions) // 4)
        chosen = [positions[i] for i in range(0, len(positions), step)][:4]

    out = text
    for pos in reversed(chosen):
        out = out[:pos] + zwc_token + out[pos:]
    return out


# =============================================================================
# Layer 2: 表記揺れ・類義語パターン生成
# =============================================================================


def _find_active_pairs(master_text: str) -> list[tuple[str, str, bool]]:
    """マスター文書内で置換可能なスロットと表記揺れペアを抽出する.

    戻り値: `(opt0, opt1, is_explicit_slot)` のリスト
    """
    active: list[tuple[str, str, bool]] = []
    # 1. 明示スロット `{A|B}`
    for m in _SLOT_RE.finditer(master_text):
        active.append((m.group(1), m.group(2), True))

    # 2. 自動辞書ペア（マスター文書に opt0 または opt1 が現れるもの）
    clean_text = _SLOT_RE.sub("", master_text)
    used_words: set[str] = set()
    for opt0, opt1 in ORTHOGRAPHY_PAIRS:
        if (opt0 in clean_text or opt1 in clean_text) and opt0 not in used_words and opt1 not in used_words:
            active.append((opt0, opt1, False))
            used_words.add(opt0)
            used_words.add(opt1)
    return active


def _recipient_bit_pattern(recipient_index: int, num_bits: int, salt_hex: str) -> list[int]:
    """配布先ごとに一意性が高くハミング距離の大きいビット列を決定論的に割り当てる."""
    if num_bits <= 0:
        return []
    # 少人数かつビット数が十分な場合は、インデックスをハッシュ拡張しつつ衝突を回避
    digest = hashlib.sha256(f"ortho:{salt_hex}:{recipient_index}".encode("utf-8")).digest()
    bits: list[int] = []
    counter = 0
    while len(bits) < num_bits:
        block = hashlib.sha256(digest + counter.to_bytes(2, "big")).digest()
        for byte in block:
            for shift in range(7, -1, -1):
                bits.append((byte >> shift) & 1)
                if len(bits) == num_bits:
                    break
            if len(bits) == num_bits:
                break
        counter += 1
    return bits


def _apply_orthography(master_text: str, active_pairs: list[tuple[str, str, bool]], bits: list[int]) -> str:
    text = master_text
    # 明示スロットを順に置換
    slot_bits = [b for (_, _, is_slot), b in zip(active_pairs, bits) if is_slot]
    slot_iter = iter(slot_bits)

    def _replace_slot(m: re.Match[str]) -> str:
        bit = next(slot_iter, 0)
        return m.group(2) if bit == 1 else m.group(1)

    text = _SLOT_RE.sub(_replace_slot, text)

    # 自動辞書ペアを置換
    for (opt0, opt1, is_slot), bit in zip(active_pairs, bits):
        if is_slot:
            continue
        target = opt1 if bit == 1 else opt0
        other = opt0 if bit == 1 else opt1
        if other in text:
            text = text.replace(other, target)

    return text


# =============================================================================
# 公開 API: 配布コピー生成 & 漏洩元特定
# =============================================================================


def generate_canary_copies(
    master_text: str,
    recipients: Sequence[str],
    *,
    document_id: str = "DOC-VIVANT-001",
    seed: Optional[str] = None,
) -> tuple[dict[str, str], dict[str, Any]]:
    """複数配布先向けのカナリア・トラップ文書群と管理レジストリを生成する."""
    if not recipients:
        raise ValueError("At least one recipient is required")
    if len(set(recipients)) != len(recipients):
        raise ValueError("Recipient names must be unique")

    salt_hex = hashlib.sha256(
        f"{document_id}:{seed or 'vivant-canary-default'}".encode("utf-8")
    ).hexdigest()[:16]

    active_pairs = _find_active_pairs(master_text)
    num_bits = len(active_pairs)

    # 配布先同士の表記揺れパターン衝突を可能な限り防ぐ
    used_patterns: set[tuple[int, ...]] = set()
    copies: dict[str, str] = {}
    recipient_records: list[dict[str, Any]] = []

    for idx, name in enumerate(recipients, start=1):
        bits = _recipient_bit_pattern(idx, num_bits, salt_hex)
        # 衝突した場合は別シードで再探索（2^num_bits >= len(recipients) の範囲で一意保証）
        if num_bits > 0 and len(used_patterns) < (1 << min(num_bits, 20)):
            attempt = 0
            while tuple(bits) in used_patterns and attempt < 64:
                attempt += 1
                bits = _recipient_bit_pattern(idx + attempt * 1009, num_bits, salt_hex)
            used_patterns.add(tuple(bits))

        variant_text = _apply_orthography(master_text, active_pairs, bits)
        zwc_token = encode_zwc_tag(idx, salt_hex)
        watermarked = _inject_zwc_redundantly(variant_text, zwc_token)

        copies[name] = watermarked
        chosen_words = [opt1 if b == 1 else opt0 for (opt0, opt1, _), b in zip(active_pairs, bits)]
        recipient_records.append(
            {
                "index": idx,
                "name": name,
                "bits": bits,
                "chosen_words": chosen_words,
            }
        )

    registry: dict[str, Any] = {
        "version": 1,
        "document_id": document_id,
        "salt_hex": salt_hex,
        "active_pairs": [[opt0, opt1, is_slot] for opt0, opt1, is_slot in active_pairs],
        "recipients": recipient_records,
    }
    return copies, registry


def identify_leaker(leaked_text: str, registry: dict[str, Any]) -> CanaryDetectionResult:
    """漏洩テキストからゼロ幅透かし(Layer 1)と表記揺れ(Layer 2)の双方で流出元を特定する."""
    salt_hex = str(registry["salt_hex"])
    recipients = registry["recipients"]
    index_to_name = {int(r["index"]): str(r["name"]) for r in recipients}

    # --- Layer 1: ゼロ幅文字チェック ---
    zwc_hits = decode_zwc_tags(leaked_text, salt_hex)
    detected_by_zwc: Optional[str] = None
    if zwc_hits:
        # 多数決で最頻出インデックスを採用
        top_idx = max(set(zwc_hits), key=zwc_hits.count)
        detected_by_zwc = index_to_name.get(top_idx)

    # --- Layer 2: 表記揺れ・類義語フィンガープリント照合 ---
    clean_leaked = strip_zero_width(leaked_text)
    active_pairs = registry.get("active_pairs", [])

    observed: list[Optional[int]] = []
    matched_variants: list[str] = []
    for opt0, opt1, _is_slot in active_pairs:
        has0 = opt0 in clean_leaked
        has1 = opt1 in clean_leaked
        if has1 and not has0:
            observed.append(1)
            matched_variants.append(opt1)
        elif has0 and not has1:
            observed.append(0)
            matched_variants.append(opt0)
        else:
            observed.append(None)

    scores: dict[str, float] = {}
    observable_count = sum(1 for v in observed if v is not None)
    for rec in recipients:
        name = str(rec["name"])
        rec_bits = rec["bits"]
        if observable_count == 0 or not rec_bits:
            scores[name] = 0.0
            continue
        matches = sum(
            1 for obs, bit in zip(observed, rec_bits) if obs is not None and obs == bit
        )
        scores[name] = round(matches / observable_count, 4)

    detected_by_ortho: Optional[str] = None
    ortho_confidence = 0.0
    if scores and observable_count > 0:
        ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
        best_name, best_score = ranked[0]
        second_score = ranked[1][1] if len(ranked) > 1 else 0.0
        if best_score >= 0.75 and best_score > second_score:
            detected_by_ortho = best_name
            ortho_confidence = best_score

    # 総合判定
    if detected_by_zwc and detected_by_ortho == detected_by_zwc:
        return CanaryDetectionResult(
            suspected_recipient=detected_by_zwc,
            confidence=1.0,
            detected_by_zwc=detected_by_zwc,
            detected_by_orthography=detected_by_ortho,
            zwc_intact=True,
            orthography_scores=scores,
            matched_variants=matched_variants,
            details="Layer 1 (ゼロ幅透かし) と Layer 2 (表記揺れ) の双方が完全一致",
        )
    if detected_by_zwc:
        return CanaryDetectionResult(
            suspected_recipient=detected_by_zwc,
            confidence=0.98,
            detected_by_zwc=detected_by_zwc,
            detected_by_orthography=detected_by_ortho,
            zwc_intact=True,
            orthography_scores=scores,
            matched_variants=matched_variants,
            details="Layer 1 (ゼロ幅透かし) により流出元を直接特定",
        )
    if detected_by_ortho:
        return CanaryDetectionResult(
            suspected_recipient=detected_by_ortho,
            confidence=ortho_confidence,
            detected_by_zwc=None,
            detected_by_orthography=detected_by_ortho,
            zwc_intact=False,
            orthography_scores=scores,
            matched_variants=matched_variants,
            details="ゼロ幅文字は除去されていたが、Layer 2 (日本語表記揺れ) により流出元を特定",
        )

    return CanaryDetectionResult(
        suspected_recipient=None,
        confidence=0.0,
        detected_by_zwc=None,
        detected_by_orthography=None,
        zwc_intact=False,
        orthography_scores=scores,
        matched_variants=matched_variants,
        details="漏洩元を一意に特定できませんでした（テキスト量が不足または改変が大きい）",
    )


def save_registry(registry: dict[str, Any], path: Union[str, Path]) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(registry, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def load_registry(path: Union[str, Path]) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
