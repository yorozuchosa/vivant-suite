"""バイト列 ⇔ 日本語「買い物メモ」可逆変換モジュール（256語辞書＋チェックサム付き）.

256語の完全一意な日常スーパー買い物アイテム辞書を用いて、
暗号鍵やシャミア秘密分散シェアなどの任意バイト列を「ごく普通の買い物メモ」に可逆変換する。
- 1バイト (0x00..0xFF) = 1品目（完全全単射・情報損失ゼロ）
- 末尾に2バイト（16bit）のSHA-256チェックサムを付加し、誤記・抜落・入替を確実に検知。
- 見た目を自然にする数量・箇条書き・ヘッダ行は復号時に自動正規化される。
"""

from __future__ import annotations

import hashlib
import re
from typing import Iterable

_CHECKSUM_DOMAIN = b"vivant-memokey-v1"
_CHECKSUM_LEN = 2


class MemoKeyError(Exception):
    """買い物メモ鍵変換の基底例外."""


class MemoKeyChecksumError(MemoKeyError):
    """買い物メモのチェックサム検証失敗（品目の誤記・抜け・順序入替等）."""


# 正確に256語の重複なし・自然な日本のスーパー買い物リスト辞書（16カテゴリ × 16品目 = 256）
SHOPPING_VOCABULARY: tuple[str, ...] = (
    # 0x00 - 0x0F: 野菜1
    "たまねぎ", "じゃがいも", "にんじん", "キャベツ",
    "レタス", "トマト", "きゅうり", "なす",
    "ピーマン", "ほうれん草", "小松菜", "もやし",
    "大根", "白菜", "長ねぎ", "ブロッコリー",
    # 0x10 - 0x1F: 野菜2・きのこ
    "かぼちゃ", "さつまいも", "ごぼう", "れんこん",
    "ニラ", "チンゲン菜", "アスパラ", "オクラ",
    "みょうが", "しょうが", "にんにく", "大葉",
    "しめじ", "えのき", "まいたけ", "しいたけ",
    # 0x20 - 0x2F: 果物
    "りんご", "バナナ", "みかん", "いちご",
    "ぶどう", "キウイ", "オレンジ", "グレープフルーツ",
    "レモン", "梨", "桃", "パイナップル",
    "メロン", "スイカ", "ブルーベリー", "アボカド",
    # 0x30 - 0x3F: 精肉・加工肉
    "鶏もも肉", "鶏むね肉", "ささみ", "手羽元",
    "豚ロース", "豚バラ肉", "豚こま切れ", "合いびき肉",
    "牛切り落とし", "牛ステーキ肉", "ベーコン", "ロースハム",
    "ウインナー", "ソーセージ", "羊肉", "生ハム",
    # 0x40 - 0x4F: 鮮魚・海産物
    "塩鮭", "さば切り身", "あじ干物", "さんま",
    "ぶり切り身", "たら切り身", "まぐろ刺身", "サーモン刺身",
    "むきえび", "いか", "たこ", "あさり",
    "しらす干し", "ちくわ", "かまぼこ", "かにかま",
    # 0x50 - 0x5F: 卵・乳製品・大豆製品
    "たまご", "牛乳", "チーズ", "豆乳",
    "ヨーグルト", "飲むヨーグルト", "バター", "ごま塩",
    "スライスチーズ", "ピザ用チーズ", "クリームチーズ", "生クリーム",
    "木綿豆腐", "絹ごし豆腐", "油揚げ", "納豆",
    # 0x60 - 0x6F: 主食・パン・麺類
    "お米", "もち米", "食パン", "ロールパン",
    "フランスパン", "クロワッサン", "ベーグル", "うどん",
    "そば", "焼きそば麺", "ラーメン", "そうめん",
    "スパゲッティ", "マカロニ", "お好み焼き粉", "ホットケーキミックス",
    # 0x70 - 0x7F: 調味料1
    "しょうゆ", "みそ", "料理酒", "みりん",
    "穀物酢", "砂糖", "食塩", "こしょう",
    "サラダ油", "ごま油", "オリーブオイル", "マヨネーズ",
    "ケチャップ", "中濃ソース", "とんかつソース", "オイスターソース",
    # 0x80 - 0x8F: 調味料2・だし・スパイス
    "めんつゆ", "ポン酢", "白だし", "焼肉のたれ",
    "ドレッシング", "鶏がらスープ", "コンソメ", "ほんだし",
    "カレールウ", "シチュールウ", "ハヤシルウ", "わさび",
    "からし", "七味唐辛子", "一味唐辛子", "ラー油",
    # 0x90 - 0x9F: 乾物・缶詰・レトルト
    "焼き海苔", "味付け海苔", "わかめ", "ひじき",
    "切り干し大根", "かつお節", "いりごま", "パン粉",
    "薄力粉", "片栗粉", "ツナ缶", "さば缶",
    "コーン缶", "トマト缶", "レトルトカレー", "カップ麺",
    # 0xA0 - 0xAF: 冷凍食品・惣菜
    "冷凍餃子", "冷凍チャーハン", "冷凍うどん", "冷凍ブロッコリー",
    "冷凍枝豆", "冷凍唐揚げ", "冷凍コロッケ", "冷凍たこ焼き",
    "冷凍焼売", "冷凍ピザ", "ポテトサラダ", "きんぴらごぼう",
    "ひじき煮", "メンチカツ", "アジフライ", "だし巻き卵",
    # 0xB0 - 0xBF: 飲料
    "ミネラルウォーター", "炭酸水", "緑茶", "麦茶",
    "烏龍茶", "ほうじ茶", "紅茶", "コーヒー豆",
    "インスタントコーヒー", "ココア", "オレンジジュース", "りんごジュース",
    "野菜ジュース", "スポーツドリンク", "缶ビール", "チューハイ",
    # 0xC0 - 0xCF: お菓子・デザート
    "ポテトチップス", "チョコレート", "クッキー", "ビスケット",
    "おせんべい", "おかき", "グミ", "キャンディ",
    "キャラメル", "ナッツ", "アーモンド", "カステラ",
    "プリン", "ゼリー", "シュークリーム", "アイスクリーム",
    # 0xD0 - 0xDF: 朝食用・ジャム・和菓子・漬物
    "いちごジャム", "小豆", "はちみつ", "メープルシロップ",
    "シリアル", "グラノーラ", "オートミール", "ふりかけ",
    "お茶漬けの素", "梅干し", "たくあん", "キムチ",
    "らっきょう", "福神漬け", "紅しょうが", "まんじゅう",
    # 0xE0 - 0xEF: 日用品・キッチン消耗品
    "ティッシュ", "トイレットペーパー", "キッチンペーパー", "ウェットティッシュ",
    "食品用ラップ", "アルミホイル", "クッキングシート", "フリーザーバッグ",
    "ゴミ袋", "水切りネット", "食器用洗剤", "スポンジ",
    "漂白剤", "洗濯洗剤", "柔軟剤", "ハンドソープ",
    # 0xF0 - 0xFF: バス・衛生・生活雑貨
    "シャンプー", "リンス", "ボディソープ", "洗顔フォーム",
    "歯ブラシ", "歯磨き粉", "綿棒", "絆創膏",
    "マスク", "消臭スプレー", "乾電池", "電球",
    "付箋", "ボールペン", "輪ゴム", "ガムテープ",
)

assert len(SHOPPING_VOCABULARY) == 256, f"Expected 256 items, got {len(SHOPPING_VOCABULARY)}"
assert len(set(SHOPPING_VOCABULARY)) == 256, "SHOPPING_VOCABULARY contains duplicates"

_WORD_TO_BYTE: dict[str, int] = {word: idx for idx, word in enumerate(SHOPPING_VOCABULARY)}

# 品目に完全に整合する自然な固定単位マップ（natural_notes=True 指定時のみ使用。未定義品目は単位なし）
_NATURAL_UNITS: dict[str, str] = {
    "たまねぎ": "（2個）",
    "じゃがいも": "（3個）",
    "にんじん": "（1本）",
    "キャベツ": "（1玉）",
    "レタス": "（1玉）",
    "トマト": "（2個）",
    "きゅうり": "（3本）",
    "なす": "（3本）",
    "ピーマン": "（1袋）",
    "ほうれん草": "（1束）",
    "小松菜": "（1束）",
    "もやし": "（1袋）",
    "大根": "（1本）",
    "白菜": "（1/4カット）",
    "長ねぎ": "（1本）",
    "ブロッコリー": "（1株）",
    "もち米": "（1袋）",
    "お米": "（5kg）",
    "小豆": "（1袋）",
    "ごま塩": "（1瓶）",
    "まんじゅう": "（1箱）",
    "羊肉": "（1パック）",
    "チーズ": "（1パック）",
    "牛乳": "（1本）",
    "たまご": "（1パック）",
    "木綿豆腐": "（1丁）",
    "絹ごし豆腐": "（1丁）",
    "しょうゆ": "（1本）",
    "みそ": "（1パック）",
    "食塩": "（1袋）",
    "緑茶": "（1本）",
    "カレールウ": "（1箱）",
    "まぐろ刺身": "（1パック）",
    "サーモン刺身": "（1パック）",
    "鶏もも肉": "（1パック）",
    "豚こま切れ": "（1パック）",
    "牛切り落とし": "（1パック）",
}

_BULLET_RE = re.compile(r"^[\s・･\-*□■☐☑✓✔○●①-⑳0-9.)）]+")


def _compute_checksum(data: bytes) -> bytes:
    return hashlib.sha256(_CHECKSUM_DOMAIN + data).digest()[:_CHECKSUM_LEN]


def encode_to_memo(
    data: bytes,
    *,
    title: str = "【今週の買い物メモ】",
    natural_notes: bool = False,
    bullet: str = "・",
) -> str:
    """任意のバイト列を日本語の買い物メモ文字列へ可逆変換する（2バイトチェックサム付き）.

    デフォルト (`natural_notes=False`) は品目名のみの自然な箇条書きを出力する。
    `natural_notes=True` を明示した場合は品目ごとに整合した固定単位のみを付与する。
    """
    if not data:
        raise MemoKeyError("Cannot encode empty bytes into a shopping memo")

    payload = data + _compute_checksum(data)
    lines: list[str] = []
    if title:
        lines.append(title)

    for b in payload:
        item = SHOPPING_VOCABULARY[b]
        suffix = _NATURAL_UNITS.get(item, "") if natural_notes else ""
        lines.append(f"{bullet}{item}{suffix}")

    return "\n".join(lines)


def _extract_item_from_line(line: str) -> str | None:
    s = line.strip()
    if not s:
        return None
    # 見出し行（【...】や # ...）はスキップ
    if (s.startswith("【") and s.endswith("】")) or s.startswith("#") or s.startswith("//"):
        return None
    # 先頭の箇条書き記号や番号を除去
    cleaned = _BULLET_RE.sub("", s).strip()
    if not cleaned:
        return None
    # 括弧注記やスペース以降の数量を除去
    cleaned = re.split(r"[\s　(（\[【,、:：]", cleaned, maxsplit=1)[0].strip()
    return cleaned or None


def decode_from_memo(memo_text: str) -> bytes:
    """買い物メモ文字列を元のバイト列に復号し、チェックサムを検証する."""
    decoded = bytearray()
    unknown_items: list[str] = []

    for raw_line in memo_text.splitlines():
        token = _extract_item_from_line(raw_line)
        if token is None:
            continue
        if token in _WORD_TO_BYTE:
            decoded.append(_WORD_TO_BYTE[token])
        else:
            unknown_items.append(token)

    if unknown_items:
        raise MemoKeyError(f"辞書外の品目が含まれています: {', '.join(unknown_items[:5])}")

    if len(decoded) <= _CHECKSUM_LEN:
        raise MemoKeyError("買い物メモが短すぎるため鍵を復元できません")

    data = bytes(decoded[:-_CHECKSUM_LEN])
    stored_checksum = bytes(decoded[-_CHECKSUM_LEN:])
    expected_checksum = _compute_checksum(data)

    if stored_checksum != expected_checksum:
        raise MemoKeyChecksumError(
            "チェックサム不一致: 品目の書き間違い・抜け落ち・順番の入れ替えが検知されました"
        )

    return data


def format_vocabulary_sample(limit: int = 16) -> list[tuple[str, str]]:
    """動画解説・デバッグ用に先頭 limit 件のバイト⇔品目マッピングを返す."""
    return [(f"0x{i:02X}", SHOPPING_VOCABULARY[i]) for i in range(min(limit, len(SHOPPING_VOCABULARY)))]


def iter_vocabulary() -> Iterable[tuple[int, str]]:
    return enumerate(SHOPPING_VOCABULARY)
