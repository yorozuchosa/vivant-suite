"""実機収録用デモ環境ワン発セットアップスクリプト (`demo_setup.py`).

動画収録時にそのまま使える全アセットを1回の実行で指定フォルダへ生成する:
- デスクトップ収録用 `mission_balka.vivant`（本物PW / 非常用始末書PW / USB鍵結合）
- 自爆実演用コピー `mission_balka_destruct_test.vivant`（同一サイズ・同一構造）
- 仮想USB鍵 `virtual_usb/.vivant_key` (`[SHRINE_DROP_KEY]`)
- おまんじゅう擬態セット（`assets/manju_real.{jpg,png}` があれば実写を自動採用）
- お赤飯買い物メモ鍵 (`sekihan_shopping_memo.txt`) & 3-of-6 分散メモ (`shamir_3of6/`)
- カナリア・トラップ（架空社員名・ゼロ幅除去済み流出テキスト＋レジストリ）
- 収録チートシート (`RECORDING_CHEATSHEET.txt`)

使い方:
  python demo_setup.py --out-dir recording_demo
"""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path
from typing import Optional

from PIL import Image, ImageFilter

from vivant.canary import generate_canary_copies, identify_leaker, save_registry, strip_zero_width
from vivant.container import create_vivant, inspect_vivant
from vivant.crypto_core import ARGON2_STANDARD
from vivant.memokey import SHOPPING_VOCABULARY, encode_to_memo
from vivant.shamir import split_secret
from vivant.stego import (
    create_manju_cover_png,
    embed_lsb_png,
    embed_polyglot_png,
    extract_lsb_plane,
    visualize_lsb_diff,
)
from vivant.usb_guard import auto_load_usb_key, create_usb_keyfile

ROOT = Path(__file__).resolve().parent

# 架空の商社社員名（ドラマ実名・ネタバレを完全回避。後からここだけ差し替え可能）
CANARY_DEMO_MEMBERS: tuple[str, ...] = (
    "総務・鈴木",
    "営業1課・田中",
    "経理・佐藤",
    "広報・高橋",
    "人事・伊藤",
)
CANARY_LEAKER_TARGET = "総務・鈴木"


def find_real_manju_photo(assets_dir: Path) -> Optional[Path]:
    """`assets/manju_real.{jpg,jpeg,png}` が配置されていればそのパスを返す."""
    for name in ("manju_real.jpg", "manju_real.jpeg", "manju_real.png"):
        cand = assets_dir / name
        if cand.exists() and cand.is_file():
            return cand
    return None


def prepare_manju_base_png(dest_png: Path, assets_dir: Optional[Path] = None) -> tuple[Path, bool]:
    """実写おまんじゅう写真があれば lossless PNG として変換配置し、無ければフォールバック描画する."""
    a_dir = assets_dir or (ROOT / "assets")
    real_photo = find_real_manju_photo(a_dir)
    dest_png.parent.mkdir(parents=True, exist_ok=True)
    if real_photo is not None:
        with Image.open(real_photo) as im:
            rgb = im.convert("RGB")
            # 大きすぎる実写は動画表示とLSB計算が快適な最大 1280px 以内に等倍縮小
            if max(rgb.size) > 1280:
                rgb.thumbnail((1280, 1280), Image.Resampling.LANCZOS)
            rgb.save(dest_png, format="PNG")
        return dest_png, True
    create_manju_cover_png(dest_png, width=640, height=480)
    return dest_png, False


def enhance_diff_image_3x3(diff_path: Path) -> None:
    """スマホ縮小表示でも視認できるよう、差分画素を 3x3 膨張(dilation)＋鮮烈クリムゾン #FF1E38 化する."""
    with Image.open(diff_path) as im:
        rgb = im.convert("RGB")
        # まず1チャネルマスク（差分あり=255, なし=0）を作って3x3最大値フィルタで膨張
        w, h = rgb.size
        src = rgb.tobytes()
        mask_bytes = bytearray(w * h)
        for px in range(w * h):
            base = px * 3
            if src[base] or src[base + 1] or src[base + 2]:
                mask_bytes[px] = 255
        mask_img = Image.frombytes("L", (w, h), bytes(mask_bytes))
        dilated = mask_img.filter(ImageFilter.MaxFilter(3))
        d_bytes = dilated.tobytes()

    out = bytearray(w * h * 3)
    for px, val in enumerate(d_bytes):
        base = px * 3
        if val > 0:
            out[base] = 255
            out[base + 1] = 30
            out[base + 2] = 56
        else:
            out[base] = 5
            out[base + 1] = 5
            out[base + 2] = 5
    Image.frombytes("RGB", (w, h), bytes(out)).save(diff_path, format="PNG")


def prepare_recording_workspace(out_dir: Path) -> dict[str, str]:
    out = out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)

    # 1. USB鍵 (SHRINE_DROP_KEY)
    usb_dir = out / "virtual_usb"
    usb_dir.mkdir(parents=True, exist_ok=True)
    usb_info = create_usb_keyfile(usb_dir, label="SHRINE_DROP_KEY", overwrite=True)
    usb_buf, _ = auto_load_usb_key(usb_info.path)

    # 2. デスクトップ収録用 .vivant ＋ 自爆実演用コピー（完全同一バイナリ）
    secret_text = (
        "【極秘任務指令書 // ACCESS GRANTED // F-MODE】\n"
        "作戦コード   : OP-BALKA-2026\n"
        "暗号通信時刻 : 02:30 JST\n"
        "合流地点     : ウランバートル旧駅舎 東口\n"
        "物理鍵       : [SHRINE_DROP_KEY] (100-yen Shop USB 16GB)\n"
        "注意         : 展開と同時に原本を焼却。USB抜去でRAM即ゼロ化。"
    )
    decoy_text = (
        "【至急】GFL社_誤送金のお詫びと始末書_最終版.txt\n"
        "宛先：丸菱商事 エネルギー事業部 部長殿\n\n"
        "この度はGFL社への送金手続きにおいて桁を1つ誤り、\n"
        "1,000万ドルではなく1億ドルを送金してしまいました。\n"
        "深くお詫び申し上げます。"
    )
    mission_file = out / "mission_balka.vivant"
    create_vivant(
        mission_file,
        secret_text,
        password="beppan-real-pass",
        filename="mission_balka.txt",
        metadata={"classification": "ACCESS GRANTED // F-MODE"},
        usb_key=usb_buf,
        decoy_data=decoy_text,
        decoy_password="shimatsusho-pass",
        decoy_filename="GFL社_誤送金のお詫びと始末書_最終版.txt",
        duress_wipes_real=True,
        burn_after_read=True,
        silent_destruct=True,
        max_attempts=3,
        kdf_params=ARGON2_STANDARD,
    )
    usb_buf.wipe()

    destruct_copy = out / "mission_balka_destruct_test.vivant"
    shutil.copy2(mission_file, destruct_copy)
    f_info = inspect_vivant(mission_file)

    # 3. おまんじゅう擬態セット（実写優先）
    manju_png, used_real = prepare_manju_base_png(out / "manju.png")
    blob_bytes = mission_file.read_bytes()
    poly_png = embed_polyglot_png(manju_png, blob_bytes, out / "manju_polyglot.png")
    lsb_png = embed_lsb_png(
        manju_png,
        blob_bytes[:512],  # 確実に収まるステルスサイズ
        out / "manju_lsb.png",
        bits_per_channel=1,
        stego_key="beppan-manju-2026",
        scatter=True,
    )
    diff_png = out / "manju_lsb_diff_x255.png"
    visualize_lsb_diff(manju_png, lsb_png, diff_png, amplify=255)
    enhance_diff_image_3x3(diff_png)
    extract_lsb_plane(lsb_png, out / "manju_lsb_plane.png")

    # 4. お赤飯買い物メモ鍵（128-bit デモ鍵）＆ 3-of-6 シャミア分散メモ
    w2i = {w: i for i, w in enumerate(SHOPPING_VOCABULARY)}
    sekihan_key = bytes(
        [
            w2i["もち米"], w2i["小豆"], w2i["ごま塩"], w2i["まんじゅう"],
            w2i["羊肉"], w2i["チーズ"], w2i["牛乳"], w2i["たまご"],
            w2i["長ねぎ"], w2i["しょうゆ"], w2i["緑茶"], w2i["木綿豆腐"],
            w2i["にんじん"], w2i["じゃがいも"], w2i["たまねぎ"], w2i["カレールウ"],
        ]
    )
    memo_text = encode_to_memo(sekihan_key, title="【今夜の買い物メモ】", natural_notes=False)
    memo_file = out / "sekihan_shopping_memo.txt"
    memo_file.write_text(memo_text + "\n", encoding="utf-8")

    shamir_dir = out / "shamir_3of6"
    shamir_dir.mkdir(exist_ok=True)
    for share in split_secret(sekihan_key, threshold=3, total_shares=6):
        s_memo = encode_to_memo(share.to_bytes(), title=f"【買い物メモ #{share.index}】", natural_notes=False)
        (shamir_dir / f"member_{share.index}_memo.txt").write_text(s_memo + "\n", encoding="utf-8")

    # 5. カナリア・トラップ（架空社員名・3行目に「下さい」）
    canary_master = (
        "【社内極秘通達】本日の機密作戦について至急確認をお願いします。\n"
        "対象エリアにおける手順はすべて予定通り行うこととします。\n"
        "作業完了次第、直ちに報告および連絡をください。"
    )
    copies, registry = None, None
    for s_idx in range(300):
        cand_copies, cand_reg = generate_canary_copies(
            canary_master,
            list(CANARY_DEMO_MEMBERS),
            document_id="OP-MONITOR",
            seed=f"corp-monitor-{s_idx}",
        )
        stripped = strip_zero_width(cand_copies[CANARY_LEAKER_TARGET])
        det = identify_leaker(stripped, cand_reg)
        if "下さい" in stripped and det.suspected_recipient == CANARY_LEAKER_TARGET and det.confidence == 1.0:
            copies, registry = cand_copies, cand_reg
            break
    assert copies is not None and registry is not None

    canary_dir = out / "canary_trap"
    canary_dir.mkdir(exist_ok=True)
    for member, txt in copies.items():
        (canary_dir / f"dist_{member}.txt").write_text(txt, encoding="utf-8")
    save_registry(registry, canary_dir / "canary_registry.json")
    leaked_file = canary_dir / "leaked_monitor_stripped.txt"
    leaked_file.write_text(strip_zero_width(copies[CANARY_LEAKER_TARGET]), encoding="utf-8")

    # 6. 収録チートシート
    cheat = (
        "=== .VIVANT 実機収録チートシート ===\n"
        f"・メインコンテナ : {mission_file.name} ({f_info['size_bytes']} B / Entropy {f_info['shannon_entropy']:.4f})\n"
        f"・自爆実演用     : {destruct_copy.name}\n"
        f"・USB鍵          : virtual_usb/.vivant_key (Label: {usb_info.label}, FP: {usb_info.fingerprint})\n"
        "・本物PW         : beppan-real-pass\n"
        "・非常用(始末書) : shimatsusho-pass\n"
        f"・おまんじゅう   : {'実写写真使用' if used_real else 'フォールバック画像使用 (assets/manju_real.jpg を置くと自動切替)'}\n"
        f"・モニター対象   : {CANARY_LEAKER_TARGET} (leaked_monitor_stripped.txt)\n"
    )
    (out / "RECORDING_CHEATSHEET.txt").write_text(cheat, encoding="utf-8")

    return {
        "out_dir": str(out),
        "mission_file": str(mission_file),
        "destruct_copy": str(destruct_copy),
        "usb_key": str(usb_info.path),
        "manju_used_real_photo": str(used_real),
        "canary_leaker": CANARY_LEAKER_TARGET,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="実機収録用 .vivant デモ環境一式を生成")
    parser.add_argument("--out-dir", default="recording_demo", help="出力フォルダ (デフォルト: recording_demo)")
    args = parser.parse_args()
    res = prepare_recording_workspace(Path(args.out_dir))
    print("[OK] Recording demo workspace prepared:")
    for k, v in res.items():
        print(f"  {k:<22}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
