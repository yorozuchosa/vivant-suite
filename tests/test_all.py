"""vivant-suite 全7機能の自動テストスイート.

検証項目:
1. 暗号コア (AES-256-GCM / Argon2id / HKDF-SHA256 / 安全ゼロクリア / 改ざん検知)
2. Core Stealth Blob & `.vivant` コンテナ (高エントロピー・ゼロマジック・改ざん検知・
   サイレント自爆後の数学的復元不可検証・ダミー強要パスワード・期限切れ・Burn-After-Read)
3. 画像擬態 (PNGポリグロット生成/抽出・LSBステガノグラフィ1bit/2bit・改変検知・差分可視化)
4. GF(2^8) シャミア秘密分散法 (任意しきい値 (2,3)/(3,5)/(5,8)・k-1個不足エラー・改ざんチェック)
5. 日本語「買い物メモ」鍵変換 (全256バイト完全可逆・チェックサム誤記/順番入替検知・Shamir連携)
6. カナリア・トラップ (Layer 1 ゼロ幅透かし特定 & ゼロ幅除去後の Layer 2 表記揺れ特定)
7. USB デッドマンズスイッチ (鍵生成・結合必須検証・ファイル削除=抜去時の即時コールバック発火)
8. アイコン生成 (`.ico` / `.png`) および統合 CLI (`demo` / `inspect` / `os status`)
"""

from __future__ import annotations

import itertools
import sys
import threading
import time
from pathlib import Path

import pytest
from PIL import Image

from vivant.canary import (
    generate_canary_copies,
    identify_leaker,
    strip_zero_width,
)
from vivant.cli import main as cli_main
from vivant.container import (
    AuthenticationFailedError,
    ContainerExpiredError,
    ContainerTamperedError,
    create_vivant,
    inspect_vivant,
    open_stealth_blob,
    open_vivant,
    seal_stealth_blob,
)
from vivant.crypto_core import (
    ARGON2_FAST_TEST,
    CryptoAuthError,
    SecretBuffer,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    derive_master_key,
    secure_random,
    secure_zero,
    shannon_entropy,
)
from vivant.memokey import (
    SHOPPING_VOCABULARY,
    MemoKeyChecksumError,
    MemoKeyError,
    decode_from_memo,
    encode_to_memo,
)
from vivant.shamir import (
    ShamirError,
    ShamirShare,
    combine_shares,
    gf_div,
    gf_inv,
    gf_mul,
    split_secret,
)
from vivant.stego import (
    StegoError,
    create_sample_cover_png,
    embed_lsb_png,
    embed_polyglot_png,
    extract_lsb_plane,
    extract_lsb_png,
    extract_polyglot_png,
    inspect_polyglot_png,
    visualize_lsb_diff,
)
from vivant.usb_guard import (
    UsbDeadMansSwitch,
    UsbGuardError,
    create_usb_keyfile,
    find_usb_keyfiles,
    load_usb_keyfile,
)


# =============================================================================
# 1. 暗号コア & 安全ゼロクリア
# =============================================================================


def test_crypto_core_aes_gcm_argon2id_and_tamper_detection():
    salt = secure_random(16)
    plaintext = b"BEPPAN-TOP-SECRET-PAYLOAD-2026"
    aad = b"context-aad-v1"

    with derive_master_key("correct-horse-battery", salt, params=ARGON2_FAST_TEST) as key:
        nonce, ct = aes_gcm_encrypt(key, plaintext, aad=aad)
        with aes_gcm_decrypt(key, nonce, ct, aad=aad) as recovered:
            assert bytes(recovered.data) == plaintext

        # 1ビット改ざん検知（暗号文）
        tampered_ct = bytearray(ct)
        tampered_ct[len(tampered_ct) // 2] ^= 0x01
        with pytest.raises(CryptoAuthError):
            aes_gcm_decrypt(key, nonce, bytes(tampered_ct), aad=aad)

        # AAD 改ざん検知
        with pytest.raises(CryptoAuthError):
            aes_gcm_decrypt(key, nonce, ct, aad=b"tampered-aad")

        # 誤パスワードでの復号拒否
        with derive_master_key("wrong-password", salt, params=ARGON2_FAST_TEST) as wrong_key:
            with pytest.raises(CryptoAuthError):
                aes_gcm_decrypt(wrong_key, nonce, ct, aad=aad)


def test_secure_zero_and_secret_buffer():
    buf = bytearray(b"SUPER_SENSITIVE_KEY_MATERIAL_32B")
    secure_zero(buf)
    assert all(b == 0 for b in buf)

    with SecretBuffer(b"EPHEMERAL_SECRET") as sec:
        raw_ref = sec.data
        assert bytes(raw_ref) == b"EPHEMERAL_SECRET"
    assert sec.is_wiped is True
    assert all(b == 0 for b in raw_ref)
    with pytest.raises(RuntimeError):
        _ = sec.data


# =============================================================================
# 2. Core Stealth Blob & `.vivant` コンテナ（改ざん検知・サイレント自爆）
# =============================================================================


def test_stealth_blob_high_entropy_and_zero_magic():
    # 非反復の十分なサイズ（4KB）でシャノンエントロピーが均一乱数水準 (≈7.95+) になることを検証
    secret_payload = b"BEPPAN-HEADER:" + secure_random(4096)
    blob = seal_stealth_blob(secret_payload, "pw-stealth", filename="order.bin", kdf_params=ARGON2_FAST_TEST)

    # 平文マジックや平文キーワードが一切現れないこと
    assert b"VVNT" not in blob
    assert b"VIVANT" not in blob
    assert b"BEPPAN-HEADER" not in blob
    assert shannon_entropy(blob) > 7.90

    dec = open_stealth_blob(blob, "pw-stealth", kdf_params=ARGON2_FAST_TEST)
    assert dec.data == secret_payload
    assert dec.filename == "order.bin"
    assert dec.payload_type == "binary"

    # 日本語テキストのラウンドトリップ確認
    text_blob = seal_stealth_blob("極秘指令: ウランバートル合流", "pw-text", filename="order.txt", kdf_params=ARGON2_FAST_TEST)
    assert "極秘".encode("utf-8") not in text_blob
    dec_text = open_stealth_blob(text_blob, "pw-text", kdf_params=ARGON2_FAST_TEST)
    assert dec_text.as_text() == "極秘指令: ウランバートル合流"
    assert dec_text.payload_type == "text"

    # 1バイト改ざんを確実に拒否
    mutated = bytearray(blob)
    mutated[-1] ^= 0x80
    with pytest.raises(CryptoAuthError):
        open_stealth_blob(bytes(mutated), "pw-stealth", kdf_params=ARGON2_FAST_TEST)


def test_vivant_container_tamper_detection(tmp_path: Path):
    target = tmp_path / "tamper.vivant"
    create_vivant(
        target,
        "機密計画書: 絶対改ざん不可",
        password="real-password",
        max_attempts=3,
        kdf_params=ARGON2_FAST_TEST,
    )

    # 1) エンベロープ領域を改ざん -> ContainerTamperedError
    orig_bytes = target.read_bytes()
    bad_env = bytearray(orig_bytes)
    bad_env[5] ^= 0xFF
    env_file = tmp_path / "bad_env.vivant"
    env_file.write_bytes(bytes(bad_env))
    with pytest.raises(ContainerTamperedError):
        open_vivant(env_file, "real-password", kdf_params=ARGON2_FAST_TEST)

    # 2) 暗号ペイロード領域を1ビット改ざん -> GCM認証失敗
    bad_body = bytearray(orig_bytes)
    bad_body[50] ^= 0x01
    body_file = tmp_path / "bad_body.vivant"
    body_file.write_bytes(bytes(bad_body))
    with pytest.raises(AuthenticationFailedError):
        open_vivant(body_file, "real-password", kdf_params=ARGON2_FAST_TEST)


def test_vivant_silent_self_destruct_irrecoverable(tmp_path: Path):
    """誤パスワード3回でサイレント自爆し、その後正しいパスワードでも完全復元不能であることを検証."""
    target = tmp_path / "destruct.vivant"
    # 大きめのデータでエントロピー計測を安定させる
    secret = ("機密指令: バルカ国境通過ルート情報\n" * 120)
    create_vivant(
        target,
        secret,
        password="true-secret-pw",
        silent_destruct=True,
        max_attempts=3,
        kdf_params=ARGON2_FAST_TEST,
    )
    before_bytes = target.read_bytes()
    before_report = inspect_vivant(target)
    assert before_report["detected_signatures"] == []
    assert before_report["shannon_entropy"] > 7.7

    # 1回目・2回目の誤試行ではまだ破壊されない
    for remaining in (2, 1):
        with pytest.raises(AuthenticationFailedError) as exc_info:
            open_vivant(target, "wrong-pw", kdf_params=ARGON2_FAST_TEST)
        assert exc_info.value.destroyed is False
        assert exc_info.value.attempts_remaining == remaining

    # 3回目の誤試行でサイレント自爆発動！
    with pytest.raises(AuthenticationFailedError) as exc_info:
        open_vivant(target, "wrong-pw", kdf_params=ARGON2_FAST_TEST)
    assert exc_info.value.destroyed is True
    assert exc_info.value.attempts_remaining == 0

    after_bytes = target.read_bytes()
    after_report = inspect_vivant(target)
    # サイレント性: ファイルサイズ同一・高エントロピー維持・中身は完全に別物の乱数に置換
    assert len(after_bytes) == len(before_bytes)
    assert after_bytes != before_bytes
    assert after_report["shannon_entropy"] > 7.7
    assert after_report["detected_signatures"] == []

    # 自爆後は「正しいパスワード」を入れても二度と復元できないこと！
    with pytest.raises(AuthenticationFailedError):
        open_vivant(target, "true-secret-pw", kdf_params=ARGON2_FAST_TEST)


def test_vivant_plausible_deniability_duress_wipes_real(tmp_path: Path):
    """強要パスワード入力で無害なダミーを返しつつ、裏で本物暗号領域を消滅させる."""
    target = tmp_path / "duress.vivant"
    create_vivant(
        target,
        "本物の機密データ: エージェント名簿",
        password="real-pw",
        decoy_data="買い物リスト: 牛乳、パン、卵",
        decoy_password="duress-pw",
        duress_wipes_real=True,
        kdf_params=ARGON2_FAST_TEST,
    )

    # 強要パスワード入力 -> ダミーが自然に返る & destroyed=True
    decoy = open_vivant(target, "duress-pw", kdf_params=ARGON2_FAST_TEST)
    assert decoy.is_decoy is True
    assert decoy.destroyed is True
    assert "牛乳" in decoy.as_text()

    # 裏で本物領域が消滅済みのため、後から本物パスワードを入力しても復号不可！
    with pytest.raises(AuthenticationFailedError):
        open_vivant(target, "real-pw", kdf_params=ARGON2_FAST_TEST)


def test_vivant_burn_after_read_and_expiry(tmp_path: Path):
    # Burn-After-Read: 1回目は復号成功し直後に焼却、2回目は完全復元不可
    burn_file = tmp_path / "burn.vivant"
    create_vivant(
        burn_file,
        "一度だけ読める指令書",
        password="once-pw",
        burn_after_read=True,
        kdf_params=ARGON2_FAST_TEST,
    )
    first = open_vivant(burn_file, "once-pw", kdf_params=ARGON2_FAST_TEST)
    assert first.as_text() == "一度だけ読める指令書"
    assert first.burned is True

    # 2回目はファイル全体が乱数上書き済みのため復元不可
    with pytest.raises((ContainerTamperedError, AuthenticationFailedError)):
        open_vivant(burn_file, "once-pw", kdf_params=ARGON2_FAST_TEST)

    # TTL 有効期限切れ -> 期限超過で拒否＆サイレント自爆
    exp_file = tmp_path / "expired.vivant"
    create_vivant(
        exp_file,
        "期限切れ指令",
        password="ttl-pw",
        expires_at=int(time.time()) - 10,
        silent_destruct=True,
        kdf_params=ARGON2_FAST_TEST,
    )
    with pytest.raises(ContainerExpiredError) as exc_info:
        open_vivant(exp_file, "ttl-pw", kdf_params=ARGON2_FAST_TEST)
    assert exc_info.value.destroyed is True


# =============================================================================
# 3. 擬態（PNGポリグロット & LSBステガノグラフィ & 差分可視化）
# =============================================================================


def test_stego_polyglot_and_lsb_and_diff(tmp_path: Path):
    cover = create_sample_cover_png(tmp_path / "cover.png", width=256, height=192)
    blob = seal_stealth_blob(
        "PNG画像内部に隠匿された極秘メッセージ",
        "stego-pw",
        filename="secret.txt",
        kdf_params=ARGON2_FAST_TEST,
    )

    # 1) PNGポリグロット
    poly_path = embed_polyglot_png(cover, blob, tmp_path / "polyglot.png")
    # 通常のPNG画像として完全に開けること
    with Image.open(poly_path) as img:
        img.verify()
    poly_info = inspect_polyglot_png(poly_path)
    assert poly_info["has_polyglot_payload"] is True
    assert poly_info["trailing_bytes"] == len(blob)
    extracted_poly = extract_polyglot_png(poly_path)
    assert extracted_poly == blob
    assert open_stealth_blob(extracted_poly, "stego-pw", kdf_params=ARGON2_FAST_TEST).as_text() == (
        "PNG画像内部に隠匿された極秘メッセージ"
    )

    # 2) LSBステガノグラフィ (1bpc & 2bpc + stego_key)
    lsb_path = embed_lsb_png(cover, blob, tmp_path / "lsb.png", bits_per_channel=1, stego_key="beppan-seed")
    extracted_lsb = extract_lsb_png(lsb_path, bits_per_channel=1, stego_key="beppan-seed")
    assert extracted_lsb == blob
    # 誤った stego_key では抽出失敗すること
    with pytest.raises(StegoError):
        extract_lsb_png(lsb_path, bits_per_channel=1, stego_key="wrong-seed")

    # 2bpc モードも検証
    lsb2_path = embed_lsb_png(cover, blob, tmp_path / "lsb2.png", bits_per_channel=2)
    assert extract_lsb_png(lsb2_path, bits_per_channel=2) == blob

    # 3) 差分可視化 & LSBプレーン抽出
    diff_path = tmp_path / "diff_x255.png"
    plane_path = tmp_path / "lsb_plane.png"
    report = visualize_lsb_diff(cover, lsb_path, diff_path, amplify=255)
    assert diff_path.exists()
    assert report.modified_pixels > 0
    assert report.psnr_db > 50.0  # 肉眼で完全に識別不能な高PSNR
    extract_lsb_plane(lsb_path, plane_path)
    assert plane_path.exists()


# =============================================================================
# 4. GF(2^8) シャミア秘密分散法
# =============================================================================


def test_shamir_gf256_arithmetic_and_thresholds():
    # GF(2^8) 逆元の全元検証 (1..255)
    for x in range(1, 256):
        assert gf_mul(x, gf_inv(x)) == 1
        assert gf_div(x, x) == 1

    # (3, 5) 任意の3シェア組み合わせ全10通りで完全復元できること
    secret = secure_random(32)
    shares = split_secret(secret, threshold=3, total_shares=5)
    assert len(shares) == 5

    for combo in itertools.combinations(shares, 3):
        assert combine_shares(combo) == secret

    # 4シェア・5シェアでも復元可能
    assert combine_shares(shares[:4]) == secret
    assert combine_shares(shares) == secret

    # 2シェア (k-1) では復元拒否
    with pytest.raises(ShamirError):
        combine_shares(shares[:2])

    # シリアライズ (bytes & token) ラウンドトリップと改ざん検知
    rt_bytes = [ShamirShare.from_bytes(s.to_bytes()) for s in shares[:3]]
    assert combine_shares(rt_bytes) == secret

    rt_tokens = [ShamirShare.from_token(s.to_token()) for s in shares[2:]]
    assert combine_shares(rt_tokens) == secret

    bad_raw = bytearray(shares[0].to_bytes())
    bad_raw[4] ^= 0xFF
    with pytest.raises(ShamirError):
        ShamirShare.from_bytes(bytes(bad_raw))

    # 任意しきい値 (5, 8) も検証
    secret2 = b"ARBITRARY-THRESHOLD-5-OF-8-SECRET!!"
    shares8 = split_secret(secret2, threshold=5, total_shares=8)
    assert combine_shares([shares8[0], shares8[2], shares8[4], shares8[6], shares8[7]]) == secret2


# =============================================================================
# 5. 日本語「買い物メモ」可逆鍵変換（チェックサム付き）
# =============================================================================


def test_memokey_full_byte_range_and_checksum_validation():
    assert len(SHOPPING_VOCABULARY) == 256
    assert len(set(SHOPPING_VOCABULARY)) == 256

    # 0x00 〜 0xFF の全256バイトを完全可逆変換できること
    all_bytes = bytes(range(256))
    memo = encode_to_memo(all_bytes, title="【今週のまとめ買いリスト】", natural_notes=True)
    assert decode_from_memo(memo) == all_bytes

    # 1品目の誤記/変更 -> チェックサムエラー検知
    key32 = secure_random(32)
    key_memo = encode_to_memo(key32)
    lines = key_memo.splitlines()
    # 2行目と3行目を入れ替え（異なる品目同士の行を探す）
    swapped = list(lines)
    for i in range(1, len(swapped) - 1):
        if swapped[i] != swapped[i + 1]:
            swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
            break
    with pytest.raises(MemoKeyChecksumError):
        decode_from_memo("\n".join(swapped))

    # 辞書外アイテム混入 -> MemoKeyError
    with pytest.raises(MemoKeyError):
        decode_from_memo(key_memo + "\n・謎の秘密兵器")

    # Shamir (3, 5) シェア × 買い物メモ連携
    master_key = secure_random(32)
    shares = split_secret(master_key, threshold=3, total_shares=5)
    memos = [encode_to_memo(s.to_bytes()) for s in shares]
    recovered_shares = [ShamirShare.from_bytes(decode_from_memo(memos[i])) for i in (1, 3, 4)]
    assert combine_shares(recovered_shares) == master_key


# =============================================================================
# 6. カナリア・トラップ（ゼロ幅文字＋表記揺れ）
# =============================================================================


def test_canary_trap_two_layer_leaker_identification():
    master = (
        "【極秘通達】本日の機密作戦について至急確認をお願いします。"
        "なお、対象地点における手順はすべて予定通り行う必要があります。"
        "また、必要に応じて追加の報告および連絡を直ちに開始してください。"
        "ただし、作業が完了するまでは外部に漏らさないよう注意してください。"
    )
    recipients = ["乃木", "野崎", "黒須", "薫", "ドラム", "チンギス"]
    copies, registry = generate_canary_copies(master, recipients, document_id="TEST-CANARY")

    for target_agent in recipients:
        leaked_copy = copies[target_agent]

        # Layer 1 + Layer 2 両方残存（コピペ流出シナリオ）
        res_full = identify_leaker(leaked_copy, registry)
        assert res_full.suspected_recipient == target_agent
        assert res_full.zwc_intact is True
        assert res_full.detected_by_zwc == target_agent
        assert res_full.confidence >= 0.98

        # Layer 1 ゼロ幅文字を完全除去（スマホ撮影・手打ち転記シナリオ）
        stripped = strip_zero_width(leaked_copy)
        assert stripped != leaked_copy
        res_ortho = identify_leaker(stripped, registry)
        assert res_ortho.zwc_intact is False
        assert res_ortho.detected_by_zwc is None
        assert res_ortho.suspected_recipient == target_agent
        assert res_ortho.detected_by_orthography == target_agent
        assert res_ortho.confidence == 1.0


# =============================================================================
# 7. USB デッドマンズスイッチ
# =============================================================================


def test_usb_guard_key_binding_and_deadmans_switch(tmp_path: Path):
    usb_dir = tmp_path / "mock_usb_drive"
    usb_dir.mkdir()
    key_info = create_usb_keyfile(usb_dir, label="AGENT-USB-01")
    assert key_info.path.exists()

    # 自動スキャンで見つかること
    found = find_usb_keyfiles(extra_search_dirs=[usb_dir])
    assert len(found) >= 1
    assert any(k.fingerprint == key_info.fingerprint for k in found)

    # USB鍵を結合した .vivant コンテナを作成
    vivant_file = tmp_path / "usb_locked.vivant"
    with load_usb_keyfile(key_info.path)[0] as usb_buf:
        create_vivant(
            vivant_file,
            "USB物理鍵が必須の極秘ファイル",
            password="pw-with-usb",
            usb_key=usb_buf,
            silent_destruct=False,
            kdf_params=ARGON2_FAST_TEST,
        )

        # USB鍵なしでは正しいパスワードでも復号不能！
        with pytest.raises(AuthenticationFailedError):
            open_vivant(vivant_file, "pw-with-usb", usb_key=None, kdf_params=ARGON2_FAST_TEST)

        # 別の偽USB鍵でも復号不能！
        fake_usb_info = create_usb_keyfile(tmp_path / "fake_usb", label="FAKE")
        with load_usb_keyfile(fake_usb_info.path)[0] as fake_buf:
            with pytest.raises(AuthenticationFailedError):
                open_vivant(vivant_file, "pw-with-usb", usb_key=fake_buf, kdf_params=ARGON2_FAST_TEST)

        # 正規USB鍵＋正規パスワードで復号成功
        dec = open_vivant(vivant_file, "pw-with-usb", usb_key=usb_buf, kdf_params=ARGON2_FAST_TEST)
        assert dec.as_text() == "USB物理鍵が必須の極秘ファイル"

    # デッドマンズスイッチ監視スレッド: USB鍵ファイル削除(=USB抜去)で即座に発火すること
    triggered_event = threading.Event()
    watchdog = UsbDeadMansSwitch(
        key_info.path,
        key_info.fingerprint,
        on_removed=triggered_event.set,
        poll_interval_sec=0.05,
    )
    watchdog.start()
    try:
        time.sleep(0.12)
        assert not triggered_event.is_set()
        # USB抜去をシミュレート
        key_info.path.unlink()
        assert triggered_event.wait(timeout=1.5), "USB Dead Man's Switch did not fire on token removal"
        assert watchdog.triggered is True
    finally:
        watchdog.stop()


# =============================================================================
# 8. アイコン生成 & 統合 CLI エンドツーエンド
# =============================================================================


def test_icon_generation_and_cli_demo(tmp_path: Path):
    assets_dir = Path(__file__).resolve().parent.parent / "assets"
    sys.path.insert(0, str(assets_dir))
    try:
        import generate_icon  # type: ignore[import-not-found]

        ico_path, png_path = generate_icon.generate_icons(tmp_path / "icons")
        assert ico_path.exists() and ico_path.stat().st_size > 1000
        assert png_path.exists() and png_path.stat().st_size > 1000
        with Image.open(png_path) as im:
            assert im.size == (512, 512)
    finally:
        if str(assets_dir) in sys.path:
            sys.path.remove(str(assets_dir))

    # CLI のフルデモコマンドを高速モードで完走検証
    demo_dir = tmp_path / "cli_demo"
    rc = cli_main(["demo", "--out-dir", str(demo_dir), "--fast"])
    assert rc == 0
    assert (demo_dir / "virtual_usb" / ".vivant_key").exists()
    assert (demo_dir / "mission_balka.vivant").exists()
    assert (demo_dir / "disguised_polyglot.png").exists()
    assert (demo_dir / "disguised_lsb.png").exists()
    assert (demo_dir / "lsb_diff_x255.png").exists()
    assert (demo_dir / "canary_trap" / "canary_registry.json").exists()


def test_arg_mission_manju_decrypts_with_8_item_memokey(tmp_path: Path):
    """動画連動ARG: 8品目の買い物メモ鍵から assets/dist/mission_manju.png が完全復号できることを検証."""
    import json

    root = Path(__file__).resolve().parent.parent
    png_path = root / "assets" / "dist" / "mission_manju.png"
    meta_path = root / "assets" / "dist" / "mission_meta.json"
    assert png_path.exists(), f"Missing ARG PNG: {png_path}"
    if not meta_path.exists():
        pytest.skip("Local ARG meta (spoiler) is intentionally excluded from the public repository")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    items = meta["items"]
    assert len(items) == 8

    # 動画画面に表示される8品目の箇条書きテキストからバイト鍵を復元
    memo_str = "\n".join(f"・{w}" for w in items)
    key_bytes = decode_from_memo(memo_str)
    assert key_bytes.hex() == meta["key_hex"]

    # LSBステガノグラフィ抽出 → .vivant 復号
    blob = extract_lsb_png(png_path)
    extracted_file = tmp_path / "arg_extracted.vivant"
    extracted_file.write_bytes(blob)
    payload = open_vivant(extracted_file, password=key_bytes.hex())
    text = payload.as_text()
    assert "ACCESS GRANTED // YOU ARE BEPPAN" in text
    assert len(text.splitlines()) >= 3
