"""vivant-suite 統合 CLI (`vivant`).

作成・復号・擬態（ポリグロットPNG / LSBステガノグラフィ / 差分可視化）・
シャミア秘密分散・買い物メモ鍵変換・カナリアトラップ・USB鍵管理・
フォレンジック解析・OSアイコン登録・オンメモリGUI起動・YouTube撮影用フルデモを提供する。
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .canary import (
    generate_canary_copies,
    identify_leaker,
    load_registry,
    save_registry,
    strip_zero_width,
)
from .container import (
    AuthenticationFailedError,
    ContainerError,
    ContainerExpiredError,
    create_vivant,
    inspect_vivant,
    open_stealth_blob,
    open_vivant,
    seal_stealth_blob,
)
from .crypto_core import ARGON2_FAST_TEST, DEFAULT_KDF_PARAMS, SecretBuffer, secure_random
from .memokey import MemoKeyError, decode_from_memo, encode_to_memo
from .os_register import (
    OsRegisterError,
    check_registration_status,
    ensure_icon_exists,
    register_vivant_association,
    unregister_vivant_association,
)
from .shamir import ShamirError, ShamirShare, combine_shares, split_secret
from .stego import (
    StegoError,
    create_sample_cover_png,
    embed_lsb_png,
    embed_polyglot_png,
    extract_lsb_plane,
    extract_lsb_png,
    extract_polyglot_png,
    inspect_polyglot_png,
    lsb_capacity_bytes,
    visualize_lsb_diff,
)
from .usb_guard import (
    UsbGuardError,
    auto_load_usb_key,
    create_usb_keyfile,
    detect_removable_drives,
    find_usb_keyfiles,
)
from .viewer_gui import launch_viewer


def _get_password(arg_password: Optional[str], prompt: str = "Passphrase: ", confirm: bool = False) -> str:
    if arg_password is not None:
        return arg_password
    pw = getpass.getpass(prompt)
    if confirm:
        pw2 = getpass.getpass("Confirm passphrase: ")
        if pw != pw2:
            raise SystemExit("[ERROR] Passphrases do not match.")
    return pw


def _resolve_usb_key(usb_key_arg: Optional[str], auto_usb: bool) -> Optional[SecretBuffer]:
    if usb_key_arg:
        buf, info = auto_load_usb_key(Path(usb_key_arg))
        print(f"[USB] Loaded hardware key: {info.path} (FP={info.fingerprint}, label={info.label})")
        return buf
    if auto_usb:
        buf, info = auto_load_usb_key()
        print(f"[USB] Auto-detected hardware key: {info.path} (FP={info.fingerprint}, label={info.label})")
        return buf
    return None


# =============================================================================
# サブコマンドハンドラ
# =============================================================================


def cmd_seal(args: argparse.Namespace) -> int:
    if args.input and args.text is not None:
        raise SystemExit("[ERROR] Specify either --input or --text, not both.")
    if not args.input and args.text is None:
        raise SystemExit("[ERROR] Provide --input <file> or --text <string>.")

    if args.input:
        in_path = Path(args.input)
        data: bytes | str = in_path.read_bytes()
        filename = args.filename or in_path.name
    else:
        data = args.text
        filename = args.filename or "classified.txt"

    password = _get_password(args.password, "Real passphrase: ", confirm=(args.password is None))

    decoy_data: Optional[bytes | str] = None
    decoy_password: Optional[str] = None
    decoy_filename = "shopping_memo.txt"
    if args.decoy_input or args.decoy_text is not None:
        if args.decoy_input:
            dp = Path(args.decoy_input)
            decoy_data = dp.read_bytes()
            decoy_filename = dp.name
        else:
            decoy_data = args.decoy_text
        decoy_password = _get_password(args.decoy_password, "Decoy/Duress passphrase: ")

    usb_buf = _resolve_usb_key(args.usb_key, args.auto_usb)
    try:
        out_path = create_vivant(
            args.output,
            data,
            password,
            filename=filename,
            metadata={"classification": args.classification},
            usb_key=usb_buf,
            decoy_data=decoy_data,
            decoy_password=decoy_password,
            decoy_filename=decoy_filename,
            duress_wipes_real=not args.no_duress_wipe,
            burn_after_read=args.burn,
            silent_destruct=not args.no_silent_destruct,
            max_attempts=args.max_attempts,
            expires_in_seconds=args.ttl,
        )
    finally:
        if usb_buf is not None:
            usb_buf.wipe()

    report = inspect_vivant(out_path)
    print(f"[OK] Created .vivant container: {out_path}")
    print(f"     Size          : {report['size_bytes']} bytes")
    print(f"     Entropy       : {report['shannon_entropy']:.6f} bits/byte")
    print(f"     Magic Sigs    : {report['detected_signatures'] or 'NONE (Zero Magic Bytes)'}")
    print(f"     USB Required  : {usb_buf is not None}")
    print(f"     Burn On Read  : {args.burn}")
    print(f"     Max Attempts  : {args.max_attempts} (Silent Destruct: {not args.no_silent_destruct})")
    if decoy_data is not None:
        print(f"     Plausible Decoy: ENABLED (Duress Wipes Real: {not args.no_duress_wipe})")
    return 0


def cmd_open(args: argparse.Namespace) -> int:
    password = _get_password(args.password, "Passphrase: ")
    usb_buf = _resolve_usb_key(args.usb_key, args.auto_usb)
    try:
        payload = open_vivant(
            args.input,
            password,
            usb_key=usb_buf,
            burn_on_open=not args.no_burn,
        )
    except ContainerExpiredError as exc:
        print(f"[DENIED] {exc}", file=sys.stderr)
        return 2
    except AuthenticationFailedError as exc:
        print(f"[DENIED] Authentication failed.", file=sys.stderr)
        if args.verbose:
            print(
                f"         (debug: destroyed={exc.destroyed}, attempts_remaining={exc.attempts_remaining})",
                file=sys.stderr,
            )
        return 1
    except ContainerError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    finally:
        if usb_buf is not None:
            usb_buf.wipe()

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(payload.data)
        print(f"[OK] Decrypted payload written to: {out} ({len(payload.data)} bytes)")
    else:
        if payload.payload_type == "text":
            print(payload.as_text())
        else:
            sys.stdout.buffer.write(payload.data)

    if args.verbose:
        print(
            f"[META] filename={payload.filename} type={payload.payload_type} "
            f"is_decoy={payload.is_decoy} burned={payload.burned} destroyed={payload.destroyed}",
            file=sys.stderr,
        )
    return 0


def cmd_view(args: argparse.Namespace) -> int:
    launch_viewer(
        file_path=args.input,
        usb_key=args.usb_key,
        burn_seconds=args.burn_seconds,
        anti_capture=args.anti_capture,
    )
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    target = Path(args.input)
    if args.png:
        report = inspect_polyglot_png(target)
    else:
        report = inspect_vivant(target, include_envelope_debug=args.debug_envelope)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    print("=== VIVANT FORENSIC INSPECTOR ===")
    for key, val in report.items():
        if isinstance(val, dict):
            print(f"  {key}:")
            for k2, v2 in val.items():
                print(f"    - {k2}: {v2}")
        else:
            print(f"  {key:<24}: {val}")
    return 0


def cmd_stego(args: argparse.Namespace) -> int:
    sub = args.stego_cmd
    if sub == "polyglot-embed":
        if args.vivant:
            payload = Path(args.vivant).read_bytes()
        elif args.text is not None:
            pw = _get_password(args.password, "Blob passphrase: ")
            payload = seal_stealth_blob(args.text, pw, filename="hidden.txt")
        else:
            raise SystemExit("[ERROR] Provide --vivant <file> or --text <message>.")
        out = embed_polyglot_png(args.cover, payload, args.output)
        info = inspect_polyglot_png(out)
        print(f"[OK] Polyglot PNG generated: {out}")
        print(f"     Dimensions     : {info['dimensions']}")
        print(f"     PNG Body Size  : {info['png_body_size']} B")
        print(f"     Hidden Trailing: {info['trailing_bytes']} B (Entropy: {info['trailing_entropy']} bits/B)")
        return 0

    if sub == "polyglot-extract":
        payload = extract_polyglot_png(args.input)
        if args.output:
            Path(args.output).write_bytes(payload)
            print(f"[OK] Extracted {len(payload)} hidden bytes -> {args.output}")
        elif args.decrypt:
            pw = _get_password(args.password, "Blob passphrase: ")
            dec = open_stealth_blob(payload, pw)
            print(dec.as_text())
        else:
            print(f"[OK] Extracted {len(payload)} hidden bytes (use -o or --decrypt to inspect)")
        return 0

    if sub == "lsb-embed":
        if args.vivant:
            payload = Path(args.vivant).read_bytes()
        elif args.text is not None:
            pw = _get_password(args.password, "Blob passphrase: ")
            payload = seal_stealth_blob(args.text, pw, filename="lsb_secret.txt")
        else:
            raise SystemExit("[ERROR] Provide --vivant <file> or --text <message>.")
        cap = lsb_capacity_bytes(args.cover, bits_per_channel=args.bits)
        out = embed_lsb_png(
            args.cover,
            payload,
            args.output,
            bits_per_channel=args.bits,
            stego_key=args.stego_key,
            scatter=not args.sequential,
        )
        print(f"[OK] LSB Stego PNG generated: {out}")
        print(f"     Embedded : {len(payload)} B / Capacity: {cap} B ({args.bits} bpc)")
        return 0

    if sub == "lsb-extract":
        payload = extract_lsb_png(
            args.input,
            bits_per_channel=args.bits,
            stego_key=args.stego_key,
            scatter=not args.sequential,
        )
        if args.output:
            Path(args.output).write_bytes(payload)
            print(f"[OK] Extracted {len(payload)} LSB bytes -> {args.output}")
        elif args.decrypt:
            pw = _get_password(args.password, "Blob passphrase: ")
            dec = open_stealth_blob(payload, pw)
            print(dec.as_text())
        else:
            print(f"[OK] Extracted {len(payload)} LSB bytes (use -o or --decrypt to inspect)")
        return 0

    if sub == "lsb-diff":
        report = visualize_lsb_diff(args.original, args.stego, args.output, amplify=args.amplify)
        print("=== LSB STEGANOGRAPHY DIFF REPORT ===")
        print(f"  Dimensions       : {report.width}x{report.height} ({report.total_pixels} px)")
        print(f"  Modified Pixels  : {report.modified_pixels} ({report.modified_pixel_ratio * 100:.2f}%)")
        print(f"  Modified Channels: {report.modified_channels} / {report.total_channels}")
        print(f"  MSE / PSNR       : MSE={report.mse} / PSNR={report.psnr_db} dB")
        if report.diff_image_path:
            print(f"  Diff Image (x{args.amplify}): {report.diff_image_path}")
        if args.lsb_plane:
            plane_path = extract_lsb_plane(args.stego, args.lsb_plane)
            print(f"  LSB Bit-Plane    : {plane_path}")
        return 0

    raise SystemExit(f"[ERROR] Unknown stego subcommand: {sub}")


def cmd_shamir(args: argparse.Namespace) -> int:
    if args.shamir_cmd == "split":
        if args.hex:
            secret = bytes.fromhex(args.hex)
        elif args.file:
            secret = Path(args.file).read_bytes()
        elif args.secret is not None:
            secret = args.secret.encode("utf-8")
        else:
            secret = secure_random(32)
            print(f"[GEN] Generated random 256-bit secret (hex): {secret.hex()}")

        shares = split_secret(secret, threshold=args.k, total_shares=args.n)
        out_dir = Path(args.out_dir) if args.out_dir else None
        if out_dir:
            out_dir.mkdir(parents=True, exist_ok=True)

        print(f"[OK] Split {len(secret)}-byte secret into ({args.k}, {args.n}) shares over GF(2^8):")
        for s in shares:
            if args.as_memo:
                content = encode_to_memo(
                    s.to_bytes(),
                    title=f"【買い物メモ #{s.index}】",
                )
                if out_dir:
                    f = out_dir / f"share_{s.index}_memo.txt"
                    f.write_text(content, encoding="utf-8")
                    print(f"  Share #{s.index} -> {f}")
                else:
                    print(f"\n--- Share #{s.index} ---")
                    print(content)
            else:
                tok = s.to_token()
                if out_dir:
                    f = out_dir / f"share_{s.index}.txt"
                    f.write_text(tok + "\n", encoding="utf-8")
                    print(f"  Share #{s.index} -> {f}")
                else:
                    print(f"  Share #{s.index}: {tok}")
        return 0

    if args.shamir_cmd == "combine":
        shares: list[ShamirShare] = []
        for item in args.shares:
            p = Path(item)
            raw_text = p.read_text(encoding="utf-8") if p.exists() and p.is_file() else item
            if args.from_memo:
                share_bytes = decode_from_memo(raw_text)
                shares.append(ShamirShare.from_bytes(share_bytes))
            else:
                shares.append(ShamirShare.from_token(raw_text.strip()))
        recovered = combine_shares(shares)
        if args.output:
            Path(args.output).write_bytes(recovered)
            print(f"[OK] Recovered {len(recovered)} bytes -> {args.output}")
        elif args.as_hex:
            print(recovered.hex())
        else:
            try:
                print(recovered.decode("utf-8"))
            except UnicodeDecodeError:
                print(recovered.hex())
        return 0

    raise SystemExit("[ERROR] Unknown shamir subcommand")


def cmd_memokey(args: argparse.Namespace) -> int:
    if args.memo_cmd == "encode":
        if args.hex:
            raw = bytes.fromhex(args.hex)
        elif args.file:
            raw = Path(args.file).read_bytes()
        elif args.text is not None:
            raw = args.text.encode("utf-8")
        else:
            raise SystemExit("[ERROR] Provide --hex, --text, or --file.")
        memo = encode_to_memo(raw, title=args.title, natural_notes=not args.plain)
        if args.output:
            Path(args.output).write_text(memo, encoding="utf-8")
            print(f"[OK] Saved shopping memo key -> {args.output}")
        else:
            print(memo)
        return 0

    if args.memo_cmd == "decode":
        memo_text = Path(args.input).read_text(encoding="utf-8")
        raw = decode_from_memo(memo_text)
        if args.output:
            Path(args.output).write_bytes(raw)
            print(f"[OK] Decoded {len(raw)} bytes -> {args.output}")
        elif args.as_text:
            print(raw.decode("utf-8"))
        else:
            print(raw.hex())
        return 0

    raise SystemExit("[ERROR] Unknown memokey subcommand")


def cmd_canary(args: argparse.Namespace) -> int:
    if args.canary_cmd == "generate":
        master = Path(args.input).read_text(encoding="utf-8")
        recipients = [r.strip() for r in args.recipients.split(",") if r.strip()]
        copies, registry = generate_canary_copies(
            master,
            recipients,
            document_id=args.doc_id,
            seed=args.seed,
        )
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, text in copies.items():
            safe_name = name.replace("/", "_").replace("\\", "_")
            (out_dir / f"copy_{safe_name}.txt").write_text(text, encoding="utf-8")
        reg_path = save_registry(registry, out_dir / "canary_registry.json")
        print(f"[OK] Generated {len(copies)} canary-trapped copies in: {out_dir}")
        print(f"     Registry      : {reg_path}")
        print(f"     Active Pairs  : {len(registry['active_pairs'])} orthography/synonym slots + ZWC watermark")
        return 0

    if args.canary_cmd == "detect":
        leaked = Path(args.leaked).read_text(encoding="utf-8")
        registry = load_registry(args.registry)
        res = identify_leaker(leaked, registry)
        print("=== CANARY TRAP LEAK ANALYSIS ===")
        print(f"  Suspected Leaker : {res.suspected_recipient or 'UNKNOWN'}")
        print(f"  Confidence       : {res.confidence * 100:.1f}%")
        print(f"  Layer 1 (ZWC)    : {res.detected_by_zwc or 'STRIPPED / NOT FOUND'}")
        print(f"  Layer 2 (Ortho)  : {res.detected_by_orthography or 'INCONCLUSIVE'}")
        print(f"  Orthography Scores: {res.orthography_scores}")
        print(f"  Details          : {res.details}")
        return 0

    raise SystemExit("[ERROR] Unknown canary subcommand")


def cmd_usb(args: argparse.Namespace) -> int:
    if args.usb_cmd == "init":
        info = create_usb_keyfile(args.target, label=args.label, overwrite=args.force)
        print(f"[OK] Created USB hardware key: {info.path}")
        print(f"     Key ID      : {info.key_id}")
        print(f"     Fingerprint : {info.fingerprint}")
        print(f"     Label       : {info.label}")
        return 0

    if args.usb_cmd == "scan":
        drives = detect_removable_drives()
        keys = find_usb_keyfiles()
        print(f"[USB] Removable drives detected ({len(drives)}): {[str(d) for d in drives]}")
        if not keys:
            print("[USB] No .vivant_key tokens found.")
        else:
            for k in keys:
                print(f"  - {k.path} | label={k.label} | id={k.key_id} | fp={k.fingerprint}")
        return 0

    raise SystemExit("[ERROR] Unknown usb subcommand")


def cmd_os(args: argparse.Namespace) -> int:
    if args.os_cmd == "register":
        res = register_vivant_association(icon_path=args.icon)
        print("[OK] Registered .vivant Windows file association (HKCU):")
        for k, v in res.items():
            print(f"     {k:<15}: {v}")
        return 0

    if args.os_cmd == "unregister":
        unregister_vivant_association()
        print("[OK] Unregistered .vivant Windows file association.")
        return 0

    if args.os_cmd == "status":
        st = check_registration_status()
        print(json.dumps(st, ensure_ascii=False, indent=2))
        return 0

    raise SystemExit("[ERROR] Unknown os subcommand")


def cmd_demo_prepare(args: argparse.Namespace) -> int:
    """実機収録用デモ環境一式を生成する（demo_setup.py 連携）."""
    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root))
    import demo_setup  # type: ignore[import-not-found]

    res = demo_setup.prepare_recording_workspace(Path(args.out_dir))
    print("[OK] Recording demo workspace prepared:")
    for k, v in res.items():
        print(f"  {k:<22}: {v}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """YouTube 技術解説・実証動画向け：全7機能を一気通貫で実演するデモコマンド."""
    work = Path(args.out_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    kdf = ARGON2_FAST_TEST if args.fast else DEFAULT_KDF_PARAMS

    print("=" * 72)
    print("  BEPPAN // .VIVANT SUITE — FULL 7-FEATURE DEMONSTRATION")
    print("=" * 72)
    print(f"  Workspace : {work}\n")

    # 1. アイコン生成
    ico_path = ensure_icon_exists()
    print(f"[1/7] Custom Emblem Icon Ready : {ico_path}")

    # 2. USB ハードウェア鍵（デモ用仮想USBディレクトリ）
    usb_dir = work / "virtual_usb"
    usb_dir.mkdir(parents=True, exist_ok=True)
    usb_info = create_usb_keyfile(usb_dir, label="BEPPAN-AGENT-01", overwrite=True)
    usb_buf, _ = auto_load_usb_key(usb_info.path)
    print(f"[2/7] USB Dead Man's Switch Key: {usb_info.path} (FP={usb_info.fingerprint})")

    # 3. .vivant コンテナ生成（二層Plausible Deniability + サイレント自爆 + USB結合）
    secret_doc = (
        "【極秘任務指令書 // バルカ共和国・潜入案件】\n"
        "暗号通信時刻: 02:30 JST\n"
        "合流地点    : ウランバートル旧駅舎 東口\n"
        "注意: 閲覧後30秒以内に自動焼却される。USBトークンを抜くと即座にメモリ消去。"
    )
    decoy_doc = (
        "【今夜のカレーレシピメモ】\n"
        "・たまねぎ 2個\n・じゃがいも 3個\n・にんじん 1本\n・カレールウ 1箱\n"
        "弱火で20分煮込む。"
    )
    vivant_file = work / "mission_balka.vivant"
    create_vivant(
        vivant_file,
        secret_doc,
        password="beppan-real-pass",
        filename="mission_balka.txt",
        metadata={"classification": "TOP SECRET // BEPPAN"},
        usb_key=usb_buf,
        decoy_data=decoy_doc,
        decoy_password="curry-decoy-pass",
        decoy_filename="curry_recipe.txt",
        duress_wipes_real=True,
        burn_after_read=True,
        silent_destruct=True,
        max_attempts=3,
        kdf_params=kdf,
    )
    forensic = inspect_vivant(vivant_file)
    print(f"[3/7] Created .vivant Container: {vivant_file.name}")
    print(
        f"      Size={forensic['size_bytes']} B | Entropy={forensic['shannon_entropy']:.4f} bits/B "
        f"| Magic Sigs={forensic['detected_signatures'] or 'NONE'}"
    )

    # サイレント自爆デモ用の別ファイルを作成して3回失敗させる
    destruct_demo = work / "self_destruct_test.vivant"
    create_vivant(
        destruct_demo,
        "自爆テスト用機密メッセージ",
        password="correct-pw",
        silent_destruct=True,
        max_attempts=3,
        kdf_params=kdf,
    )
    for attempt in range(1, 4):
        try:
            open_vivant(destruct_demo, f"wrong-pw-{attempt}", kdf_params=kdf)
        except AuthenticationFailedError as exc:
            print(f"      Wrong attempt #{attempt}/3 -> destroyed={exc.destroyed}")
    try:
        open_vivant(destruct_demo, "correct-pw", kdf_params=kdf)
    except AuthenticationFailedError:
        after_f = inspect_vivant(destruct_demo)
        print(
            f"      After Silent Self-Destruct: Correct PW REJECTED! "
            f"(Size={after_f['size_bytes']} B, Entropy={after_f['shannon_entropy']:.4f} — trace invisible)"
        )

    # 4. PNGポリグロット & LSBステガノグラフィ + 差分可視化
    cover_png = create_sample_cover_png(work / "cover_sunset.png")
    stealth_blob = seal_stealth_blob(
        "PNG画像に潜ませたステルス暗号指令: ターゲットは既に移動済み。",
        "stego-pass",
        filename="stego_order.txt",
        kdf_params=kdf,
    )
    poly_png = embed_polyglot_png(cover_png, stealth_blob, work / "disguised_polyglot.png")
    lsb_png = embed_lsb_png(cover_png, stealth_blob, work / "disguised_lsb.png", bits_per_channel=1)
    diff_report = visualize_lsb_diff(cover_png, lsb_png, work / "lsb_diff_x255.png")
    extract_lsb_plane(lsb_png, work / "lsb_plane.png")
    extracted = open_stealth_blob(extract_lsb_png(lsb_png), "stego-pass", kdf_params=kdf)
    print(f"[4/7] Stego Camouflage Ready   :")
    print(f"      Polyglot PNG : {poly_png.name} (IEND trailing={len(stealth_blob)} B)")
    print(
        f"      LSB Stego PNG: {lsb_png.name} (PSNR={diff_report.psnr_db} dB, "
        f"modified={diff_report.modified_pixel_ratio * 100:.2f}%, diff={Path(diff_report.diff_image_path or '').name})"
    )
    print(f"      LSB Decrypted: {extracted.as_text()}")

    # 5. GF(2^8) (3, 5) シャミア秘密分散 + 6. 日本語「買い物メモ」鍵変換
    master_secret = secure_random(16)
    shares = split_secret(master_secret, threshold=3, total_shares=5)
    memo_dir = work / "shamir_memos"
    memo_dir.mkdir(exist_ok=True)
    memo_texts: list[str] = []
    for s in shares:
        memo = encode_to_memo(s.to_bytes(), title=f"【買い物メモ #{s.index}】")
        (memo_dir / f"agent_{s.index}_shopping_memo.txt").write_text(memo, encoding="utf-8")
        memo_texts.append(memo)

    # 任意の3人 (#1, #3, #5) の買い物メモから復元
    recovered_shares = [ShamirShare.from_bytes(decode_from_memo(memo_texts[i])) for i in (0, 2, 4)]
    recovered_secret = combine_shares(recovered_shares)
    assert recovered_secret == master_secret
    print(f"[5/7] Shamir (3, 5) over GF(2^8) + [6/7] Shopping Memo Key:")
    print(f"      Original 128-bit Key : {master_secret.hex()}")
    print(f"      Recovered from #1,#3,#5 Memos: {recovered_secret.hex()} (EXACT MATCH)")
    sample_lines = memo_texts[0].splitlines()[:6]
    print("      Sample Memo Preview  : " + " / ".join(sample_lines) + " ...")

    # 7. カナリア・トラップ（ゼロ幅文字＋表記揺れによる漏洩元特定）
    canary_master = (
        "関係者各位。本日の機密作戦について至急確認をお願いします。"
        "なお、対象エリアにおける手順はすべて予定通り行う必要があります。"
        "完了次第、直ちに報告と連絡をしてください。"
    )
    agents = ["乃木", "野崎", "黒須", "薫", "ドラム"]
    copies, registry = generate_canary_copies(canary_master, agents, document_id="OP-BALKA-2026")
    canary_dir = work / "canary_trap"
    canary_dir.mkdir(exist_ok=True)
    for agent, text in copies.items():
        (canary_dir / f"doc_{agent}.txt").write_text(text, encoding="utf-8")
    save_registry(registry, canary_dir / "canary_registry.json")

    # 「黒須」のコピーがゼロ幅文字を剥ぎ取られた状態で流出したシナリオを検証
    leaked_stripped = strip_zero_width(copies["黒須"])
    detection = identify_leaker(leaked_stripped, registry)
    print(f"[7/7] Canary Trap Leaker Detection (ZWC stripped simulation):")
    print(f"      Actual Leaker    : 黒須")
    print(f"      Identified Leaker: {detection.suspected_recipient} (Confidence={detection.confidence * 100:.1f}%)")
    print(f"      Details          : {detection.details}")

    usb_buf.wipe()
    print("\n" + "=" * 72)
    print("  DEMO COMPLETE! Launch the Black-Terminal GUI Burn Viewer with:")
    print(f'  python -m vivant.viewer_gui "{vivant_file}" --usb-key "{usb_info.path}"')
    print("  (Real PW: beppan-real-pass | Decoy/Duress PW: curry-decoy-pass)")
    print("=" * 72)
    return 0


# =============================================================================
# Argument Parser
# =============================================================================


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vivant",
        description="別班専用暗号ファイル規格 .vivant 統合ツールスイート (AES-256-GCM / Argon2id)",
    )
    parser.add_argument("--version", action="version", version=f"vivant-suite {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # --- seal ---
    p_seal = sub.add_parser("seal", aliases=["create"], help=".vivant 暗号コンテナを作成")
    p_seal.add_argument("-i", "--input", help="暗号化する入力ファイルパス")
    p_seal.add_argument("-t", "--text", help="暗号化するテキスト文字列")
    p_seal.add_argument("-o", "--output", required=True, help="出力 .vivant ファイルパス")
    p_seal.add_argument("-p", "--password", help="本物パスワード（省略時は安全に対話入力）")
    p_seal.add_argument("--filename", help="内部に記録するファイル名")
    p_seal.add_argument("--classification", default="TOP SECRET // BEPPAN", help="機密区分ラベル")
    p_seal.add_argument("--usb-key", help="結合するUSB鍵ファイル (.vivant_key)")
    p_seal.add_argument("--auto-usb", action="store_true", help="接続中のリムーバブルUSB鍵を自動結合")
    p_seal.add_argument("--decoy-input", help="ダミー/強要パスワード用の偽装ファイル")
    p_seal.add_argument("--decoy-text", help="ダミー/強要パスワード用の偽装テキスト")
    p_seal.add_argument("--decoy-password", help="ダミー/強要パスワード")
    p_seal.add_argument("--no-duress-wipe", action="store_true", help="強要パスワード入力時に本物領域を消去しない")
    p_seal.add_argument("--burn", action="store_true", help="閲覧後即時焼却 (Burn-After-Read) を有効化")
    p_seal.add_argument("--no-silent-destruct", action="store_true", help="誤試行上限時のサイレント自爆を無効化")
    p_seal.add_argument("--max-attempts", type=int, default=3, help="サイレント自爆までの最大誤試行回数 (デフォルト: 3)")
    p_seal.add_argument("--ttl", type=int, help="有効期限（秒）")
    p_seal.set_defaults(func=cmd_seal)

    # --- open ---
    p_open = sub.add_parser("open", aliases=["decrypt"], help=".vivant コンテナを復号")
    p_open.add_argument("input", help="復号する .vivant ファイル")
    p_open.add_argument("-o", "--output", help="出力先ファイル（省略時は標準出力）")
    p_open.add_argument("-p", "--password", help="パスワード（省略時は対話入力）")
    p_open.add_argument("--usb-key", help="USB鍵ファイルパス")
    p_open.add_argument("--auto-usb", action="store_true", help="接続中のリムーバブルUSB鍵を自動検出")
    p_open.add_argument("--no-burn", action="store_true", help="Burn-After-Read 焼却をスキップ（検証用）")
    p_open.add_argument("-v", "--verbose", action="store_true", help="メタデータや自爆ステータスを表示")
    p_open.set_defaults(func=cmd_open)

    # --- view ---
    p_view = sub.add_parser("view", help="黒端末風オンメモリ焼却GUIビューアを起動")
    p_view.add_argument("input", nargs="?", help="開く .vivant ファイル")
    p_view.add_argument("--usb-key", help="USB鍵ファイルパス")
    p_view.add_argument("--burn-seconds", type=int, default=30, help="焼却カウントダウン秒数")
    p_view.add_argument("--anti-capture", action="store_true", help="画面キャプチャ防止シールドを有効化")
    p_view.set_defaults(func=cmd_view)

    # --- inspect ---
    p_insp = sub.add_parser("inspect", help="エントロピー・シグネチャ等のフォレンジック解析（動画撮影用）")
    p_insp.add_argument("input", help="解析対象ファイル")
    p_insp.add_argument("--png", action="store_true", help="ポリグロットPNGとしてIEND境界を解析")
    p_insp.add_argument("--debug-envelope", action="store_true", help="ステルスエンベロープ内部構造を解説表示")
    p_insp.add_argument("--json", action="store_true", help="JSON形式で出力")
    p_insp.set_defaults(func=cmd_inspect)

    # --- stego ---
    p_stego = sub.add_parser("stego", help="PNGポリグロット & LSBステガノグラフィ操作")
    stego_sub = p_stego.add_subparsers(dest="stego_cmd", required=True)

    p_pe = stego_sub.add_parser("polyglot-embed", help="PNGのIEND直後に暗号データを無印連結")
    p_pe.add_argument("--cover", required=True, help="元PNG画像")
    p_pe.add_argument("--vivant", help="埋め込む .vivant ファイル")
    p_pe.add_argument("--text", help="ステルスブロブ化して埋め込むテキスト")
    p_pe.add_argument("-p", "--password", help="--text 使用時のパスワード")
    p_pe.add_argument("-o", "--output", required=True, help="出力PNGパス")

    p_px = stego_sub.add_parser("polyglot-extract", help="ポリグロットPNGから隠しデータを抽出")
    p_px.add_argument("input", help="ポリグロットPNG")
    p_px.add_argument("-o", "--output", help="抽出したバイナリの保存先")
    p_px.add_argument("--decrypt", action="store_true", help="ステルスブロブとして即座に復号表示")
    p_px.add_argument("-p", "--password", help="復号パスワード")

    p_le = stego_sub.add_parser("lsb-embed", help="RGB最下位ビット(LSB)へステガノグラフィ埋め込み")
    p_le.add_argument("--cover", required=True, help="元画像")
    p_le.add_argument("--vivant", help="埋め込む .vivant ファイル")
    p_le.add_argument("--text", help="ステルスブロブ化して埋め込むテキスト")
    p_le.add_argument("-p", "--password", help="--text 使用時のパスワード")
    p_le.add_argument("--bits", type=int, choices=[1, 2], default=1, help="チャネルあたりビット数 (1 or 2)")
    p_le.add_argument("--stego-key", default="", help="画素散布シード鍵（任意）")
    p_le.add_argument("--sequential", action="store_true", help="散布せず左上から順に埋め込む")
    p_le.add_argument("-o", "--output", required=True, help="出力PNGパス")

    p_lx = stego_sub.add_parser("lsb-extract", help="LSBステガノグラフィPNGからデータを抽出")
    p_lx.add_argument("input", help="ステガノグラフィPNG")
    p_lx.add_argument("--bits", type=int, choices=[1, 2], default=1, help="チャネルあたりビット数")
    p_lx.add_argument("--stego-key", default="", help="画素散布シード鍵")
    p_lx.add_argument("--sequential", action="store_true", help="順次埋め込みモードで抽出")
    p_lx.add_argument("-o", "--output", help="抽出データの保存先")
    p_lx.add_argument("--decrypt", action="store_true", help="ステルスブロブとして即座に復号表示")
    p_lx.add_argument("-p", "--password", help="復号パスワード")

    p_ld = stego_sub.add_parser("lsb-diff", help="元画像とLSB画像の差分解析＆255倍可視化PNG出力")
    p_ld.add_argument("--original", required=True, help="元画像PNG")
    p_ld.add_argument("--stego", required=True, help="LSB埋め込み済みPNG")
    p_ld.add_argument("-o", "--output", required=True, help="差分可視化PNG出力先")
    p_ld.add_argument("--amplify", type=int, default=255, help="差分増幅倍率 (デフォルト: 255)")
    p_ld.add_argument("--lsb-plane", help="LSBビットプレーン画像の出力先（任意）")
    p_stego.set_defaults(func=cmd_stego)

    # --- shamir ---
    p_sh = sub.add_parser("shamir", help="GF(2^8)上の (k, n) シャミア秘密分散法")
    sh_sub = p_sh.add_subparsers(dest="shamir_cmd", required=True)

    p_ss = sh_sub.add_parser("split", help="秘密データを (k, n) シェアに分散")
    p_ss.add_argument("-k", type=int, required=True, help="復元に必要な最小シェア数 k")
    p_ss.add_argument("-n", type=int, required=True, help="生成する総シェア数 n")
    p_ss.add_argument("--secret", help="分散する秘密文字列")
    p_ss.add_argument("--hex", help="分散する秘密バイト列(16進数)")
    p_ss.add_argument("--file", help="分散する秘密ファイル")
    p_ss.add_argument("--as-memo", action="store_true", help="各シェアを日本語『買い物メモ』形式で出力")
    p_ss.add_argument("--out-dir", help="シェアファイルの保存先ディレクトリ")

    p_sc = sh_sub.add_parser("combine", help="k個以上のシェアから元の秘密を復元")
    p_sc.add_argument("shares", nargs="+", help="シェア文字列またはシェアファイルパス")
    p_sc.add_argument("--from-memo", action="store_true", help="買い物メモ形式のシェアから復元")
    p_sc.add_argument("--as-hex", action="store_true", help="16進数として標準出力")
    p_sc.add_argument("-o", "--output", help="復元データの保存先ファイル")
    p_sh.set_defaults(func=cmd_shamir)

    # --- memokey ---
    p_mk = sub.add_parser("memokey", help="バイト列 ⇔ 日本語『買い物メモ』可逆変換（チェックサム付き）")
    mk_sub = p_mk.add_subparsers(dest="memo_cmd", required=True)

    p_me = mk_sub.add_parser("encode", help="バイト列を買い物メモに変換")
    p_me.add_argument("--hex", help="16進数バイト列")
    p_me.add_argument("--text", help="UTF-8文字列")
    p_me.add_argument("--file", help="バイナリファイル")
    p_me.add_argument("--title", default="【今週の買い物メモ】", help="メモ見出し")
    p_me.add_argument("--plain", action="store_true", help="数量などの自然な注記を付けない")
    p_me.add_argument("-o", "--output", help="保存先テキストファイル")

    p_md = mk_sub.add_parser("decode", help="買い物メモを元のバイト列に復号")
    p_md.add_argument("input", help="買い物メモファイルパス")
    p_md.add_argument("--as-text", action="store_true", help="UTF-8テキストとして表示")
    p_md.add_argument("-o", "--output", help="復元バイナリの保存先")
    p_mk.set_defaults(func=cmd_memokey)

    # --- canary ---
    p_cn = sub.add_parser("canary", help="カナリア・トラップ（ゼロ幅文字＋表記揺れによる漏洩元特定）")
    cn_sub = p_cn.add_subparsers(dest="canary_cmd", required=True)

    p_cg = cn_sub.add_parser("generate", help="配布先別の透かし文書群とレジストリを生成")
    p_cg.add_argument("-i", "--input", required=True, help="マスター機密文書(.txt)")
    p_cg.add_argument("--recipients", required=True, help="カンマ区切りの配布先一覧 (例: 乃木,野崎,黒須)")
    p_cg.add_argument("--doc-id", default="DOC-VIVANT-001", help="文書ID")
    p_cg.add_argument("--seed", default=None, help="生成シード")
    p_cg.add_argument("--out-dir", required=True, help="出力ディレクトリ")

    p_cd = cn_sub.add_parser("detect", help="漏洩文書から流出元を特定")
    p_cd.add_argument("--leaked", required=True, help="漏洩したテキストファイル")
    p_cd.add_argument("--registry", required=True, help="canary_registry.json パス")
    p_cn.set_defaults(func=cmd_canary)

    # --- usb ---
    p_usb = sub.add_parser("usb", help="USBデッドマンズスイッチ鍵管理")
    usb_sub = p_usb.add_subparsers(dest="usb_cmd", required=True)

    p_ui = usb_sub.add_parser("init", help="USBメモリへ .vivant_key を新規発行")
    p_ui.add_argument("target", help="USBドライブまたは保存先ディレクトリ/ファイル")
    p_ui.add_argument("--label", default="BEPPAN-TOKEN", help="トークンラベル")
    p_ui.add_argument("--force", action="store_true", help="既存鍵ファイルを上書き")

    usb_sub.add_parser("scan", help="接続中のリムーバブルドライブと .vivant_key を自動スキャン")
    p_usb.set_defaults(func=cmd_usb)

    # --- os ---
    p_os = sub.add_parser("os", help="Windows .vivant 拡張子・独自アイコン・ダブルクリック起動の登録/解除")
    os_sub = p_os.add_subparsers(dest="os_cmd", required=True)
    p_or = os_sub.add_parser("register", help="Windows HKCU へ .vivant 関連付けと独自アイコンを登録")
    p_or.add_argument("--icon", help="使用する .ico ファイルパス（省略時は自動生成）")
    os_sub.add_parser("unregister", help="Windows HKCU から .vivant 関連付けを解除")
    os_sub.add_parser("status", help="現在の関連付け登録状態を確認")
    p_os.set_defaults(func=cmd_os)

    # --- demo-prepare ---
    p_dp = sub.add_parser("demo-prepare", help="実機収録用デモ環境（.vivant/自爆コピー/まんじゅう/メモ鍵/カナリア）を一括生成")
    p_dp.add_argument("--out-dir", default="recording_demo", help="出力ディレクトリ (デフォルト: recording_demo)")
    p_dp.set_defaults(func=cmd_demo_prepare)

    # --- demo ---
    p_demo = sub.add_parser("demo", help="YouTube撮影用：全7機能の一括実演デモを生成・実行")
    p_demo.add_argument("--out-dir", default="demo_output", help="デモ出力ディレクトリ")
    p_demo.add_argument("--fast", action="store_true", help="テスト用高速Argon2idパラメータで実行")
    p_demo.set_defaults(func=cmd_demo)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (StegoError, ShamirError, MemoKeyError, UsbGuardError, OsRegisterError, ContainerError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
