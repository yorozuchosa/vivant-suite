# vivant-suite — 別班専用暗号ファイル規格 `.vivant`

YouTube の技術解説・実証動画向けに設計された、架空の秘密諜報組織が実務で運用する想定の独自暗号ファイル規格 **`.vivant`** と、その関連ツール一式（CLI・黒端末風オンメモリ焼却 GUI ビューア・Windows 独自アイコン登録・動画撮影用フォレンジック解析ツール）です。

> **暗号設計原則（オレオレ暗号禁止）**
> 暗号プリミティブは一切自作せず、現行の標準暗号ライブラリのみを採用しています。
> - **認証付き共通鍵暗号**: AES-256-GCM (`cryptography`)
> - **パスワード鍵導出**: Argon2id (`argon2-cffi`, 標準 64 MiB / t=3 / p=4)
> - **鍵結合・ドメイン分離**: HKDF-SHA256 (`cryptography`)
> - **乱数生成**: OS CSPRNG (`secrets.token_bytes`)

---

## 主な7つの機能

1. **Core Stealth Blob & `.vivant` コンテナ (`crypto_core.py` / `container.py`)**
   - 平文マジックバイト・平文ヘッダを一切排除し、先頭から末尾までシャノンエントロピー `≈ 7.99 bits/byte` の完全ノイズに擬態。
   - **否認可能性 (Plausible Deniability)**: 本物パスワードと別にダミー／強要パスワードを設定可能。強要パスワードを入力すると無害なダミー文書を自然に開きつつ、裏側で本物暗号領域をサイレント消滅させます。
   - **サイレント自爆 (Silent Self-Destruct)**: 誤パスワードが上限回数（既定3回）を超過、または有効期限切れ・Burn-After-Read 発動時に、**ファイルサイズと高エントロピーを維持したまま**本物暗号領域を CSPRNG 乱数でインプレース上書きし、数学的に復元不能にします。
   - **安全ゼロクリア (`SecretBuffer` / `secure_zero`)**: 鍵マテリアルや平文バッファを `bytearray` + `ctypes.memset` で使用直後にゼロクリア。
2. **画像擬態：PNGポリグロット & LSBステガノグラフィ (`stego.py`)**
   - **PNGポリグロット**: PNG の `IEND` チャンク直後に無印で暗号ブロブを連結。通常の画像ビューアで完全に正常表示されます。
   - **LSBステガノグラフィ**: RGB 画素の最下位ビット（1〜2bit）へ決定論的乱数順列で画像全体に均一散布して埋め込み。
   - **YouTube 解説用 差分可視化**: 255倍増幅差分 PNG、LSB ビットプレーン画像、PSNR / MSE / 変更画素率レポートを出力。
3. **GF(2⁸) 上の (k, n) シャミア秘密分散法 (`shamir.py`)**
   - AES と同一の既約多項式 `x^8 + x^4 + x^3 + x + 1 (0x11B)` 上の任意しきい値 `(k, n)` 秘密分散。
   - `k` 個以上のシェアで完全復元、`k-1` 個以下からは情報理論的に 0 bit しか漏洩しません。
4. **バイト列 ⇔ 日本語「買い物メモ」可逆変換 (`memokey.py`)**
   - 重複なしの日常スーパー買い物辞書 256 語（1バイト = 1品目）＋ 16-bit SHA-256 チェックサムにより、暗号鍵やシャミアのシェアを自然な「買い物メモ」へ完全可逆変換。1品目でも書き間違え・順番入替があれば即座に検知します。
5. **カナリア・トラップ (`canary.py`)**
   - **Layer 1 (ゼロ幅文字透かし)**: `U+200B / U+200C / U+200D / U+2060` による不可視IDを複数箇所に冗長埋め込み（コピペ流出を即特定）。
   - **Layer 2 (日本語表記揺れ・類義語フィンガープリント)**: 「確認/チェック」「至急/大至急」「すべて/全て」などの組み合わせを配布先ごとに一意割り当て（ゼロ幅文字除去やスマホ撮影・手打ち転記でも漏洩元を特定）。
6. **USB デッドマンズスイッチ (`usb_guard.py`)**
   - 物理 USB メモリ（またはテスト用仮想ディレクトリ）上の 256-bit 鍵ファイル `.vivant_key` を自動検出し、HKDF-SHA256 でパスワード鍵と暗号結合。
   - GUI 閲覧中に USB メモリが抜かれた瞬間に監視スレッドが反応し、画面を強制ブラックアウト＆メモリ完全焼却。
7. **黒端末風オンメモリ焼却 GUI ビューア & Windows 独自アイコン登録 (`viewer_gui.py` / `os_register.py` / `assets/generate_icon.py`)**
   - 復号されたテキスト・画像・バイナリをディスクへ一切書き出さず RAM 上のみで描画。
   - カウントダウン焼却・`ESC`/`F12` 緊急焼却グリッチ演出・オプションの画面キャプチャ防止シールド（既定 OFF で録画対応）。
   - 管理者権限不要の `HKCU\Software\Classes` 登録により、Windows エクスプローラ上で `.vivant` に独自エンブレムアイコンを表示し、ダブルクリックで焼却ビューアを起動可能。

---

## セットアップ

```powershell
cd vivant-suite
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

独自エンブレムアイコンの生成（`assets/vivant.ico` & `assets/vivant.png`）:

```powershell
python assets/generate_icon.py
```

---

## クイックスタート（YouTube 撮影用ワンコマンドデモ）

全7機能を一括実行し、`demo_output/` に検証用ファイル・差分可視化画像・買い物メモシェア・カナリア文書・焼却ビューア用 `.vivant` コンテナを生成します。

```powershell
python -m vivant.cli demo --out-dir demo_output
```

生成された `.vivant` を黒端末風オンメモリ焼却 GUI ビューアで開く:

```powershell
python -m vivant.viewer_gui demo_output\mission_balka.vivant --usb-key demo_output\virtual_usb\.vivant_key
```

---

## 主な CLI コマンド例

```powershell
# 1. USB鍵発行 & .vivant コンテナ作成（ダミー文書・焼却・3回失敗でサイレント自爆）
python -m vivant.cli usb init E:\ --label BEPPAN-01
python -m vivant.cli seal -t "極秘指令: 02:30に合流せよ" -o mission.vivant --auto-usb --burn --max-attempts 3 --decoy-text "今夜の買い物: カレーの材料"

# 2. フォレンジック解析（エントロピー ≈ 7.99 / マジックバイト皆無を実証）
python -m vivant.cli inspect mission.vivant

# 3. 復号 / GUIビューア起動
python -m vivant.cli open mission.vivant --auto-usb
python -m vivant.cli view mission.vivant

# 4. PNGポリグロット & LSBステガノグラフィ＋255倍差分可視化
python -m vivant.cli stego polyglot-embed --cover photo.png --vivant mission.vivant -o disguised.png
python -m vivant.cli stego lsb-embed --cover photo.png --text "極秘メッセージ" -o lsb.png
python -m vivant.cli stego lsb-diff --original photo.png --stego lsb.png -o diff_x255.png --lsb-plane plane.png

# 5. (3, 5) シャミア秘密分散 -> 買い物メモ鍵として配布・復元
python -m vivant.cli shamir split -k 3 -n 5 --secret "BEPPAN-MASTER-KEY-2026" --as-memo --out-dir memos
python -m vivant.cli shamir combine memos\share_1_memo.txt memos\share_3_memo.txt memos\share_5_memo.txt --from-memo

# 6. カナリア・トラップ生成＆漏洩元特定
python -m vivant.cli canary generate -i secret.txt --recipients "乃木,野崎,黒須,薫" --out-dir canary_out
python -m vivant.cli canary detect --leaked leaked.txt --registry canary_out\canary_registry.json

# 7. Windows .vivant 拡張子・独自アイコン・ダブルクリック起動の登録 / 解除（管理者権限不要）
python -m vivant.cli os register
python -m vivant.cli os status
python -m vivant.cli os unregister
```

---

## 自動テスト実行

全7機能（改ざん検知・サイレント自爆後の復元不可検証・ポリグロット＆LSB・GF(2⁸)シャミア・買い物メモ誤記検知・カナリア2層特定・USBデッドマンズスイッチ・アイコン生成）を検証します。

```powershell
pytest -v tests/test_all.py
```
