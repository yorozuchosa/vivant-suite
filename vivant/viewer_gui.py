"""黒端末風オンメモリ焼却 GUI ビューア (`tkinter` + `Pillow`).

特徴:
- 復号された平文（テキスト・画像・バイナリ）をディスクへ一切書き出さず、RAM上のみで描画する。
- Burn-After-Read 対応: コンテナを開いた瞬間にディスク上の元ファイルをサイレント焼却し、
  さらにカウントダウン満了・ウィンドウ終了・緊急焼却キー(ESC/F12)でRAM上の表示内容も
  ランダムノイズ演出とともに完全消去する。
- USB デッドマンズスイッチ連携: USB鍵で開いた場合、バックグラウンドでUSB鍵を常時監視し、
  USBメモリが抜かれた瞬間に強制ブラックアウト＆メモリ焼却を実行する。
- オプションの画面キャプチャ防止シールド (Windows `SetWindowDisplayAffinity`):
  デフォルトOFF（YouTube録画対応）、ボタンまたは `--anti-capture` でON切替可能。
"""

from __future__ import annotations

import argparse
import ctypes
import io
import os
import secrets
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Optional

from PIL import Image, ImageTk

from .container import (
    AuthenticationFailedError,
    ContainerError,
    ContainerExpiredError,
    ContainerTamperedError,
    DecryptedPayload,
    inspect_vivant,
    open_vivant,
    silent_destruct_vivant,
)
from .crypto_core import SecretBuffer
from .usb_guard import (
    UsbDeadMansSwitch,
    UsbGuardError,
    UsbKeyInfo,
    auto_load_usb_key,
    find_usb_keyfiles,
)

# ターミナルカラーパレット（黒×赤 VIVANT 基調）
BG_ROOT = "#060508"
BG_PANEL = "#100C10"
BG_INPUT = "#181217"
BORDER_COLOR = "#3A1820"
FG_PRIMARY = "#FF2E47"
FG_CYAN = "#E6E8EE"
FG_TEXT = "#EAECEF"
FG_DIM = "#887A80"
FG_AMBER = "#F2A83B"
FG_CRIMSON = "#FF223D"

FONT_MONO = ("Consolas", 10)
FONT_MONO_BOLD = ("Consolas", 10, "bold")
FONT_TITLE = ("Consolas", 13, "bold")
FONT_BIG = ("Consolas", 16, "bold")
FONT_CONTENT = ("Consolas", 11)

WDA_NONE = 0x00000000
WDA_EXCLUDEFROMCAPTURE = 0x00000011


def _set_window_capture_protection(root: tk.Tk, enabled: bool) -> bool:
    """Windows 10/11 の画面キャプチャ防止フラグを切り替える."""
    if sys.platform != "win32":
        return False
    try:
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        if not hwnd:
            hwnd = root.winfo_id()
        affinity = WDA_EXCLUDEFROMCAPTURE if enabled else WDA_NONE
        return bool(ctypes.windll.user32.SetWindowDisplayAffinity(hwnd, affinity))
    except Exception:
        return False


def _format_hex_dump(data: bytes, max_bytes: int = 8192) -> str:
    lines: list[str] = []
    view = data[:max_bytes]
    for offset in range(0, len(view), 16):
        chunk = view[offset : offset + 16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:08X}  {hex_part:<47}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} bytes truncated in preview)")
    return "\n".join(lines)


class VivantBurnViewerApp:
    """黒端末風オンメモリ焼却ビューア."""

    def __init__(
        self,
        target_path: Optional[Path] = None,
        *,
        usb_key_path: Optional[Path] = None,
        burn_seconds: int = 30,
        anti_capture: bool = False,
    ) -> None:
        self.target_path: Optional[Path] = target_path
        self.usb_key_path: Optional[Path] = usb_key_path
        self.burn_seconds = max(5, int(burn_seconds))
        self.anti_capture = anti_capture

        self.root = tk.Tk()
        self.root.title("BEPPAN // VIVANT ON-MEMORY BURN VIEWER")
        self.root.geometry("920x660")
        self.root.minsize(760, 520)
        self.root.configure(bg=BG_ROOT)

        self._set_window_icon()

        # 機密オンメモリ状態
        self._payload_buf: Optional[SecretBuffer] = None
        self._photo_ref: Optional[ImageTk.PhotoImage] = None
        self._watchdog: Optional[UsbDeadMansSwitch] = None
        self._usb_removed_event = threading.Event()
        self._usb_poll_job: Optional[str] = None
        self._countdown_job: Optional[str] = None
        self._remaining_sec: int = 0
        self._is_unlocked: bool = False
        self._is_purged: bool = False
        self._active_is_decoy: bool = False
        self._active_burn_flag: bool = False

        self._build_ui()
        self._bind_shortcuts()

        if self.target_path is not None:
            self._load_target_preview(self.target_path)
        self._refresh_usb_detection()

        if self.anti_capture:
            self.root.after(150, self._apply_anti_capture)

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _set_window_icon(self) -> None:
        ico_candidates = [
            Path(__file__).resolve().parent.parent / "assets" / "vivant.ico",
            Path.cwd() / "assets" / "vivant.ico",
        ]
        for ico in ico_candidates:
            if ico.exists():
                try:
                    self.root.iconbitmap(str(ico))
                    return
                except Exception:
                    pass

    def _build_ui(self) -> None:
        # === ヘッダーバー ===
        header = tk.Frame(self.root, bg=BG_PANEL, highlightbackground=BORDER_COLOR, highlightthickness=1)
        header.pack(fill=tk.X, padx=12, pady=(12, 8))

        left_hdr = tk.Frame(header, bg=BG_PANEL)
        left_hdr.pack(side=tk.LEFT, padx=12, pady=8)

        tk.Label(
            left_hdr,
            text="[ .VIVANT SECURE TERMINAL ] -- ENEMY OR ALLY? (敵か味方か、味方か敵か)",
            font=FONT_TITLE,
            fg=FG_PRIMARY,
            bg=BG_PANEL,
        ).pack(anchor=tk.W)

        self.sub_status_lbl = tk.Label(
            left_hdr,
            text="AES-256-GCM + ARGON2ID | ZERO-DISK ON-MEMORY ENGINE",
            font=("Consolas", 9),
            fg=FG_DIM,
            bg=BG_PANEL,
        )
        self.sub_status_lbl.pack(anchor=tk.W)

        right_hdr = tk.Frame(header, bg=BG_PANEL)
        right_hdr.pack(side=tk.RIGHT, padx=12, pady=8)

        self.shield_btn = tk.Button(
            right_hdr,
            text="CAPTURE SHIELD: OFF",
            font=("Consolas", 9, "bold"),
            fg=FG_DIM,
            bg=BG_INPUT,
            activebackground="#1E293B",
            activeforeground=FG_CYAN,
            relief=tk.FLAT,
            padx=10,
            pady=4,
            command=self._toggle_anti_capture,
        )
        self.shield_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.purge_btn = tk.Button(
            right_hdr,
            text="[ESC] EMERGENCY PURGE",
            font=("Consolas", 9, "bold"),
            fg=FG_CRIMSON,
            bg="#260A12",
            activebackground="#4A0F1F",
            activeforeground="#FFFFFF",
            relief=tk.FLAT,
            padx=10,
            pady=4,
            command=lambda: self.trigger_emergency_purge("OPERATOR EMERGENCY PURGE"),
        )
        self.purge_btn.pack(side=tk.LEFT)

        # === ターゲット & 認証パネル ===
        self.auth_frame = tk.Frame(
            self.root, bg=BG_PANEL, highlightbackground=BORDER_COLOR, highlightthickness=1
        )
        self.auth_frame.pack(fill=tk.X, padx=12, pady=(0, 8))

        # Row 1: ファイル選択
        row1 = tk.Frame(self.auth_frame, bg=BG_PANEL)
        row1.pack(fill=tk.X, padx=12, pady=(10, 4))
        tk.Label(row1, text="TARGET :", font=FONT_MONO_BOLD, fg=FG_CYAN, bg=BG_PANEL, width=10, anchor=tk.W).pack(
            side=tk.LEFT
        )
        self.file_var = tk.StringVar(value=str(self.target_path) if self.target_path else "")
        self.file_entry = tk.Entry(
            row1,
            textvariable=self.file_var,
            font=FONT_MONO,
            fg=FG_TEXT,
            bg=BG_INPUT,
            insertbackground=FG_PRIMARY,
            relief=tk.FLAT,
        )
        self.file_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8), ipady=4)
        tk.Button(
            row1,
            text="BROWSE",
            font=FONT_MONO_BOLD,
            fg=FG_CYAN,
            bg=BG_INPUT,
            activebackground="#1E293B",
            relief=tk.FLAT,
            padx=12,
            command=self._browse_file,
        ).pack(side=tk.LEFT)

        # Row 2: パスワード & USB鍵
        row2 = tk.Frame(self.auth_frame, bg=BG_PANEL)
        row2.pack(fill=tk.X, padx=12, pady=4)
        tk.Label(row2, text="PASSPHRASE", font=FONT_MONO_BOLD, fg=FG_PRIMARY, bg=BG_PANEL, width=10, anchor=tk.W).pack(
            side=tk.LEFT
        )
        self.pw_var = tk.StringVar()
        self.pw_entry = tk.Entry(
            row2,
            textvariable=self.pw_var,
            show="●",
            font=FONT_MONO,
            fg=FG_PRIMARY,
            bg=BG_INPUT,
            insertbackground=FG_PRIMARY,
            relief=tk.FLAT,
        )
        self.pw_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8), ipady=4)
        self.pw_entry.bind("<Return>", lambda _e: self._attempt_decrypt())

        self.decrypt_btn = tk.Button(
            row2,
            text="▶ DECRYPT IN RAM",
            font=FONT_MONO_BOLD,
            fg="#FFFFFF",
            bg="#C8192E",
            activebackground="#FF2E47",
            activeforeground="#FFFFFF",
            relief=tk.FLAT,
            padx=16,
            pady=4,
            command=self._attempt_decrypt,
        )
        self.decrypt_btn.pack(side=tk.LEFT)

        # Row 3: USB 鍵行
        row3 = tk.Frame(self.auth_frame, bg=BG_PANEL)
        row3.pack(fill=tk.X, padx=12, pady=(4, 10))
        tk.Label(row3, text="USB TOKEN:", font=FONT_MONO_BOLD, fg=FG_AMBER, bg=BG_PANEL, width=10, anchor=tk.W).pack(
            side=tk.LEFT
        )
        self.usb_var = tk.StringVar(value=str(self.usb_key_path) if self.usb_key_path else "")
        self.usb_entry = tk.Entry(
            row3,
            textvariable=self.usb_var,
            font=FONT_MONO,
            fg=FG_AMBER,
            bg=BG_INPUT,
            insertbackground=FG_AMBER,
            relief=tk.FLAT,
        )
        self.usb_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8), ipady=4)
        tk.Button(
            row3,
            text="SCAN USB",
            font=("Consolas", 9, "bold"),
            fg=FG_AMBER,
            bg=BG_INPUT,
            activebackground="#1E293B",
            relief=tk.FLAT,
            padx=10,
            command=self._refresh_usb_detection,
        ).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(
            row3,
            text="FILE",
            font=("Consolas", 9, "bold"),
            fg=FG_DIM,
            bg=BG_INPUT,
            activebackground="#1E293B",
            relief=tk.FLAT,
            padx=8,
            command=self._browse_usb_key,
        ).pack(side=tk.LEFT)

        # === テレメトリ & カウントダウンバー ===
        self.telemetry_frame = tk.Frame(
            self.root, bg=BG_PANEL, highlightbackground=BORDER_COLOR, highlightthickness=1
        )
        self.telemetry_frame.pack(fill=tk.X, padx=12, pady=(0, 8))

        self.status_banner = tk.Label(
            self.telemetry_frame,
            text="STATUS: STANDBY // SELECT A .VIVANT CONTAINER AND ENTER PASSPHRASE",
            font=FONT_MONO_BOLD,
            fg=FG_CYAN,
            bg=BG_PANEL,
            anchor=tk.W,
            padx=12,
            pady=6,
        )
        self.status_banner.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.timer_lbl = tk.Label(
            self.telemetry_frame,
            text="TTL: --:--",
            font=FONT_MONO_BOLD,
            fg=FG_DIM,
            bg=BG_PANEL,
            padx=12,
        )
        self.timer_lbl.pack(side=tk.RIGHT)

        # プログレスバー (Canvas)
        self.progress_canvas = tk.Canvas(self.root, height=6, bg="#0D1522", highlightthickness=0)
        self.progress_canvas.pack(fill=tk.X, padx=12, pady=(0, 8))
        self.progress_rect = self.progress_canvas.create_rectangle(0, 0, 0, 6, fill=FG_PRIMARY, width=0)

        # === コンテンツ表示エリア（オンメモリ） ===
        self.content_frame = tk.Frame(
            self.root, bg="#050406", highlightbackground=BORDER_COLOR, highlightthickness=1
        )
        self.content_frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

        self.text_widget = tk.Text(
            self.content_frame,
            font=FONT_CONTENT,
            fg=FG_TEXT,
            bg="#050406",
            insertbackground=FG_PRIMARY,
            selectbackground="#4D121D",
            relief=tk.FLAT,
            wrap=tk.WORD,
            padx=16,
            pady=14,
        )
        self.scrollbar = tk.Scrollbar(self.content_frame, command=self.text_widget.yview)
        self.text_widget.configure(yscrollcommand=self.scrollbar.set)
        self.scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.text_widget.pack(fill=tk.BOTH, expand=True)

        self.image_label = tk.Label(self.content_frame, bg="#04070C")

        self._write_terminal_text(
            "====================================================================\n"
            "  BEPPAN INTELLIGENCE DIVISION // .VIVANT ON-MEMORY BURN VIEWER\n"
            "====================================================================\n\n"
            "  [SECURITY PROTOCOLS]\n"
            "  - Standard Crypto : AES-256-GCM + Argon2id + HKDF-SHA256\n"
            "  - Zero-Disk I/O   : Decrypted payload resides strictly in RAM\n"
            "  - Silent Destruct : Wrong passphrases overwrite ciphertext in-place\n"
            "  - Dead Man Switch : Unplugging USB token triggers instant RAM purge\n\n"
            "  > Awaiting target container...\n",
            color=FG_DIM,
        )
        self.pw_entry.focus_set()

    def _bind_shortcuts(self) -> None:
        self.root.bind("<Escape>", lambda _e: self.trigger_emergency_purge("ESC EMERGENCY PURGE"))
        self.root.bind("<F12>", lambda _e: self.trigger_emergency_purge("F12 EMERGENCY PURGE"))

    def _apply_anti_capture(self) -> None:
        ok = _set_window_capture_protection(self.root, self.anti_capture)
        if self.anti_capture and ok:
            self.shield_btn.configure(text="CAPTURE SHIELD: ON", fg=FG_PRIMARY, bg="#09291E")
        else:
            self.anti_capture = False
            self.shield_btn.configure(text="CAPTURE SHIELD: OFF", fg=FG_DIM, bg=BG_INPUT)

    def _toggle_anti_capture(self) -> None:
        self.anti_capture = not self.anti_capture
        self._apply_anti_capture()

    def _browse_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Select .vivant encrypted container",
            filetypes=[("VIVANT Containers", "*.vivant"), ("All Files", "*.*")],
        )
        if chosen:
            self.target_path = Path(chosen)
            self.file_var.set(chosen)
            self._load_target_preview(self.target_path)

    def _browse_usb_key(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Select USB Hardware Key (.vivant_key)",
            filetypes=[("VIVANT USB Key", ".vivant_key;*.key;*"), ("All Files", "*.*")],
        )
        if chosen:
            self.usb_key_path = Path(chosen)
            self.usb_var.set(chosen)

    def _refresh_usb_detection(self) -> None:
        if self.usb_var.get().strip():
            return
        found = find_usb_keyfiles()
        if found:
            first = found[0]
            self.usb_key_path = first.path
            self.usb_var.set(str(first.path))
            self._set_status(
                f"USB TOKEN DETECTED: [{first.label}] FP={first.fingerprint} ({first.path})",
                FG_AMBER,
            )

    def _load_target_preview(self, path: Path) -> None:
        if not path.exists():
            self._set_status(f"ERROR: FILE NOT FOUND -> {path}", FG_CRIMSON)
            return
        try:
            report = inspect_vivant(path)
            self._set_status(
                f"LOADED: {path.name} | {report['size_bytes']} B | "
                f"ENTROPY: {report['shannon_entropy']:.4f} bits/B | SIGS: {report['detected_signatures'] or 'NONE'}",
                FG_CYAN,
            )
            self._write_terminal_text(
                f"[TARGET INSPECTION — RAW FORENSIC VIEW]\n"
                f"  File       : {path}\n"
                f"  Size       : {report['size_bytes']} bytes\n"
                f"  Entropy    : {report['shannon_entropy']:.6f} bits/byte (Ideal CSPRNG = 8.000)\n"
                f"  Chi-Square : {report['chi_square_uniformity']}\n"
                f"  Signatures : {report['detected_signatures'] or 'NONE (Zero Magic Bytes)'}\n"
                f"  Verdict    : {report['verdict']}\n"
                f"  Head (32B) : {report['head_hex']}\n\n"
                f"  > Enter passphrase and press [ENTER] to decrypt strictly in RAM.\n",
                color=FG_CYAN,
            )
        except Exception as exc:
            self._set_status(f"INSPECT ERROR: {exc}", FG_CRIMSON)

    def _set_status(self, text: str, color: str = FG_PRIMARY) -> None:
        self.status_banner.configure(text=text, fg=color)

    def _write_terminal_text(self, text: str, color: str = FG_PRIMARY) -> None:
        self.image_label.pack_forget()
        self.scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.text_widget.pack(fill=tk.BOTH, expand=True)
        self.text_widget.configure(state=tk.NORMAL, fg=color)
        self.text_widget.delete("1.0", tk.END)
        self.text_widget.insert("1.0", text)
        self.text_widget.configure(state=tk.DISABLED)

    def _attempt_decrypt(self) -> None:
        path_str = self.file_var.get().strip()
        if not path_str:
            self._set_status("ERROR: NO TARGET .VIVANT FILE SPECIFIED", FG_CRIMSON)
            return

        target = Path(path_str)
        self.target_path = target
        password = self.pw_var.get()
        # 入力欄のパスワードは即座にクリア
        self.pw_var.set("")

        usb_buf: Optional[SecretBuffer] = None
        usb_info: Optional[UsbKeyInfo] = None
        usb_str = self.usb_var.get().strip()

        if usb_str:
            try:
                usb_buf, usb_info = auto_load_usb_key(Path(usb_str))
            except UsbGuardError as exc:
                self._set_status(f"USB KEY ERROR: {exc}", FG_CRIMSON)
                return
        else:
            # 接続USBに鍵があれば自動ロード試行
            try:
                usb_buf, usb_info = auto_load_usb_key()
                self.usb_var.set(str(usb_info.path))
            except UsbGuardError:
                usb_buf = None
                usb_info = None

        self._set_status("DERIVING KEY VIA ARGON2ID + VERIFYING AES-256-GCM TAG...", FG_AMBER)
        self.root.update_idletasks()

        try:
            payload = open_vivant(
                target,
                password,
                usb_key=usb_buf,
                burn_on_open=True,  # Burn-After-Read 時は展開瞬間にディスク原本をサイレント焼却
            )
        except ContainerExpiredError as exc:
            self._set_status(
                f"ACCESS DENIED: CONTAINER EXPIRED {'[SILENTLY DESTROYED]' if exc.destroyed else ''}",
                FG_CRIMSON,
            )
            self._write_terminal_text(
                "\n  [!] CONTAINER TTL EXPIRED.\n"
                "  [!] CIPHERTEXT HAS BEEN PERMANENTLY OVERWRITTEN WITH CSPRNG NOISE.\n",
                color=FG_CRIMSON,
            )
            return
        except AuthenticationFailedError as exc:
            # サイレント自爆の美学：画面には一般的な認証エラーのみ表示（痕跡を悟らせない）
            self._set_status("ACCESS DENIED: あなたはヴィヴァンではありません。", FG_CRIMSON)
            self._flash_error()
            return
        except (ContainerTamperedError, ContainerError, FileNotFoundError) as exc:
            self._set_status(f"CONTAINER ERROR: {exc}", FG_CRIMSON)
            return
        finally:
            if usb_buf is not None:
                usb_buf.wipe()

        self._display_payload(payload, usb_info=usb_info)

    def _flash_error(self) -> None:
        orig_bg = self.telemetry_frame.cget("bg")
        self.telemetry_frame.configure(bg="#3A0A14")
        self.status_banner.configure(bg="#3A0A14")
        self.root.after(
            260,
            lambda: (
                self.telemetry_frame.configure(bg=orig_bg),
                self.status_banner.configure(bg=orig_bg),
            ),
        )

    def _display_payload(self, payload: DecryptedPayload, *, usb_info: Optional[UsbKeyInfo]) -> None:
        self._stop_monitors()
        if self._payload_buf is not None:
            self._payload_buf.wipe()

        self._payload_buf = SecretBuffer(payload.data)
        self._is_unlocked = True
        self._is_purged = False
        self._active_is_decoy = payload.is_decoy
        self._active_burn_flag = bool(payload.metadata.get("burn_after_read", False)) or payload.burned

        # USB デッドマンズスイッチ起動（スレッド安全な Event 経由でメインスレッドから焼却実行）
        if usb_info is not None and not payload.is_decoy:
            self._usb_removed_event.clear()
            self._watchdog = UsbDeadMansSwitch(
                usb_info.path,
                usb_info.fingerprint,
                on_removed=self._usb_removed_event.set,
                poll_interval_sec=0.15,
            )
            self._watchdog.start()
            self._schedule_usb_poll()

        # ステータス表示
        if payload.is_decoy:
            # 否認可能性 (Plausible Deniability): ダミー復号時はあえて平穏な標準表示にする
            self._set_status(f"OPENED: {payload.filename} ({len(payload.data)} bytes)", FG_TEXT)
        else:
            badges = [f"FILE: {payload.filename}", f"{len(payload.data)} B"]
            if payload.burned:
                badges.append("DISK COPY SHREDDED")
            if self._watchdog is not None:
                badges.append("USB DEADMAN: ARMED [SHRINE_DROP_KEY]")
            self._set_status("ACCESS GRANTED // F-MODE  |  " + " | ".join(badges), FG_PRIMARY)

        # ペイロード種別ごとのオンメモリ描画
        if payload.payload_type == "image":
            try:
                bio = io.BytesIO(bytes(self._payload_buf.data))
                pil_img = Image.open(bio)
                pil_img.thumbnail((840, 420), Image.Resampling.LANCZOS)
                self._photo_ref = ImageTk.PhotoImage(pil_img)
                self.text_widget.pack_forget()
                self.scrollbar.pack_forget()
                self.image_label.configure(image=self._photo_ref)
                self.image_label.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
            except Exception:
                self._write_terminal_text(_format_hex_dump(bytes(self._payload_buf.data)), color=FG_PRIMARY)
        elif payload.payload_type == "text":
            header_note = ""
            if not payload.is_decoy:
                classification = payload.metadata.get("classification", "TOP SECRET // BEPPAN")
                header_note = (
                    f"┌────────────────────────────────────────────────────────────────┐\n"
                    f"│ CLASSIFICATION : {classification:<45} │\n"
                    f"│ FILENAME       : {payload.filename:<45} │\n"
                    f"└────────────────────────────────────────────────────────────────┘\n\n"
                )
            text_color = FG_TEXT if payload.is_decoy else "#F4F6FA"
            self._write_terminal_text(header_note + payload.as_text(), color=text_color)
        else:
            self._write_terminal_text(
                f"[BINARY PAYLOAD IN RAM: {payload.filename} ({len(payload.data)} bytes)]\n\n"
                + _format_hex_dump(bytes(self._payload_buf.data)),
                color=FG_CYAN,
            )

        # カウントダウン焼却タイマー開始（ダミー時は自動焼却タイマーを走らせず自然に見せる）
        if not payload.is_decoy and self._active_burn_flag:
            self._start_countdown(self.burn_seconds)
        else:
            self.timer_lbl.configure(text="TTL: MANUAL", fg=FG_DIM)
            self._update_progress_bar(1.0, FG_CYAN if not payload.is_decoy else FG_DIM)

    def _start_countdown(self, seconds: int) -> None:
        self._remaining_sec = seconds
        self._tick_countdown()

    def _tick_countdown(self) -> None:
        if self._is_purged or not self._is_unlocked:
            return
        ratio = max(0.0, self._remaining_sec / max(1, self.burn_seconds))
        mins, secs = divmod(self._remaining_sec, 60)

        if self._remaining_sec <= 5:
            color = FG_CRIMSON
        elif self._remaining_sec <= 12:
            color = FG_AMBER
        else:
            color = FG_PRIMARY

        self.timer_lbl.configure(text=f"BURN IN: {mins:02d}:{secs:02d}", fg=color)
        self._update_progress_bar(ratio, color)

        if self._remaining_sec <= 0:
            self.trigger_emergency_purge("BURN-AFTER-READ COUNTDOWN EXPIRED")
            return

        self._remaining_sec -= 1
        self._countdown_job = self.root.after(1000, self._tick_countdown)

    def _update_progress_bar(self, ratio: float, color: str) -> None:
        width = max(1, self.progress_canvas.winfo_width())
        self.progress_canvas.coords(self.progress_rect, 0, 0, int(width * ratio), 6)
        self.progress_canvas.itemconfig(self.progress_rect, fill=color)

    def _schedule_usb_poll(self) -> None:
        if self._is_purged or not self._is_unlocked or self._watchdog is None:
            return
        if self._usb_removed_event.is_set():
            self._usb_removed_event.clear()
            self.trigger_emergency_purge("USB DEAD MAN'S SWITCH TRIGGERED — HARDWARE TOKEN REMOVED!")
            return
        self._usb_poll_job = self.root.after(100, self._schedule_usb_poll)

    def _stop_monitors(self) -> None:
        if self._usb_poll_job is not None:
            try:
                self.root.after_cancel(self._usb_poll_job)
            except Exception:
                pass
            self._usb_poll_job = None
        if self._countdown_job is not None:
            try:
                self.root.after_cancel(self._countdown_job)
            except Exception:
                pass
            self._countdown_job = None
        if self._watchdog is not None:
            self._watchdog.stop()
            self._watchdog = None

    def trigger_emergency_purge(self, reason: str = "EMERGENCY PURGE") -> None:
        """RAM 上の機密データを即座にゼロクリアし、画面を焼却演出で消去する."""
        self._stop_monitors()
        self._is_purged = True
        self._is_unlocked = False

        # 1. RAM バッファの即時ゼロクリア
        if self._payload_buf is not None:
            self._payload_buf.wipe()
            self._payload_buf = None
        self._photo_ref = None
        self.image_label.configure(image="")
        self.pw_var.set("")

        # 2. Burn-After-Read 対象で万一ファイルが残っていればディスク側もサイレント焼却
        if self._active_burn_flag and self.target_path is not None and self.target_path.exists():
            try:
                silent_destruct_vivant(self.target_path, wipe_entire_file=True)
            except Exception:
                pass

        # 3. 焼却グリッチ演出（3フレーム × 120ms -> 完了表示）
        self._set_status(f"⚠ {reason} // WIPING VOLATILE MEMORY...", FG_CRIMSON)
        self.timer_lbl.configure(text="PURGED", fg=FG_CRIMSON)
        self._update_progress_bar(0.0, FG_CRIMSON)
        self._animate_burn_glitch(frames_left=4, reason=reason)

    def _animate_burn_glitch(self, frames_left: int, reason: str) -> None:
        if frames_left > 0:
            noise_lines = [secrets.token_hex(32).upper() for _ in range(14)]
            self._write_terminal_text(
                f"  >>> OVERWRITING MEMORY PAGES [PASS {5 - frames_left}/4] <<<\n\n"
                + "\n".join("  " + line for line in noise_lines),
                color=FG_CRIMSON,
            )
            self.root.after(110, lambda: self._animate_burn_glitch(frames_left - 1, reason))
            return

        self._write_terminal_text(
            "\n"
            "  ╔══════════════════════════════════════════════════════════════╗\n"
            "  ║                  MEMORY ZEROIZED // PURGED                  ║\n"
            "  ╠══════════════════════════════════════════════════════════════╣\n"
            f"  ║  REASON : {reason:<50} ║\n"
            "  ║  RAM    : SecretBuffer zeroed via ctypes.memset             ║\n"
            "  ║  DISK   : Zero plaintext artifacts written                  ║\n"
            "  ╚══════════════════════════════════════════════════════════════╝\n",
            color=FG_CRIMSON,
        )

    def _on_close(self) -> None:
        self._stop_monitors()
        if self._payload_buf is not None:
            self._payload_buf.wipe()
            self._payload_buf = None
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def launch_viewer(
    file_path: Optional[str] = None,
    *,
    usb_key: Optional[str] = None,
    burn_seconds: int = 30,
    anti_capture: bool = False,
) -> None:
    app = VivantBurnViewerApp(
        target_path=Path(file_path) if file_path else None,
        usb_key_path=Path(usb_key) if usb_key else None,
        burn_seconds=burn_seconds,
        anti_capture=anti_capture,
    )
    app.run()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="BEPPAN .vivant On-Memory Burn Viewer")
    parser.add_argument("file", nargs="?", help="開く .vivant ファイルパス")
    parser.add_argument("--usb-key", help="USBハードウェア鍵ファイルパス (.vivant_key)")
    parser.add_argument("--burn-seconds", type=int, default=30, help="焼却カウントダウン秒数 (デフォルト: 30)")
    parser.add_argument("--anti-capture", action="store_true", help="画面キャプチャ防止シールドを有効化して起動")
    args = parser.parse_args(argv)

    launch_viewer(
        file_path=args.file,
        usb_key=args.usb_key,
        burn_seconds=args.burn_seconds,
        anti_capture=args.anti_capture,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
