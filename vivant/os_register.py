"""Windows 向け `.vivant` 拡張子・独自アイコン・ダブルクリック起動の登録/解除モジュール.

管理者権限 (UAC) 不要で安全に動作する `HKEY_CURRENT_USER\\Software\\Classes` を使用し、
以下を一括登録・解除する:
- 拡張子 `.vivant` -> ProgID `Vivant.EncryptedContainer`
- 独自エンブレムアイコン (`assets/vivant.ico`)
- ダブルクリック起動 -> 黒端末風オンメモリ焼却GUIビューア (`pythonw.exe -m vivant.viewer_gui "%1"`)
- 右クリックコンテキストメニュー -> フォレンジック解析 (`vivant inspect`)
- 変更直後に `SHChangeNotify(SHCNE_ASSOCCHANGED)` を呼び出してエクスプローラのアイコンを即時更新
"""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path
from typing import Any, Optional, Union

EXTENSION = ".vivant"
PROG_ID = "Vivant.EncryptedContainer"
FRIENDLY_TYPE_NAME = "別班暗号コンテナ (.vivant)"

SHCNE_ASSOCCHANGED = 0x08000000
SHCNF_IDLIST = 0x0000


class OsRegisterError(Exception):
    """OS拡張子登録・解除の例外."""


def _default_icon_path() -> Path:
    return Path(__file__).resolve().parent.parent / "assets" / "vivant.ico"


def _resolve_python_gui_executable() -> Path:
    """GUI起動用の `pythonw.exe`（存在しなければ `sys.executable`）を返す."""
    exe = Path(sys.executable)
    if sys.platform == "win32" and exe.name.lower() == "python.exe":
        pythonw = exe.with_name("pythonw.exe")
        if pythonw.exists():
            return pythonw
    return exe


def _notify_shell_assoc_changed() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None)
    except Exception:
        pass


def _delete_reg_tree(root_key: Any, subkey: str) -> None:
    import winreg  # type: ignore[import-not-found]

    try:
        with winreg.OpenKey(root_key, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_reg_tree(root_key, f"{subkey}\\{child}")
        winreg.DeleteKey(root_key, subkey)
    except FileNotFoundError:
        pass


def ensure_icon_exists(icon_path: Optional[Union[str, Path]] = None) -> Path:
    """指定アイコンが無ければ `assets/generate_icon.py` を用いて自動生成する."""
    target = Path(icon_path) if icon_path is not None else _default_icon_path()
    if target.exists():
        return target.resolve()

    # 自動生成を試行
    assets_dir = Path(__file__).resolve().parent.parent / "assets"
    sys.path.insert(0, str(assets_dir))
    try:
        import generate_icon  # type: ignore[import-not-found]

        ico_path, _ = generate_icon.generate_icons(target.parent)
        return ico_path.resolve()
    finally:
        if str(assets_dir) in sys.path:
            sys.path.remove(str(assets_dir))


def register_vivant_association(
    icon_path: Optional[Union[str, Path]] = None,
    *,
    python_exe: Optional[Union[str, Path]] = None,
) -> dict[str, str]:
    """Windows の HKCU レジストリへ `.vivant` 拡張子・アイコン・GUI起動コマンドを登録する."""
    if sys.platform != "win32":
        raise OsRegisterError("OS file association registration is supported on Windows only")

    import winreg  # type: ignore[import-not-found]

    ico = ensure_icon_exists(icon_path)
    gui_py = Path(python_exe).resolve() if python_exe else _resolve_python_gui_executable().resolve()
    cli_py = Path(sys.executable).resolve()

    open_cmd = f'"{gui_py}" -m vivant.viewer_gui "%1"'
    inspect_cmd = f'cmd.exe /k ""{cli_py}" -m vivant.cli inspect "%1""'

    # 1. HKCU\Software\Classes\.vivant
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"Software\\Classes\\{EXTENSION}") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, PROG_ID)
        winreg.SetValueEx(key, "Content Type", 0, winreg.REG_SZ, "application/octet-stream")

    # 2. HKCU\Software\Classes\Vivant.EncryptedContainer
    base = f"Software\\Classes\\{PROG_ID}"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, FRIENDLY_TYPE_NAME)

    # 3. DefaultIcon
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base}\\DefaultIcon") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, f'"{ico}",0')

    # 4. shell\open\command (ダブルクリック起動)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base}\\shell\\open") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "別班焼却ビューアで復号 (&O)")
        winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, f'"{ico}",0')
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base}\\shell\\open\\command") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, open_cmd)

    # 5. shell\inspect\command (右クリック解析メニュー)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base}\\shell\\inspect") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "VIVANT フォレンジック解析 (&I)")
        winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, f'"{ico}",0')
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base}\\shell\\inspect\\command") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, inspect_cmd)

    _notify_shell_assoc_changed()

    return {
        "extension": EXTENSION,
        "prog_id": PROG_ID,
        "icon": str(ico),
        "open_command": open_cmd,
        "inspect_command": inspect_cmd,
    }


def unregister_vivant_association() -> dict[str, bool]:
    """Windows の HKCU レジストリから `.vivant` 関連付けをすべてクリーンに解除する."""
    if sys.platform != "win32":
        raise OsRegisterError("OS file association unregistration is supported on Windows only")

    import winreg  # type: ignore[import-not-found]

    _delete_reg_tree(winreg.HKEY_CURRENT_USER, f"Software\\Classes\\{EXTENSION}")
    _delete_reg_tree(winreg.HKEY_CURRENT_USER, f"Software\\Classes\\{PROG_ID}")
    _notify_shell_assoc_changed()
    return {"extension_removed": True, "prog_id_removed": True}


def check_registration_status() -> dict[str, Any]:
    """現在の Windows レジストリ登録状況を取得する."""
    if sys.platform != "win32":
        return {"supported": False, "registered": False}

    import winreg  # type: ignore[import-not-found]

    status: dict[str, Any] = {
        "supported": True,
        "registered": False,
        "prog_id": None,
        "icon": None,
        "open_command": None,
    }
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"Software\\Classes\\{EXTENSION}") as key:
            prog_id, _ = winreg.QueryValueEx(key, "")
            status["prog_id"] = prog_id
    except FileNotFoundError:
        return status

    base = f"Software\\Classes\\{status['prog_id']}"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{base}\\DefaultIcon") as key:
            status["icon"], _ = winreg.QueryValueEx(key, "")
    except FileNotFoundError:
        pass

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{base}\\shell\\open\\command") as key:
            status["open_command"], _ = winreg.QueryValueEx(key, "")
    except FileNotFoundError:
        pass

    status["registered"] = bool(status["prog_id"] == PROG_ID and status["open_command"])
    return status
