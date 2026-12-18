"""独自エンブレムアイコン (vivant.ico / vivant.png) 生成スクリプト — 黒×赤 VIVANT テーマ.

1024x1024 の高解像度キャンバスに黒曜石ブラックの六角シールド・クリムゾンレッドの
タクティカルレティクル・白銀×鮮烈クリムゾンの幾何学「V」クレストを描画し、
Lanczos アンチエイリアス縮小で高精細な PNG とマルチサイズ Windows ICO を生成する。
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Union

from PIL import Image, ImageDraw, ImageFilter


def _regular_polygon(cx: float, cy: float, radius: float, sides: int, rotation_deg: float = -90.0) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(sides):
        angle = math.radians(rotation_deg + i * (360.0 / sides))
        pts.append((cx + radius * math.cos(angle), cy + radius * math.sin(angle)))
    return pts


def render_vivant_emblem(size: int = 1024) -> Image.Image:
    """黒と赤を基調とした高解像度 RGBA エンブレム画像をレンダリングする."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    cx = cy = size / 2.0

    # --- 1. 外側グロー（深紅のクリムゾン発光） ---
    glow_layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow_layer)
    outer_hex = _regular_polygon(cx, cy, size * 0.455, 6, rotation_deg=-90.0)
    gdraw.polygon(outer_hex, outline=(235, 28, 52, 180), fill=(220, 20, 44, 34))
    glow_layer = glow_layer.filter(ImageFilter.GaussianBlur(radius=size * 0.024))
    img = Image.alpha_composite(img, glow_layer)

    draw = ImageDraw.Draw(img)

    # --- 2. ベース六角シールド（漆黒オブシディアン） ---
    shield_outer = _regular_polygon(cx, cy, size * 0.445, 6, rotation_deg=-90.0)
    draw.polygon(shield_outer, fill=(9, 8, 11, 255))

    # 外枠クリムゾンレッド・メタリックトリム
    draw.line(shield_outer + [shield_outer[0]], fill=(235, 30, 52, 255), width=max(4, int(size * 0.020)), joint="curve")

    # 内側ベゼル六角形
    shield_inner = _regular_polygon(cx, cy, size * 0.392, 6, rotation_deg=-90.0)
    draw.polygon(shield_inner, fill=(18, 13, 17, 255))
    draw.line(shield_inner + [shield_inner[0]], fill=(108, 24, 36, 255), width=max(2, int(size * 0.008)), joint="curve")

    # --- 3. タクティカル照準リング（ダーククリムゾン＆シルバー） ---
    ring_r = size * 0.305
    draw.ellipse(
        (cx - ring_r, cy - ring_r, cx + ring_r, cy + ring_r),
        outline=(210, 34, 54, 130),
        width=max(2, int(size * 0.007)),
    )
    for deg in range(0, 360, 30):
        rad = math.radians(deg)
        inner_tick = ring_r * (0.89 if deg % 90 == 0 else 0.94)
        outer_tick = ring_r * (1.09 if deg % 90 == 0 else 1.03)
        p1 = (cx + inner_tick * math.cos(rad), cy + inner_tick * math.sin(rad))
        p2 = (cx + outer_tick * math.cos(rad), cy + outer_tick * math.sin(rad))
        color = (255, 48, 72, 240) if deg % 90 == 0 else (180, 184, 194, 130)
        draw.line([p1, p2], fill=color, width=max(2, int(size * 0.009)))

    # --- 4. メイン幾何学「V」別班クレスト（白銀外殻 × 鮮紅センターライン） ---
    v_outer = [
        (cx - size * 0.245, cy - size * 0.175),
        (cx - size * 0.140, cy - size * 0.175),
        (cx, cy + size * 0.135),
        (cx + size * 0.140, cy - size * 0.175),
        (cx + size * 0.245, cy - size * 0.175),
        (cx + size * 0.038, cy + size * 0.255),
        (cx - size * 0.038, cy + size * 0.255),
    ]
    draw.polygon(v_outer, fill=(242, 244, 248, 255))

    v_inner = [
        (cx - size * 0.198, cy - size * 0.175),
        (cx - size * 0.156, cy - size * 0.175),
        (cx, cy + size * 0.176),
        (cx + size * 0.156, cy - size * 0.175),
        (cx + size * 0.198, cy - size * 0.175),
        (cx + size * 0.016, cy + size * 0.224),
        (cx - size * 0.016, cy + size * 0.224),
    ]
    draw.polygon(v_inner, fill=(232, 28, 50, 255))

    # --- 5. 中央コア・ダイヤモンド（深紅×白光コア） ---
    core_cy = cy - size * 0.105
    d_w = size * 0.074
    d_h = size * 0.098
    diamond = [
        (cx, core_cy - d_h),
        (cx + d_w, core_cy),
        (cx, core_cy + d_h),
        (cx - d_w, core_cy),
    ]
    draw.polygon(diamond, fill=(255, 36, 62, 255))

    dot_r = size * 0.024
    draw.ellipse(
        (cx - dot_r, core_cy - dot_r, cx + dot_r, core_cy + dot_r),
        fill=(255, 240, 242, 255),
    )

    # --- 6. 上下コーナーのステータスバー ---
    bar_w = size * 0.15
    bar_h = size * 0.018
    draw.rounded_rectangle(
        (cx - bar_w / 2, cy - size * 0.34, cx + bar_w / 2, cy - size * 0.34 + bar_h),
        radius=bar_h / 2,
        fill=(240, 36, 60, 235),
    )
    draw.rounded_rectangle(
        (cx - bar_w * 0.38, cy + size * 0.31, cx + bar_w * 0.38, cy + size * 0.31 + bar_h),
        radius=bar_h / 2,
        fill=(235, 238, 245, 210),
    )

    return img


def generate_icons(output_dir: Union[str, Path, None] = None) -> tuple[Path, Path]:
    """`vivant.png` (512x512) およびマルチサイズ `vivant.ico` を生成してパスを返す."""
    out_dir = Path(output_dir) if output_dir is not None else Path(__file__).resolve().parent
    out_dir.mkdir(parents=True, exist_ok=True)

    master = render_vivant_emblem(1024)

    png_path = out_dir / "vivant.png"
    master.resize((512, 512), Image.Resampling.LANCZOS).save(png_path, format="PNG")

    ico_path = out_dir / "vivant.ico"
    ico_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    master.save(ico_path, format="ICO", sizes=ico_sizes)
    return ico_path, png_path


if __name__ == "__main__":
    ico, png = generate_icons()
    print(f"[OK] Generated ICO: {ico}")
    print(f"[OK] Generated PNG: {png}")
