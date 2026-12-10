#!/usr/bin/env python3
"""ECHO NANO 12x12px カスタムフォント パッチ適用＋三重監査スクリプト

公式 NANOV200.IMG (FW V2.0.0) の 12x12px フォントテーブル (PA) へ、
自作フォントJSONのビットマップ領域（各レコード先頭24バイト）のみを注入する。
幅バイト (byte24)・ヘッダ・ファイルサイズには一切触れない。

三重監査（自動検証）:
  (1) ファイルサイズ不変
  (2) 全差分が注入対象の bitmap 領域内
  (3) 幅バイト (byte24) の変化が 0

使い方:
  python3 scripts/patch_and_audit.py --orig NANOV200_orig.IMG \
      --font font/echo_nano_font_797.json --out NANOV200.IMG
引数を省略した場合は記事掲載版と同じ固定ファイル名で動作する。
Python 3.10+ / 標準ライブラリのみ。
"""
import argparse
import hashlib
import json
from pathlib import Path

PA_BASE = 0x15561C  # 12x12 BMP線形テーブル開始オフセット


def encode_12x12(rows: list[str]) -> bytes:
    """12x12 ('.'=0, '#'=1) を 24byte (12行 x u16 BE, MSB-first) に変換"""
    buf = bytearray()
    for row in rows:
        val = 0
        for col, ch in enumerate(row):
            if ch == "#":
                val |= 1 << (15 - col)
        buf.extend(val.to_bytes(2, "big"))
    return bytes(buf)


def patch_and_audit(orig_path: Path, font_json_path: Path, out_path: Path) -> None:
    orig = orig_path.read_bytes()
    patched = bytearray(orig)
    glyphs = json.loads(font_json_path.read_text(encoding="utf-8"))

    allowed_offsets: set[int] = set()
    width_offsets: set[int] = set()
    for ch, entry in glyphs.items():
        cp = ord(ch)
        rec_off = PA_BASE + cp * 32
        byte24 = orig[rec_off + 24]
        assert byte24 >= 130, f"{ch} (U+{cp:04X}) has no active PA record (byte24={byte24})"

        official_cap = byte24 - 130
        rows = entry["rows"]
        cols = [x for r in rows for x, c in enumerate(r) if c == "#"]
        assert cols and max(cols) <= official_cap, f"{ch}: max_col exceeds official cap {official_cap}"

        # 先頭24バイト(bitmap)のみを上書きし、byte24..31には一切触れない
        patched[rec_off : rec_off + 24] = encode_12x12(rows)
        allowed_offsets.update(range(rec_off, rec_off + 24))
        width_offsets.add(rec_off + 24)

    # 三重監査: (1)サイズ不変 (2)全差分が許可bitmap領域内 (3)幅バイト変化0
    assert len(patched) == len(orig), "File size changed!"
    diff_offsets = [i for i, (a, b) in enumerate(zip(orig, patched)) if a != b]
    out_of_bounds = [i for i in diff_offsets if i not in allowed_offsets]
    assert not out_of_bounds, f"Unexpected diff outside bitmap: {out_of_bounds[:10]}"
    width_changed = sum(1 for o in width_offsets if patched[o] != orig[o])
    assert width_changed == 0, "Width byte (byte24) changed!"

    out_path.write_bytes(patched)
    sha256 = hashlib.sha256(patched).hexdigest()
    print(f"Injected: {len(glyphs)} glyphs")
    print(f"Diff: {len(diff_offsets)} bytes (100% inside allowed bitmap areas)")
    print(f"Width byte (byte24) changes: {width_changed}")
    print(f"File size: {len(orig)} -> {len(patched)} bytes (unchanged)")
    print(f"SHA-256: {sha256}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="ECHO NANO font patch + triple audit")
    ap.add_argument("--orig", default="NANOV200_orig.IMG", help="公式IMG (入力)")
    ap.add_argument("--font", default="echo_nano_font_797.json", help="フォントJSON")
    ap.add_argument("--out", default="NANOV200_patched.IMG", help="出力IMG")
    args = ap.parse_args()
    patch_and_audit(Path(args.orig), Path(args.font), Path(args.out))
