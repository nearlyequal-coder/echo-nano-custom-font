#!/usr/bin/env python3
"""ECHO NANO 12x12px カスタムフォント「Font38」パッチ適用＋三重監査スクリプト

公式ファームウェア IMG の 12x12px フォントテーブル (PA) へ、自作フォント
JSON のビットマップ領域（各レコード先頭24バイト）のみを注入する。
幅バイト (byte24)・ヘッダ・ファイルサイズには一切触れない。

対応ファームウェア（入力 IMG はサイズ＋SHA-256 で自動判定し、
未知の IMG は安全のため拒否する）:
  - V2.0.0  NANOV200.IMG  PA_BASE = 0x15561C
  - V3.0.0  NANOV300.IMG  PA_BASE = 0x15817C
  ※ V2/V3 の PA テーブル内容は完全一致で、配置オフセットだけが
     +0x2B60 ずれている（検証済み）。

三重監査（自動検証）:
  (1) ファイルサイズ不変
  (2) 全差分が注入対象の bitmap 領域内
  (3) 幅バイト (byte24) の変化が 0

使い方:
  python3 scripts/patch_and_audit.py --orig NANOV200.IMG \
      --font font/font38_6727.json --out NANOV200_patched.IMG
  監査のみ（書き込みなし）: --audit-only を付ける。
Python 3.10+ / 標準ライブラリのみ。
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

# 検証済み公式 IMG: (サイズ, SHA-256) -> (版表示名, PA_BASE)
KNOWN_IMAGES = {
    (11_534_340, "e60ddde7ceae9c83f95db7710f4633a31cf72295d4821128274718dec16ff993"): (
        "V2.0.0 (NANOV200.IMG)",
        0x15561C,
    ),
    (11_534_340, "5970e2653fc098c6e85601f1a5701140fe9c23c2e58a2d022af749c86e342780"): (
        "V3.0.0 (NANOV300.IMG)",
        0x15817C,
    ),
}


def detect_firmware(orig: bytes) -> tuple[str, int]:
    """入力 IMG をサイズ＋SHA-256 で判定する。未知の IMG は拒否。"""
    key = (len(orig), hashlib.sha256(orig).hexdigest())
    if key not in KNOWN_IMAGES:
        raise SystemExit(
            "ERROR: 未知の IMG です（サイズ/SHA-256 が検証済み公式 FW と一致しません）。"
            f"\n  size={key[0]} sha256={key[1]}"
            "\n対応する公式 V2.0.0 / V3.0.0 の IMG を指定してください。安全のため処理を中止します。"
        )
    return KNOWN_IMAGES[key]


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


def patch_and_audit(
    orig_path: Path, font_json_path: Path, out_path: Path | None
) -> None:
    orig = orig_path.read_bytes()
    fw_name, pa_base = detect_firmware(orig)
    print(f"Firmware: {fw_name}  PA_BASE=0x{pa_base:06X}")

    patched = bytearray(orig)
    glyphs = json.loads(font_json_path.read_text(encoding="utf-8"))

    allowed_offsets: set[int] = set()
    width_offsets: set[int] = set()
    for ch, entry in glyphs.items():
        cp = ord(ch)
        rec_off = pa_base + cp * 32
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

    sha256 = hashlib.sha256(patched).hexdigest()
    print(f"Injected: {len(glyphs)} glyphs")
    print(f"Diff: {len(diff_offsets)} bytes (100% inside allowed bitmap areas)")
    print(f"Width byte (byte24) changes: {width_changed}")
    print(f"File size: {len(orig)} -> {len(patched)} bytes (unchanged)")
    print(f"SHA-256: {sha256}")

    if out_path is None:
        print("Audit only: no file written.")
    else:
        out_path.write_bytes(patched)
        print(f"Written: {out_path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="ECHO NANO Font38 patch + triple audit (V2/V3 auto-detect)")
    ap.add_argument("--orig", required=True, help="公式IMG (入力): NANOV200.IMG / NANOV300.IMG")
    ap.add_argument("--font", default="font/font38_6727.json", help="フォントJSON")
    ap.add_argument("--out", default=None, help="出力IMG（省略時は --audit-only と同じ）")
    ap.add_argument("--audit-only", action="store_true", help="監査のみ行い、ファイルは書き込まない")
    args = ap.parse_args()
    out = None if args.audit_only else (Path(args.out) if args.out else None)
    if out is None and not args.audit_only:
        print("note: --out が無いため監査のみ実行します", file=sys.stderr)
    patch_and_audit(Path(args.orig), Path(args.font), out)
