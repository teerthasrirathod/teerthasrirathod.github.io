#!/usr/bin/env python3
"""Convert any scanned handwritten PDF (blue/black ink on white paper)
into transparent WebP ink layers ready to drop onto teerthasrirathod.github.io.

Usage:
    python3 scripts/extract_ink.py input.pdf output_folder/
"""
import sys
from pathlib import Path
import numpy as np
from PIL import Image
import pypdfium2 as pdfium

def extract(pdf_path: Path, out_dir: Path, dpi: int = 200):
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf = pdfium.PdfDocument(str(pdf_path))
    stem = pdf_path.stem.lower().replace(" ", "-")
    for i, page in enumerate(pdf):
        img = page.render(scale=dpi / 72).to_pil().convert("RGB")
        arr = np.array(img, dtype=np.float32)
        h, w, _ = arr.shape
        r, g, b = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
        darkness = 255.0 - np.minimum(r, np.minimum(g, b))
        alpha = np.power(np.clip((darkness - 32.0) / 63.0, 0.0, 1.0), 0.85)
        out = np.zeros((h, w, 4), dtype=np.uint8)
        out[:, :, 0] = np.clip(r * 0.55, 10, 65).astype(np.uint8)
        out[:, :, 1] = np.clip(g * 0.65, 35, 105).astype(np.uint8)
        out[:, :, 2] = np.clip(b * 0.88, 95, 185).astype(np.uint8)
        out[:, :, 3] = (alpha * 255.0).astype(np.uint8)
        ys, xs = np.where(out[:, :, 3] > 20)
        if len(ys):
            pad = 24
            out = out[max(0, ys.min()-pad):min(h, ys.max()+pad),
                      max(0, xs.min()-pad):min(w, xs.max()+pad)]
        out_path = out_dir / f"{stem}-p{i+1}.webp"
        Image.fromarray(out, mode="RGBA").save(out_path, format="WEBP", quality=88, method=6)
        print(f"Wrote {out_path} ({out_path.stat().st_size/1024:.1f} KB)")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python3 scripts/extract_ink.py <input.pdf> <output_dir>")
        sys.exit(1)
    extract(Path(sys.argv[1]), Path(sys.argv[2]))
