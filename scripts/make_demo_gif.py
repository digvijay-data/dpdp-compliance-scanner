"""Stitch the dashboard screenshots into docs/screenshots/demo.gif."""

from pathlib import Path

from PIL import Image

SHOTS = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
ORDER = ["01_gaps", "02_gap_detail", "03_data_map", "04_find_person", "05_redact", "06_notice"]


def main(width: int = 1000) -> None:
    frames = []
    for name in ORDER:
        im = Image.open(SHOTS / f"{name}.png").convert("RGB")
        im = im.resize((width, int(im.height * width / im.width)), Image.LANCZOS)
        frames.append(im.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE))
    frames[0].save(SHOTS / "demo.gif", save_all=True, append_images=frames[1:], duration=2200, loop=0)
    print("wrote", SHOTS / "demo.gif")


if __name__ == "__main__":
    main()
