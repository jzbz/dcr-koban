#!/bin/sh
# Re-render the PNG icons and Windows .ico from the SVG emblem.
# Run after changing packaging/icons/pw.dcr.Koban.svg.
#
# The PNGs are committed rather than generated at build time because Flathub
# builds offline and its AppStream step needs raster icons without an SVG loader.
set -eu
cd "$(dirname "$0")/icons"

for size in 16 24 32 48 64 128 256 512 1024; do
    rsvg-convert -w "$size" -h "$size" pw.dcr.Koban.svg \
        -o "pw.dcr.Koban-$size.png"
done
echo "rendered 16 to 1024 px icons from pw.dcr.Koban.svg"

python3 - <<'ICO'
import struct
sizes = [16, 24, 32, 48, 64, 128, 256]
imgs = [(s, open(f"pw.dcr.Koban-{s}.png", "rb").read()) for s in sizes]
head = struct.pack("<HHH", 0, 1, len(imgs))
offset = 6 + 16 * len(imgs)
entries, blobs = b"", b""
for s, blob in imgs:
    entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32,
                           len(blob), offset + len(blobs))
    blobs += blob
open("pw.dcr.Koban.ico", "wb").write(head + entries + blobs)
ICO
echo "packed pw.dcr.Koban.ico with 7 sizes"
