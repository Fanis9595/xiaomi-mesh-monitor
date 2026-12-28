"""Φτιάχνει το diktyo.ico (μπλε-γκρι στρογγυλεμένο τετράγωνο με λευκό σήμα Wi-Fi), μόνο με τη βασική Python."""
import math
import pathlib
import struct
import zlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "diktyo.ico"
BG = (0x06, 0x0A, 0x0F)
FG = (0x22, 0xD8, 0xFF)      # κυανό HUD


def png(size: int) -> bytes:
    rows = []
    c = size / 2
    rad = size * 0.22
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            # στρογγυλεμένο τετράγωνο
            dx = max(abs(x + 0.5 - c) - (c - rad), 0)
            dy = max(abs(y + 0.5 - c) - (c - rad), 0)
            inside = math.hypot(dx, dy) <= rad
            a = 255 if inside else 0
            r, g, b = BG
            if inside:
                # τόξα Wi-Fi με κέντρο λίγο κάτω από τη μέση
                ox, oy = c, size * 0.74
                dist = math.hypot(x + 0.5 - ox, y + 0.5 - oy)
                ang = math.degrees(math.atan2(oy - (y + 0.5), x + 0.5 - ox))
                white = False
                if dist <= size * 0.075:
                    white = True
                elif 45 <= ang <= 135:
                    for k in (0.21, 0.34, 0.47):
                        if abs(dist - size * k) <= size * 0.045:
                            white = True
                if white:
                    r, g, b = FG
                # λεπτό κυανό περίγραμμα
                if math.hypot(dx, dy) > rad - max(1.0, size * 0.03) or (dx == 0 and dy == 0 and min(x, y, size - 1 - x, size - 1 - y) < max(1, size * 0.03)):
                    r, g, b = FG
            row += bytes((r, g, b, a))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def main() -> None:
    sizes = [16, 24, 32, 48, 64, 128, 256]
    imgs = [png(s) for s in sizes]
    head = struct.pack("<HHH", 0, 1, len(sizes))
    off = 6 + 16 * len(sizes)
    dirs = b""
    for s, im in zip(sizes, imgs):
        dirs += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(im), off)
        off += len(im)
    OUT.write_bytes(head + dirs + b"".join(imgs))
    print("ok", OUT)


if __name__ == "__main__":
    main()
