"""Draws the app icon: a rounded tile with one block leaving a stack."""
import struct, zlib, os
here = os.path.dirname(os.path.abspath(__file__))
SS = 4
def rr(x, y, x0, y0, x1, y1, r):
    if not (x0 <= x <= x1 and y0 <= y <= y1): return False
    cx = min(max(x, x0 + r), x1 - r); cy = min(max(y, y0 + r), y1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r
BG, KEEP, OUT = (27, 32, 34), (120, 134, 137), (255, 107, 74)
def px(u, v):
    if not rr(u, v, .03, .03, .97, .97, .21): return None
    for x, y in ((.20, .56), (.20, .30), (.46, .56)):
        if rr(u, v, x, y, x + .22, y + .22, .05): return KEEP
    if rr(u, v, .56, .20, .82, .46, .06): return OUT
    return BG
def png(n):
    raw = b''
    for j in range(n):
        raw += b'\0'
        for i in range(n):
            a = [0, 0, 0, 0]
            for sj in range(SS):
                for si in range(SS):
                    c = px((i + (si + .5) / SS) / n, (j + (sj + .5) / SS) / n)
                    if c: a = [a[0] + c[0], a[1] + c[1], a[2] + c[2], a[3] + 1]
            k = a[3]
            raw += bytes([a[0] // k, a[1] // k, a[2] // k, 255 * k // (SS * SS)]) if k else b'\0' * 4
    ch = lambda t, d: struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d))
    return b'\x89PNG\r\n\x1a\n' + ch(b'IHDR', struct.pack('>IIBBBBB', n, n, 8, 6, 0, 0, 0)) + ch(b'IDAT', zlib.compress(raw, 9)) + ch(b'IEND', b'')
sizes = [16, 24, 32, 48, 64, 128, 256]
im = [png(s) for s in sizes]
off = 6 + 16 * len(im); d = struct.pack('<HHH', 0, 1, len(im))
for s, b in zip(sizes, im):
    d += struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32, len(b), off); off += len(b)
open(os.path.join(here, 'icon.ico'), 'wb').write(d + b''.join(im))
open(os.path.join(here, 'icon.png'), 'wb').write(im[-1])
open(os.path.join(here, '32x32.png'), 'wb').write(im[2])
open(os.path.join(here, '128x128.png'), 'wb').write(im[5])
