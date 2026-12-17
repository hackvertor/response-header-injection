#!/usr/bin/env python3
# Malformed compressed bodies vs Chrome's decoders. Writes a TSV of (case name, URL) where each URL makes
# raw_response_server.py return the raw response. Body = <stream> + TRAIL (simulated server text after the payload).
# Usage: gen_malformed_ce.py [out.tsv] [base URL, default http://127.0.0.1:8782]   (needs the `zstd` CLI for zstd cases)
import zlib, subprocess, os, struct
HTML = b"<script>document.title='RAN'</script>"
TRAIL = b"TRAILING-SERVER-TEXT <b>tail</b> & more \"quotes\" 'x' <p>end</p>"
def resp(ce, body): return b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: " + ce + b"\r\n\r\n" + body
def raw_deflate(data, final=True):
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    return co.compress(data) + co.flush(zlib.Z_FINISH if final else zlib.Z_SYNC_FLUSH)
def gz(data, flg=0, cm=8, footer=None, extra=b""):
    body = raw_deflate(data)
    ftr = footer if footer is not None else struct.pack("<II", zlib.crc32(data), len(data))
    return bytes([0x1f, 0x8b, cm, flg]) + b"\0\0\0\0\0\x03" + extra + body + ftr
def zstd(data, *args): return subprocess.run(["zstd", "-q", "-c", "--no-content-size", *args], input=data, capture_output=True).stdout
def zstd_blocks(frame):
    fhd = frame[4]; fcs_flag = fhd >> 6; single = (fhd >> 5) & 1; did = fhd & 3; chk = (fhd >> 2) & 1
    pos = 5 + (0 if single else 1) + [0, 1, 2, 4][did] + ([1 if single else 0, 2, 4, 8][fcs_flag])
    blocks = []
    while True:
        h = int.from_bytes(frame[pos:pos+3], "little"); last, btype, size = h & 1, (h >> 1) & 3, h >> 3
        blocks.append(pos); pos += 3 + (1 if btype == 1 else size)
        if last: break
    return blocks, chk, pos
def zstd_swallow(data, raw_size=100000):
    f = zstd(data, "--no-check"); blocks, _, end = zstd_blocks(f)
    lp = blocks[-1]; h = int.from_bytes(f[lp:lp+3], "little") & ~1     # clear Last_Block on our last block
    f = f[:lp] + h.to_bytes(3, "little") + f[lp+3:end]
    return f + ((raw_size << 3) | 0 | 1).to_bytes(3, "little")           # Raw_Block, last, size > remaining body
def bad_zlib_hdr_ok(s): return not ((s[0] & 0x0f) == 8 and ((s[0] << 8) | s[1]) % 31 == 0)
C = []
C.append(("gzip valid (control)",                           b"gzip", gz(HTML) + TRAIL))
C.append(("gzip wrong CRC/ISIZE footer",                    b"gzip", gz(HTML, footer=b"\xde\xad\xbe\xef\0\0\0\0") + TRAIL))
C.append(("gzip reserved FLG bits 0xE0",                    b"gzip", gz(HTML, flg=0xE0) + TRAIL))
C.append(("gzip FHCRC set, garbage header CRC",             b"gzip", gz(HTML, flg=0x02, extra=b"\x41\x41") + TRAIL))
C.append(("gzip CM=9 (not deflate)",                        b"gzip", gz(HTML, cm=9) + TRAIL))
s = raw_deflate(HTML + b"<!--" + b"a" * 2000 + b"-->")
C.append(("gzip truncated mid-stream (no TRAIL)",           b"gzip", (bytes([0x1f,0x8b,8,0]) + b"\0\0\0\0\0\3" + s)[: 10 + len(s) // 2]))
C.append(("gzip truncated + TRAIL",                         b"gzip", (bytes([0x1f,0x8b,8,0]) + b"\0\0\0\0\0\3" + s)[: 10 + len(s) // 2] + TRAIL))
C.append(("gzip non-final + stored LEN=FFFF swallow + TRAIL", b"gzip", bytes([0x1f,0x8b,8,0]) + b"\0\0\0\0\0\3" + raw_deflate(HTML, final=False) + b"\x00\xff\xff\x00\x00" + TRAIL))
C.append(("zlib wrong adler32",                             b"deflate", b"\x78\x9c" + raw_deflate(HTML) + b"\0\0\0\0" + TRAIL))
C.append(("zlib truncated before adler32 (no TRAIL)",       b"deflate", b"\x78\x9c" + raw_deflate(HTML)))
rd = raw_deflate(HTML); assert bad_zlib_hdr_ok(rd)
C.append(("raw deflate, no TRAIL",                          b"deflate", rd))
C.append(("raw deflate + TRAIL (control: expect fail)",     b"deflate", rd + TRAIL))
rdn = raw_deflate(HTML, final=False); assert bad_zlib_hdr_ok(rdn)
C.append(("raw deflate non-final + stored LEN=FFFF swallow + TRAIL", b"deflate", rdn + b"\x00\xff\xff\x00\x00" + TRAIL))
C.append(("zstd valid, no TRAIL",                           b"zstd", zstd(HTML)))
C.append(("zstd + TRAIL (control: expect fail)",            b"zstd", zstd(HTML) + TRAIL))
zc = zstd(HTML, "--check")
C.append(("zstd wrong content checksum",                    b"zstd", zc[:-4] + b"\0\0\0\0"))
zt = zstd(HTML + b"<!--" + b"a" * 3000 + b"-->", "--no-check", "-1")
C.append(("zstd truncated mid-frame",                       b"zstd", zt[: len(zt) - 5]))
C.append(("zstd raw-block swallow + TRAIL",                 b"zstd", zstd_swallow(HTML) + TRAIL))
big = HTML + b"<!--" + os.urandom(3000).hex().encode() + b"-->"
s2 = raw_deflate(big); g2 = bytes([0x1f,0x8b,8,0]) + b"\0\0\0\0\0\3" + s2
C.append(("gzip truncated: last 3 deflate bytes cut", b"gzip", g2[:-3]))
C.append(("gzip truncated: last 3 bytes cut + TRAIL", b"gzip", g2[:-3] + TRAIL))
z2 = zstd(big, "--no-check", "-1")
C.append(("zstd truncated: last 3 bytes cut", b"zstd", z2[:-3]))
C.append(("brotli: no encoder available (skipped)", b"identity", HTML))
import sys
OUT = sys.argv[1] if len(sys.argv) > 1 else "malformed_ce.tsv"
BASE = (sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8782").rstrip("/")
with open(OUT, "w") as f:
    for n, ce, body in C: f.write(f"{n}\t{BASE}/r/{resp(ce, body).hex()}\n")
print(len(C), "cases")
