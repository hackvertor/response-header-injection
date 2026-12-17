# Compression-based XSS through escaped reflections

Tools from the research post *"What damage can you do with response header injection?"*.

Research: https://portswigger.net/research/response-header-injection

The idea: if you can make a browser apply `Content-Encoding` to a response (by injecting the header, or because the
application already sends it), the page's HTML escaping is applied to the **compressed** bytes. A compressed stream
doesn't need to contain `<`, `>`, `"`, `'` or `&`: Huffman coding turns `<script>` into bit patterns. Chrome then
decompresses the body and renders the markup.

The technique works in Chrome, Firefox and Safari. The tools and demos here were developed and tested against Chromium 160.

## Why Chrome is a good target (`net/filter/`)

- **gzip:** the CRC/length footer is never checked, and everything after the stream is ignored.
- **brotli:** trailing data after the stream is ignored; no magic bytes, no checksum.
- **deflate:** if the body doesn't start with a valid zlib header, Chrome prepends a dummy `78 01` and decodes
  the body as **raw** deflate. The page's own fixed prefix is then part of the compressed stream.
- **Truncation:** gzip and deflate accept a stream that is cut off, so the adler32 is never checked.
- **Unknown encodings:** an unknown `Content-Encoding` value anywhere in the list disables decoding entirely.

## Tools

| File | What it does |
|---|---|
| `brotli_xss.py` | Pure-Python brotli (RFC 7932) encoder. Searches the format's free choices for a stream of the payload with no forbidden bytes. Verifies with Node's `zlib.brotliDecompressSync` when Node is installed. |
| `deflate_xss.py` | Raw-deflate payload generator for reflections **after a fixed prefix**. It decodes the page's prefix as deflate, completes the prefix's unfinished token, then searches payload spellings that keep every byte inside the allowed set. The final payload is verified the way Chrome decodes it. |
| `gen_ce_payload.py` | Quick gzip / raw-deflate / zlib payloads without `< > " ' &`, for reflections at the start of the body. |
| `gen_malformed_ce.py` | Test-case generator for how Chrome's decoders handle malformed data (wrong checksums, truncation, trailing junk, "swallow" tricks). |
| `raw_response_server.py` | Sends arbitrary raw HTTP responses (`/r/<hex>`), used with `gen_malformed_ce.py`. |
| `vuln_ce_app.py` | Mock vulnerable app: reflects `q` at the start of an HTML-escaped body; `h=` injects one header. |
| `cdp_dialog.py` | Loads a URL in headless Chrome over the DevTools pipe and reports any JavaScript dialog, or the document's network error. |
| `demo/php/` | Demo pages, one exploitable and two that are provably not (see below). |
| `demo/payloads.txt` | Known-good payloads. |

### `brotli_xss.py`
```
python3 brotli_xss.py                                         # <script>alert(1)</script>, avoids < > " ' &
python3 brotli_xss.py --payload "<img src=x onerror=alert(1)>" --avoid 3c3e222726 --format hex
python3 brotli_xss.py --utf8                                  # also require valid UTF-8 (see limitations)
```
Limitations:
- **The stream must be the first bytes of the body.** A leading `<` decodes as a metadata block with a reserved bit
  set, which every decoder rejects.
- **Short payloads always contain a NUL byte**, because brotli stores the decoded length in at least 16 bits.
- **The stream contains bytes >= 0x80**, so it won't survive PHP 8.1+ `htmlspecialchars`, which uses `ENT_SUBSTITUTE`.

### `deflate_xss.py`
```
python3 deflate_xss.py --probe 'http://127.0.0.1:8794/json_compact.php?x={X}'   # learns prefix/suffix via a marker
python3 deflate_xss.py --prefix '{"data":"' --suffix '"}\n'
```
How it works:
- **It continues the server's own stream.** The page's first byte must start a fixed-Huffman deflate block; `{` does
  (BFINAL=1, BTYPE=01).
- **It searches payload variants.** Bytes default to `0x00-0x7F` minus `< > " ' &`, which is exactly what
  `htmlspecialchars` leaves unchanged. In a run of 8-bit literal codes, bit 7 of every output byte comes from the
  same bit of every code, so the search varies the payload to fit. Its tools:
  - 9-bit junk bytes in free text, tag gaps and JS comments;
  - non-ASCII JS whitespace (U+00A0, U+2028);
  - template-literal line continuations;
  - tag/attribute case and separators;
  - copy instructions from a dictionary of chunks written into harmless free text;
  - `<img src onerror>` (an empty `src` fires the error event).
- **Runtime is about 25 minutes**, mostly in the copy-token step.

**Not every prefix works.** The tool tells you quickly when a page can't be exploited:
- `{` + newline (pretty-printed JSON): the newline decodes as end-of-block, then the checksum is read from the
  server's own text.
- `{"data": "` (space after the colon): the prefix ends in a copy whose distance is always too far back.
- Viable examples: `{"data":"`, `{"q":"`, `["`, `callback({"q":"`, `Result: `.

## Reproducing the demos
```
cd demo/php && php -S 127.0.0.1:8794          # json_compact.php is the exploitable page
python3 vuln_ce_app.py 8793                   # escaped reflection at the start of the body
CHROME=/path/to/chrome python3 cdp_dialog.py "http://127.0.0.1:8794/json_compact.php?x=<payload from demo/payloads.txt>"
# -> DIALOG alert '1'
```
Requirements:
- Python 3.8+ for everything.
- Optional, depending on what you run:
  - Node.js, for brotli verification;
  - the `zstd` CLI, for the zstd cases in `gen_malformed_ce.py`;
  - PHP, for the demo pages;
  - Chrome or Chromium, for `cdp_dialog.py`.

Use these tools only against systems you're authorised to test.
