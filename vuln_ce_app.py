# Mock app (127.0.0.1 only): reflected value at the START of a text/html body, HTML-escaped (& < > " '),
# raw bytes otherwise (q is percent-decoded to bytes). One header line injectable via h=.
#   /r?q=..&h=..           plain body
#   /r?q=..&h=..&gz=1      server gzips the body itself (Content-Encoding: gzip)
#   /r?...&noct=1          omit Content-Type
import http.server, sys, urllib.parse as u, gzip
ESC = {b"&": b"&amp;", b"<": b"&lt;", b">": b"&gt;", b'"': b"&quot;", b"'": b"&#39;"}
def esc(b): return b"".join(ESC.get(bytes([c]), bytes([c])) for c in b)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = u.urlsplit(self.path); q = u.parse_qs(p.query, keep_blank_values=True, encoding="latin-1")
        val = q.get("q", [""])[0].encode("latin-1")
        body = esc(val) + b"\n<p>Search results for the term above. Lorem ipsum dolor sit amet.</p><script>/*site js*/</script>\n" * 1
        hdrs = []
        if "noct" not in q: hdrs.append(("Content-Type", "text/html"))
        if "gz" in q:
            body = gzip.compress(body); hdrs.append(("Content-Encoding", "gzip"))
        for h in q.get("h", []):
            if "\r" in h or "\n" in h: continue
            k, _, v = h.partition(":"); hdrs.append((k.strip(), v.strip()))
        self.send_response(200)
        for k, v in hdrs: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
