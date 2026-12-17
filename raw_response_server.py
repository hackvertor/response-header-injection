#!/usr/bin/env python3
"""Tiny raw HTTP responder for decoder experiments (binds 127.0.0.1 only).
GET /r/<hex>  -> sends exactly bytes.fromhex(<hex>) (status line, headers and body) and closes the connection.
Usage: raw_response_server.py [port]   (default 8782)"""
import socket, sys, threading
def handle(c):
    try:
        req = b""; c.settimeout(3)
        while b"\r\n\r\n" not in req:
            d = c.recv(4096)
            if not d: break
            req += d
        path = req.split(b" ", 2)[1].decode("latin1") if req.count(b" ") >= 2 else "/"
        if path.startswith("/r/"):
            c.sendall(bytes.fromhex(path[3:].split("?")[0]))
        else:
            c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except Exception:
        pass
    finally:
        try: c.shutdown(socket.SHUT_RDWR)
        except Exception: pass
        c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 8782)); s.listen(50)
print(f"raw response server on 127.0.0.1:{s.getsockname()[1]}", flush=True)
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
