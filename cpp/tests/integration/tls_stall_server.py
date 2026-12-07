"""A TLS server that completes the handshake and then never reads (for tls_stall_tests.cpp).

Prints its port on one line, then keeps the connection open for `--hold` seconds.
"""
import argparse
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--hold", type=float, default=60)
args = parser.parse_args()

with tempfile.TemporaryDirectory() as tmp:
    key, cert = Path(tmp, "k.pem"), Path(tmp, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Small buffers: the client's send queue fills quickly
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    print(listener.getsockname()[1], flush=True)
    raw, _ = listener.accept()
    tls = context.wrap_socket(raw, server_side=True)
    time.sleep(args.hold)
    tls.close()
