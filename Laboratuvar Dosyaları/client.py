import socket
import time

HOST = "127.0.0.1"
PORT = 5001

t0 = time.perf_counter()
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    t1 = time.perf_counter()
    s.sendall(b"MERHABA")
    resp = s.recv(1024)

handshake_ms = (t1 - t0) * 1000
print(f"Baglanti kuruldu! El sikisma suresi: {handshake_ms:.3f} ms | Yanit: {resp.decode()}")
