import struct

def recv_exact(sock, n):
    # Receive exactly n bytes from the socket (TCP is stream-based)
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError("Socket closed")
        data += part
    return data

def send_with_size(sock, data: bytes):
    # Prefix the message with its length (4 bytes, big-endian)
    sock.sendall(struct.pack("!I", len(data)) + data)

def recv_by_size(sock) -> bytes:
    # Read message length, then read the full payload
    size_data = recv_exact(sock, 4)
    size = struct.unpack("!I", size_data)[0]
    return recv_exact(sock, size)
