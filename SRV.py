import socket
import struct
import threading
import time
import io
import ctypes

from mss import mss
from PIL import Image

from tcp_by_size import send_with_size, recv_by_size
from DH_Utils import (
    dh_generate_private, dh_generate_public,
    dh_compute_shared, derive_aes_key
)
from CryptoUtil import CryptoUtils

# Message types
TYPE_DH_A   = 10
TYPE_DH_B   = 11
TYPE_VIDEO  = 1
TYPE_MOUSE  = 2

# Mouse button bitmask
BTN_LEFT  = 1
BTN_RIGHT = 2

user32 = ctypes.windll.user32

# Windows mouse events
MOUSEEVENTF_LEFTDOWN  = 0x0002
MOUSEEVENTF_LEFTUP    = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP   = 0x0010


class SessionState:
    def __init__(self):
        # Shared flag to stop threads cleanly
        self.running = True


def dh_handshake_server(sock):
    # Generate DH private/public values
    a = dh_generate_private()
    A = dh_generate_public(a)

    # Send server public key
    send_with_size(
        sock,
        bytes([TYPE_DH_A]) + A.to_bytes((A.bit_length() + 7) // 8, "big")
    )

    # Receive client public key
    data = recv_by_size(sock)
    if data[0] != TYPE_DH_B:
        raise ConnectionError("DH failed")

    B = int.from_bytes(data[1:], "big")

    # Compute shared secret and derive AES key
    shared = dh_compute_shared(B, a)
    return CryptoUtils(derive_aes_key(shared))


def send_encrypted(sock, crypto, msg_type, payload):
    # Encrypt payload and send with framing
    send_with_size(sock, bytes([msg_type]) + crypto.encrypt(payload))


def screen_loop(sock, crypto, state):
    # Capture and send server screen
    sct = mss()
    mon = sct.monitors[1]
    w = mon["width"]
    h = mon["height"]

    while state.running:
        shot = sct.grab(mon)
        img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")

        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=55)

        payload = struct.pack("!HH", w, h) + buf.getvalue()
        send_encrypted(sock, crypto, TYPE_VIDEO, payload)

        time.sleep(1 / 12)  # limit FPS


def control_loop(sock, crypto, state):
    # Receive mouse commands and apply them locally
    last_buttons = 0

    while state.running:
        data = recv_by_size(sock)
        payload = crypto.decrypt(data[1:])

        x, y, buttons = struct.unpack("!HHB", payload)
        user32.SetCursorPos(x, y)

        # Handle mouse button transitions
        if (buttons & BTN_LEFT) and not (last_buttons & BTN_LEFT):
            user32.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
        if not (buttons & BTN_LEFT) and (last_buttons & BTN_LEFT):
            user32.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)

        if (buttons & BTN_RIGHT) and not (last_buttons & BTN_RIGHT):
            user32.mouse_event(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0)
        if not (buttons & BTN_RIGHT) and (last_buttons & BTN_RIGHT):
            user32.mouse_event(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0)

        last_buttons = buttons


def main():
    srv = socket.socket()
    srv.bind(("0.0.0.0", 22222))
    srv.listen(1)

    print("Waiting connection...")
    sock, _ = srv.accept()
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    # Secure channel setup
    crypto = dh_handshake_server(sock)
    state = SessionState()

    # Start screen sender and control receiver
    threading.Thread(target=screen_loop, args=(sock, crypto, state), daemon=True).start()
    threading.Thread(target=control_loop, args=(sock, crypto, state), daemon=True).start()

    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
