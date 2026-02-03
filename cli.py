import socket
import struct
import threading
import io

import pygame
from PIL import Image

from tcp_by_size import send_with_size, recv_by_size
from DH_Utils import (
    dh_generate_private, dh_generate_public,
    dh_compute_shared, derive_aes_key
)
from CryptoUtil import CryptoUtils

TYPE_DH_A   = 10
TYPE_DH_B   = 11
TYPE_VIDEO  = 1
TYPE_MOUSE  = 2

# Bitmask flags for mouse buttons (1 byte sent to server)
BTN_LEFT  = 1   # 00000001
BTN_RIGHT = 2   # 00000010


class Viewer:
    def __init__(self):
        self.surface = None     # last decoded frame as pygame surface
        self.cw = 1             # remote (server) screen width
        self.ch = 1             # remote (server) screen height
        self.lock = threading.Lock()


def dh_handshake_client(sock):
    # Receive server DH public value A (framed by recv_by_size)
    data = recv_by_size(sock)
    A = int.from_bytes(data[1:], "big")

    # Generate client private exponent b and public value B = g^b mod p
    b = dh_generate_private()
    B = dh_generate_public(b)

    # Send B to the server (also framed)
    send_with_size(
        sock,
        bytes([TYPE_DH_B]) + B.to_bytes((B.bit_length() + 7) // 8, "big")
    )

    # Shared secret = A^b mod p, then derive AES key from it
    shared = dh_compute_shared(A, b)
    return CryptoUtils(derive_aes_key(shared))


def send_encrypted(sock, crypto, msg_type, payload):
    # Send: [type][AES-GCM(payload)] using tcp_by_size framing
    send_with_size(sock, bytes([msg_type]) + crypto.encrypt(payload))


def recv_video_loop(sock, crypto, viewer):
    # Background thread: receives video frames and updates viewer.surface
    while True:
        data = recv_by_size(sock)
        payload = crypto.decrypt(data[1:])

        # payload = [2 bytes width][2 bytes height][jpeg bytes...]
        w, h = struct.unpack("!HH", payload[:4])

        # Decode JPEG -> RGB -> pygame surface
        img = Image.open(io.BytesIO(payload[4:])).convert("RGB")
        surf = pygame.image.frombuffer(img.tobytes(), img.size, "RGB")

        with viewer.lock:
            viewer.surface = surf
            viewer.cw = w
            viewer.ch = h


def main():
    sock = socket.socket()
    sock.connect(("192.168.1.203", 22222))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # reduce latency for small packets

    crypto = dh_handshake_client(sock)
    viewer = Viewer()

    threading.Thread(
        target=recv_video_loop,
        args=(sock, crypto, viewer),
        daemon=True
    ).start()

    pygame.init()
    screen = pygame.display.set_mode((1100, 650), pygame.RESIZABLE)
    clock = pygame.time.Clock()

    buttons = 0  # current mouse buttons state (bitmask)

    while True:
        for e in pygame.event.get():
            if e.type == pygame.QUIT:
                return

            # -------- Bitmask logic (|, &, ~) explained --------
            # buttons |= FLAG   -> set that bit to 1 (turn ON)
            # buttons &= ~FLAG  -> clear that bit to 0 (turn OFF)
            # Example: if buttons=0 and left pressed => buttons |= 1 => buttons=1
            # Example: if buttons=3 and left released => buttons &= ~1 => buttons=2

            if e.type == pygame.MOUSEBUTTONDOWN:
                if e.button == 1:
                    buttons |= BTN_LEFT
                if e.button == 3:
                    buttons |= BTN_RIGHT

            if e.type == pygame.MOUSEBUTTONUP:
                if e.button == 1:
                    buttons &= ~BTN_LEFT
                if e.button == 3:
                    buttons &= ~BTN_RIGHT

        screen.fill((20, 20, 20))

        with viewer.lock:
            surf = viewer.surface
            cw = viewer.cw
            ch = viewer.ch

        if surf:
            # -------- Coordinate mapping math explained --------
            # We show the remote image scaled to fit inside our window while keeping aspect ratio.
            # That creates "letterboxing" margins (ox, oy).
            # Then we convert local mouse (mx,my) -> remote coords (cx,cy) using a normalized ratio.

            ww, wh = screen.get_size()     # client window size
            iw, ih = surf.get_size()       # decoded image size (remote frame size)

            # Fit image into window (keep aspect ratio)
            scale = min(ww / iw, wh / ih)

            # Final drawn size of the video on the client window
            dw, dh = int(iw * scale), int(ih * scale)

            # Offsets (margins) to center the image (letterbox)
            ox, oy = (ww - dw) // 2, (wh - dh) // 2

            screen.blit(
                pygame.transform.smoothscale(surf, (dw, dh)),
                (ox, oy)
            )

            mx, my = pygame.mouse.get_pos()

            # Only send control when the mouse is over the drawn image region
            if ox <= mx <= ox + dw and oy <= my <= oy + dh:
                # Convert from window-space to image-space:
                # (mx - ox) / dw gives normalized X in [0..1] inside the video
                # multiply by cw to get remote pixel coordinate
                cx = int((mx - ox) / dw * cw)
                cy = int((my - oy) / dh * ch)

                # Pack x,y + buttons into a tiny payload
                payload = struct.pack("!HHB", cx, cy, buttons)
                send_encrypted(sock, crypto, TYPE_MOUSE, payload)

        pygame.display.flip()
        clock.tick(60)


if __name__ == "__main__":
    main()
