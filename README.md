# PC-Remote

PC-Remote is a lightweight AnyDesk-like remote control project written in Python.
It allows one computer to **stream its screen** while another computer **controls the mouse remotely** over a secure encrypted TCP connection.

The project is designed to be:
- simple
- low-latency
- educational
- cleanly structured

This repository intentionally focuses **only on mouse control**, without keyboard input, to keep the system stable and easy to understand.

---

## Features

- Real-time screen streaming (JPEG over TCP)
- Real mouse control (cursor movement + left/right click)
- Secure key exchange using Diffie-Hellman
- AES-GCM encrypted communication
- Single TCP socket with length-prefixed framing
- Low-latency design (mouse prioritized over video)
- Clear, well-commented code (educational friendly)

---

## Architecture Overview

**Server (controlled machine):**
- Captures its own screen
- Sends video frames to the client
- Receives mouse commands
- Applies mouse movement and clicks locally (Windows API)

**Client (controller machine):**
- Displays the remote screen
- Tracks local mouse input
- Sends mouse position and button state to the server


