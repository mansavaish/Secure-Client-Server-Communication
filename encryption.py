
import socket
import struct
import json
import hashlib
import base64

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


SHARED_SECRET = b"AAT1_Secure_Communication_2026"

KEY = hashlib.sha256(SHARED_SECRET).digest()

MAX_MESSAGE_SIZE = 1024 * 1024


def encrypt_message(message):

    cipher = AES.new(KEY, AES.MODE_EAX, nonce=get_random_bytes(16))

    ciphertext, tag = cipher.encrypt_and_digest(message.encode("utf-8"))

    packet = {
        "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8")
    }

    return packet


def decrypt_message(packet):

    nonce = base64.b64decode(packet["nonce"], validate=True)

    ciphertext = base64.b64decode(packet["ciphertext"], validate=True)

    tag = base64.b64decode(packet["tag"], validate=True)

    cipher = AES.new(KEY, AES.MODE_EAX, nonce=nonce)

    plaintext = cipher.decrypt_and_verify(ciphertext, tag)

    return plaintext.decode("utf-8")


def send_packet(sock, packet):

    data = json.dumps(packet).encode("utf-8")

    if len(data) > MAX_MESSAGE_SIZE:
        raise ValueError("Message too large")

    header = struct.pack("!I", len(data))

    sock.sendall(header + data)


def receive_exact(sock, size):

    data = bytearray()

    while len(data) < size:

        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")

        data.extend(chunk)

    return bytes(data)


def receive_packet(sock):

    header = receive_exact(sock, 4)

    length = struct.unpack("!I", header)[0]

    if length <= 0 or length > MAX_MESSAGE_SIZE:
        raise ValueError("Invalid packet size")

    data = receive_exact(sock, length)

    packet = json.loads(data.decode("utf-8"))

    if not isinstance(packet, dict):
        raise ValueError("Invalid packet")

    return packet


def send_encrypted_message(sock, message):

    packet = encrypt_message(message)

    send_packet(sock, packet)


def receive_encrypted_message(sock):

    packet = receive_packet(sock)

    return decrypt_message(packet)
