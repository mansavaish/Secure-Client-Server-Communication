
import socket

from encryption import (
    encrypt_message,
    send_packet,
    receive_encrypted_message
)

HOST = "127.0.0.1"
PORT = 5000


def start_client():

    try:

        with socket.create_connection((HOST, PORT), timeout=10) as client:

            client.settimeout(30)

            print("=" * 40)
            print("SECURE CLIENT")
            print("=" * 40)

            print("Connected to secure server!")
            print("Encryption: AES-256 EAX")
            print("Enter /quit to disconnect.\n")

            while True:

                message = input("Enter message: ").strip()

                if not message:
                    print("Message cannot be empty.")
                    continue

                packet = encrypt_message(message)

                print("\nEncrypted message:", packet["ciphertext"])

                send_packet(client, packet)

                print("Encrypted message sent!")

                response = receive_encrypted_message(client)

                print("Server acknowledgment:", response)

                if message.lower() == "/quit":
                    break

                print()

    except ConnectionRefusedError:
        print("Server is not running.")

    except socket.timeout:
        print("Connection timed out.")

    except (ConnectionError, OSError) as error:
        print("Communication error:", error)

    except Exception as error:
        print("Unexpected error:", error)

    finally:
        print("\nClient disconnected.")


if __name__ == "__main__":
    start_client()
