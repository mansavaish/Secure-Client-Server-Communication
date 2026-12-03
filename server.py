
import socket
import threading

from encryption import (
    receive_encrypted_message,
    send_encrypted_message
)

HOST = "127.0.0.1"
PORT = 5000


def handle_client(client, address):

    print(f"\n[CONNECTED] {address}")

    client.settimeout(60)

    try:

        while True:

            try:
                message = receive_encrypted_message(client)

            except socket.timeout:
                print(f"[TIMEOUT] {address}")
                break

            except ConnectionError:
                print(f"[DISCONNECTED] {address}")
                break

            except (ValueError, KeyError, UnicodeDecodeError) as error:
                print(f"[SECURITY ERROR] {address}: {error}")
                break

            print(f"\n[MESSAGE] {address}: {message}")

            if message.strip().lower() == "/quit":

                response = "Goodbye! Connection closed."

            else:

                response = "Message received successfully!"

            try:

                send_encrypted_message(client, response)

                print(f"[ACKNOWLEDGMENT SENT] {address}")

            except OSError as error:

                print(f"[SEND ERROR] {address}: {error}")
                break

            if message.strip().lower() == "/quit":
                break

    except OSError as error:

        print(f"[NETWORK ERROR] {address}: {error}")

    finally:

        client.close()

        print(f"[CONNECTION CLOSED] {address}")


def start_server():

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:

        server.bind((HOST, PORT))

        server.listen(5)

        print("=" * 45)
        print("SECURE MULTITHREADED SERVER")
        print("=" * 45)
        print("Encryption: AES-256 EAX")
        print("Protocol: TCP")
        print("Multiple clients: Enabled")
        print("Waiting for clients...")

        while True:

            client, address = server.accept()

            thread = threading.Thread(
                target=handle_client,
                args=(client, address),
                daemon=True
            )

            thread.start()

    except KeyboardInterrupt:

        print("\nServer stopped.")

    except OSError as error:

        print(f"[SERVER ERROR] {error}")

    finally:

        server.close()


if __name__ == "__main__":
    start_server()
