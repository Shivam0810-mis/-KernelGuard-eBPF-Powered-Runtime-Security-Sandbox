"""Harmless localhost network fixture for KernelGuard."""

import socket


def main():
    print("[TEST] Starting localhost network test")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        host, port = server.getsockname()

        print(f"[TEST] Local server listening on {host}:{port}")

        client.connect((host, port))

        connection, address = server.accept()

        print(f"[TEST] Connection accepted from {address}")

        client.sendall(b"KernelGuard localhost test")

        received = connection.recv(1024)

        print(f"[TEST] Received: {received.decode()}")

        connection.close()

        print("[TEST] Network test completed successfully")

    finally:
        client.close()
        server.close()


if __name__ == "__main__":
    main()
