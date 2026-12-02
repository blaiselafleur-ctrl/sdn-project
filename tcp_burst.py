#!/usr/bin/env python3
"""Bounded TCP receiver and periodic-burst client for the Mininet lab."""

import socket
import sys
import time

DEFAULT_VICTIM_IP = "10.0.0.4"
PORT = 5001


def server():
    """Receive test traffic and report approximate bytes per second."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", PORT))
        srv.listen(5)
        print(f"TCP test receiver listening on port {PORT}", flush=True)
        while True:
            conn, address = srv.accept()
            print(f"Connection from {address}", flush=True)
            with conn:
                total = 0
                interval_bytes = 0
                last_report = time.monotonic()
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    total += len(data)
                    interval_bytes += len(data)
                    now = time.monotonic()
                    elapsed = now - last_report
                    if elapsed >= 1:
                        mbps = interval_bytes * 8 / elapsed / 1_000_000
                        print(
                            f"Received: {mbps:.3f} Mbps; total: {total:,} bytes",
                            flush=True,
                        )
                        interval_bytes = 0
                        last_report = now
            print(f"Connection closed; total received: {total:,} bytes", flush=True)



def burst_client(duration=30, burst=0.2, period=1.0,
                 victim_ip=DEFAULT_VICTIM_IP):
    """Send periodic TCP bursts for a fixed duration."""
    if duration <= 0 or burst <= 0 or period <= 0 or burst >= period:
        raise ValueError("Require duration > 0 and 0 < burst < period.")

    payload = b"X" * 4096
    deadline = time.monotonic() + duration
    total_sent = 0
    send_timeouts = 0
    burst_cycles = 0
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.connect((victim_ip, PORT))
        sock.settimeout(0.25)

        print(
            f"Sending periodic TCP bursts to {victim_ip}:{PORT} for {duration}s "
            f"(burst={burst}s, period={period}s)",
            flush=True,
        )

        try:
            while time.monotonic() < deadline:
                cycle_start = time.monotonic()
                burst_end = min(cycle_start + burst, deadline)

                while time.monotonic() < burst_end:
                    try:
                        sent = sock.send(payload)
                        if sent:
                            total_sent += sent
                    except socket.timeout:
                        send_timeouts += 1
                        break
                    except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                        print(f"Socket stopped sending: {exc}", flush=True)
                        return
                burst_cycles += 1
                next_cycle = cycle_start + period
                remaining = min(next_cycle, deadline) - time.monotonic()

                if remaining > 0:
                    time.sleep(remaining)

        finally:
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    print(
        f"Client finished; bytes accepted by local TCP socket: {total_sent:,}; "
        f"send timeouts: {send_timeouts}",
        f"burst cycles: {burst_cycles}",
        flush=True,
    )


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("server", "client"):
        print("Usage: python3 tcp_burst.py server")
        print("   or: python3 tcp_burst.py client [duration] [burst] [period] [victim_ip]")
        sys.exit(1)

    if sys.argv[1] == "server":
        server()
        return

    duration = float(sys.argv[2]) if len(sys.argv) > 2 else 30
    burst = float(sys.argv[3]) if len(sys.argv) > 3 else 0.2
    period = float(sys.argv[4]) if len(sys.argv) > 4 else 1.0
    victim_ip = sys.argv[5] if len(sys.argv) > 5 else DEFAULT_VICTIM_IP
    burst_client(duration, burst, period, victim_ip)


if __name__ == "__main__":
    main()
