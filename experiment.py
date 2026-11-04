
#!/usr/bin/env python3
"""
Mininet SDN baseline automation
- Reuses lowrate_topology.py
- Connects to the existing OS-Ken controller on port 6653
- Runs ping and iperf3 baseline tests
- Saves CSV results and a readable text log

Run with sudo from the Ubuntu project environment.
"""

import argparse
import csv
import importlib.util
import io
import json
import re
import sys
import time

from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
from lowrate_topo_class import create_topology
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.link import TCLink
from mininet.topo import Topo


# ---------------- Configuration ----------------

CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6653

PING_COUNT = 10
IPERF_DURATION = 10
IPERF_PORT = 5201

ATTACK_DURATION = 30
ATTACK_BURST_SECONDS = 0.2
ATTACK_PERIOD_SECONDS = 1.0
ATTACK_PORT = 5001

HOSTS = {
    "h1": "10.0.0.1",
    "h3": "10.0.0.3",
    "h4": "10.0.0.4",
}

# ------------------------------------------------


def load_topology(topology_path, requested_class=None):
    """Import the user's existing topology without rewriting it."""

    spec = importlib.util.spec_from_file_location(
        "existing_sdn_topology", str(topology_path)
    )

    if spec is None or spec.loader is None:
        raise RuntimeError(
            f"Cannot load topology file: {topology_path}"
        )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    candidates = [
        obj
        for obj in vars(module).values()
        if isinstance(obj, type)
        and obj is not Topo
        and issubclass(obj, Topo)
        and obj.__module__ == module.__name__
    ]

    if requested_class:
        matches = [
            cls for cls in candidates
            if cls.__name__ == requested_class
        ]
        if not matches:
            raise RuntimeError(
                f"Topology class '{requested_class}' not found. "
                f"Available classes: {[c.__name__ for c in candidates]}"
            )
        return matches[0]

    if len(candidates) == 1:
        return candidates[0]

    preferred = [
        cls for cls in candidates
        if cls.__name__.lower() in (
            "lowratetopology",
            "lowratetopo",
        )
    ]

    if len(preferred) == 1:
        return preferred[0]

    raise RuntimeError(
        "Could not identify one topology class. "
        f"Found: {[c.__name__ for c in candidates]}. "
        "Specify --topo-class CLASS_NAME."
    )


def write_log(message, log_file):
    """Write to both the terminal and the experiment log."""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"

    print(line, flush=True)

    with open(log_file, "a", encoding="utf-8") as file:
        file.write(line + "\n")


def save_csv(csv_file, row):
    """Append one measurement to the CSV file."""

    columns = [
        "timestamp",
        "test",
        "source",
        "destination",
        "metric",
        "value",
        "unit",
        "details",
    ]

    exists = csv_file.exists()

    with open(csv_file, "a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)

        if not exists:
            writer.writeheader()

        writer.writerow(row)


def record(csv_file, test, source, destination,
           metric, value, unit="", details=""):
    save_csv(csv_file, {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "test": test,
        "source": source,
        "destination": destination,
        "metric": metric,
        "value": value,
        "unit": unit,
        "details": details,
    })


def run_ping(net, source_name, destination_ip,
             destination_name, csv_file, log_file):
    """Run ping and extract packet loss and RTT statistics."""

    source = net.get(source_name)

    command = (
        f"ping -n -c {PING_COUNT} -W 1 {destination_ip}"
    )

    write_log(
        f"PING: {source_name} -> {destination_name}: {command}",
        log_file,
    )

    output = source.cmd(command)

    with open(log_file, "a", encoding="utf-8") as file:
        file.write(output + "\n")

    print(output, flush=True)

    loss_match = re.search(
        r"([\d.]+)%\s*packet loss", output
    )

    if loss_match:
        loss = float(loss_match.group(1))
        record(
            csv_file, "ping", source_name, destination_name,
            "packet_loss", loss, "%",
        )
        record(
            csv_file, "ping", source_name, destination_name,
            "packets_received",
            PING_COUNT * (1 - loss / 100), "packets",
        )
    else:
        write_log("WARNING: Could not parse ping packet loss.", log_file)

    rtt_match = re.search(
        r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*"
        r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms",
        output,
    )

    if rtt_match:
        labels = ["min_rtt", "avg_rtt", "max_rtt", "rtt_mdev"]

        for label, value in zip(labels, rtt_match.groups()):
            record(
                csv_file, "ping", source_name, destination_name,
                label, float(value), "ms",
            )

    if loss_match:
        if float(loss_match.group(1)) >= 100:
            write_log(
                f"WARNING: No ping replies from {destination_name}.",
                log_file,
            )
    else:
        write_log(
            f"WARNING: Could not determine packet loss for {destination_name}.",
            log_file,
        )

def run_iperf(net, csv_file, log_file):
    """Measure TCP throughput from h1 to h3 using iperf3 JSON."""

    client = net.get("h1")
    server = net.get("h4")
    server_ip = HOSTS["h4"]

    write_log(
        f"IPERF3: h1 -> h4, TCP, {IPERF_DURATION} seconds",
        log_file,
    )

    # Start a one-client server in h3's network namespace.
    server.cmd(
        f"iperf3 -s -1 -p {IPERF_PORT} "
        f"> /tmp/mininet_iperf3_server.log 2>&1 &"
    )

    time.sleep(1)

    command = (
        f"iperf3 -c {server_ip} -p {IPERF_PORT} "
        f"-t {IPERF_DURATION} -J"
    )

    output = client.cmd(command)

    with open(log_file, "a", encoding="utf-8") as file:
        file.write("\n--- iperf3 JSON output ---\n")
        file.write(output + "\n")

    print(output, flush=True)

    try:
        start = output.find("{")
        end = output.rfind("}")

        if start == -1 or end == -1:
            raise ValueError("No JSON object found in iperf3 output")

        result = json.loads(output[start:end + 1])

        if result.get("error"):
            raise RuntimeError(result["error"])

        # Use receiver-side throughput as the primary measurement.
        receiver = result.get("end", {}).get("sum_received", {})
        sender = result.get("end", {}).get("sum_sent", {})

        received_bps = receiver.get("bits_per_second")
        sent_bps = sender.get("bits_per_second")

        if received_bps is not None:
            record(
                csv_file, "iperf3_tcp", "h1", "h4",
                "receiver_throughput",
                round(received_bps / 1_000_000, 4), "Mbit/s",
                f"Duration: {IPERF_DURATION}s",
            )
            write_log(
                f"Receiver throughput: "
                f"{received_bps / 1_000_000:.3f} Mbit/s",
                log_file,
            )

        if sent_bps is not None:
            record(
                csv_file, "iperf3_tcp", "h1", "h4",
                "sender_throughput",
                round(sent_bps / 1_000_000, 4), "Mbit/s",
            )

        retransmits = sender.get("retransmits")

        if retransmits is not None:
            record(
                csv_file, "iperf3_tcp", "h1", "h4",
                "tcp_retransmits", retransmits, "count",
            )

        if received_bps is None:
            write_log(
                "WARNING: iperf3 completed but receiver throughput "
                "was not available.",
                log_file,
            )

    except (ValueError, json.JSONDecodeError, RuntimeError) as exc:
        write_log(f"ERROR parsing iperf3 results: {exc}", log_file)

    finally:
        # Clean up the server process inside h3 only.
        server.cmd("killall iperf3 2>/dev/null")



def main():
    parser = argparse.ArgumentParser(
        description="Automate Mininet SDN baseline measurements"
    )

    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).with_name("results")),
        help="Directory for CSV and text results",
    )

    args = parser.parse_args()

    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_file = output_dir / f"baseline_{run_id}.csv"
    log_file = output_dir / f"baseline_{run_id}.log"

    net = None

    write_log("Starting SDN baseline experiment.", log_file)
    write_log(
        f"Controller target: {CONTROLLER_IP}:{CONTROLLER_PORT}",
        log_file,
    )

    try:
        # Import the existing topology factory.
        from lowrate_topo_class import create_topology

        write_log("Creating existing Mininet topology.", log_file)

        # The topology factory already adds the remote controller.
        net = create_topology()

        write_log("Building and starting Mininet.", log_file)
        net.build()
        net.start()

        time.sleep(2)

        # Verify the expected hosts and their addresses.
        for host_name, expected_ip in HOSTS.items():
            if host_name not in net:
                raise RuntimeError(
                    f"Expected host {host_name} is missing from topology."
                )

            actual_ip = net.get(host_name).IP()

            if actual_ip != expected_ip:
                raise RuntimeError(
                    f"{host_name} has IP {actual_ip}; "
                    f"expected {expected_ip}."
                )

        write_log(
            "All expected hosts and IP addresses verified.",
            log_file,
        )

        # Test connectivity between every host.
        write_log("Running all-host connectivity test (pingAll).", log_file)

        ping_summary = io.StringIO()

        with redirect_stdout(ping_summary):
            all_loss = net.pingAll()

        summary_text = ping_summary.getvalue()
        print(summary_text, end="", flush=True)

        with open(log_file, "a", encoding="utf-8") as file:
            file.write("\n--- pingAll summary ---\n")
            file.write(summary_text + "\n")

        if all_loss is not None:
            record(
                csv_file,
                "pingAll",
                "all_hosts",
                "all_hosts",
                "packet_loss",
                float(all_loss),
                "%",
            )

        # Detailed ping measurements.
        write_log("Running detailed ping tests.", log_file)

        run_ping(
            net,
            "h1",
            HOSTS["h3"],
            "h3",
            csv_file,
            log_file,
        )

        run_ping(
            net,
            "h1",
            HOSTS["h4"],
            "h4",
            csv_file,
            log_file,
        )

        # TCP throughput test: h1 -> h3.
        write_log("Running baseline iperf3 test.", log_file)

        run_iperf(net, csv_file, log_file)

        write_log("Baseline experiment completed.", log_file)
        write_log(f"CSV results: {csv_file}", log_file)
        write_log(f"Text log: {log_file}", log_file)

    except Exception as exc:
        write_log(
            f"EXPERIMENT FAILED: {type(exc).__name__}: {exc}",
            log_file,
        )
        raise

    finally:
        if net is not None:
            write_log("Stopping Mininet.", log_file)
            net.stop()

if __name__ == "__main__":
	main()
