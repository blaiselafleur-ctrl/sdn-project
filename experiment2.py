#!/usr/bin/env python3
"""
Mininet SDN experiment runner.

Runs baseline measurements, a bounded periodic TCP-burst test, or both.
Uses the existing lowrate_topo_class.create_topology() factory and an
already-running OS-Ken/OpenFlow controller.

Run from the Ubuntu project directory with sudo:
    sudo python3 experiment.py --mode both

The TCP-burst test is intended for this isolated Mininet lab only.
"""

import argparse
import csv
import json
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path

from lowrate_topo_class import create_topology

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


def write_log(message, log_file):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"
    print(line, flush=True)
    with open(log_file, "a", encoding="utf-8") as file:
        file.write(line + "\n")


def save_csv(csv_file, row):
    columns = [
        "timestamp", "phase", "test", "source", "destination",
        "metric", "value", "unit", "details",
    ]
    exists = csv_file.exists()
    with open(csv_file, "a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        if not exists:
            writer.writeheader()
        writer.writerow(row)


def record(csv_file, phase, test, source, destination,
           metric, value, unit="", details=""):
    save_csv(csv_file, {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "phase": phase,
        "test": test,
        "source": source,
        "destination": destination,
        "metric": metric,
        "value": value,
        "unit": unit,
        "details": details,
    })


def parse_ping_output(output, phase, source_name, destination_name,
                      csv_file, log_file):
    loss_match = re.search(r"([\d.]+)%\s*packet loss", output)
    if loss_match:
        loss = float(loss_match.group(1))
        record(csv_file, phase, "ping", source_name, destination_name,
               "packet_loss", loss, "%")
        record(csv_file, phase, "ping", source_name, destination_name,
               "packets_received", round(PING_COUNT * (1 - loss / 100), 2),
               "packets")
    else:
        write_log(f"WARNING: Could not parse packet loss for {source_name}->{destination_name}.", log_file)

    rtt_match = re.search(
        r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*"
        r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms",
        output,
    )
    if rtt_match:
        for label, value in zip(
            ("min_rtt", "avg_rtt", "max_rtt", "rtt_mdev"),
            rtt_match.groups(),
        ):
            record(csv_file, phase, "ping", source_name, destination_name,
                   label, float(value), "ms")
    else:
        write_log(f"WARNING: Could not parse RTT statistics for {source_name}->{destination_name}.", log_file)


def run_ping(net, phase, source_name, destination_name, csv_file, log_file):
    source = net.get(source_name)
    destination_ip = HOSTS[destination_name]
    command = ["ping", "-n", "-c", str(PING_COUNT), "-W", "1", destination_ip]
    write_log(f"{phase.upper()} PING: {source_name} -> {destination_name}", log_file)
    result = source.popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output, _ = result.communicate()
    print(output, flush=True)
    with open(log_file, "a", encoding="utf-8") as file:
        file.write(f"\n--- {phase} ping {source_name}->{destination_name} ---\n{output}\n")
    parse_ping_output(output, phase, source_name, destination_name, csv_file, log_file)


def run_iperf(net, phase, csv_file, log_file, duration=IPERF_DURATION):
    client = net.get("h1")
    server = net.get("h4")
    server_ip = HOSTS["h4"]
    server_log = f"/tmp/mininet_iperf3_server_{phase}.log"

    write_log(f"{phase.upper()} IPERF3: h1 -> h4, TCP, {duration}s", log_file)
    server.cmd(
        f"iperf3 -s -1 -p {IPERF_PORT} > {server_log} 2>&1 &"
    )
    time.sleep(1)

    result = client.popen(
        ["iperf3", "-c", server_ip, "-p", str(IPERF_PORT),
         "-t", str(duration), "-J"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    output, _ = result.communicate(timeout=duration + 20)

    with open(log_file, "a", encoding="utf-8") as file:
        file.write(f"\n--- {phase} iperf3 JSON output ---\n{output}\n")
    print(output, flush=True)

    try:
        start = output.find("{")
        end = output.rfind("}")
        if start < 0 or end < start:
            raise ValueError("No JSON object found in iperf3 output")
        result_json = json.loads(output[start:end + 1])
        if result_json.get("error"):
            raise RuntimeError(result_json["error"])

        end_data = result_json.get("end", {})
        receiver = end_data.get("sum_received", {})
        sender = end_data.get("sum_sent", {})
        received_bps = receiver.get("bits_per_second")
        sent_bps = sender.get("bits_per_second")
        if received_bps is not None:
            mbps = round(received_bps / 1_000_000, 4)
            record(csv_file, phase, "iperf3_tcp", "h1", "h4",
                   "receiver_throughput", mbps, "Mbit/s",
                   f"Duration: {duration}s; receiver-side measurement")
            write_log(f"{phase.upper()} receiver throughput: {mbps:.4f} Mbit/s", log_file)

        if sent_bps is not None:
            record(csv_file, phase, "iperf3_tcp", "h1", "h4",
                   "sender_throughput", round(sent_bps / 1_000_000, 4),
                   "Mbit/s", f"Duration: {duration}s")

        retransmits = sender.get("retransmits")
        if retransmits is not None:
            record(csv_file, phase, "iperf3_tcp", "h1", "h4",
                   "tcp_retransmits", retransmits, "count")
    except (ValueError, json.JSONDecodeError, RuntimeError) as exc:
        write_log(f"ERROR parsing {phase} iperf3 results: {exc}", log_file)
    finally:
        server.cmd("pkill -f 'iperf3 -s -1 -p 5201' 2>/dev/null || true")


def run_baseline(net, csv_file, log_file):
    write_log("Starting baseline measurements.", log_file)
    loss = net.pingAll()
    write_log(f"Baseline pingAll packet loss: {loss}%", log_file)
    if loss is not None:
        record(csv_file, "baseline", "pingAll", "all_hosts", "all_hosts",
               "packet_loss", float(loss), "%")

    run_ping(net, "baseline", "h1", "h3", csv_file, log_file)
    run_ping(net, "baseline", "h1", "h4", csv_file, log_file)
    run_iperf(net, "baseline", csv_file, log_file)
    write_log("Baseline measurements completed.", log_file)


def run_attack_phase(net, csv_file, log_file, tcp_script,
                     duration, burst, period):
    """Run a controlled burst sender while measuring ping and iperf."""
    if not tcp_script.is_file():
        raise FileNotFoundError(f"TCP burst script not found: {tcp_script}")

    h1 = net.get("h1")
    h2 = net.get("h2")
    h4 = net.get("h4")
    receiver_log = tcp_script.parent / "results" / "tcp_receiver_attack.log"
    client_log = tcp_script.parent / "results" / "tcp_burst_client.log"
    receiver_log.parent.mkdir(parents=True, exist_ok=True)

    write_log(
        f"Starting bounded TCP-burst test: duration={duration}s, "
        f"burst={burst}s, period={period}s; h1 -> h4:{ATTACK_PORT}",
        log_file,
    )

    receiver_file = open(receiver_log, "w", encoding="utf-8")
    client_file = open(client_log, "w", encoding="utf-8")
    receiver_proc = None
    client_proc = None
    iperf_server = None

    try:
        receiver_proc = h4.popen(
            ["python3", str(tcp_script), "server"],
            stdout=receiver_file,
            stderr=subprocess.STDOUT,
        )
        time.sleep(1)
        if receiver_proc.poll() is not None:
            raise RuntimeError(
                f"TCP receiver exited early. Check {receiver_log}."
            )

        client_proc = h2.popen(
            ["python3", str(tcp_script), "client",
             str(duration), str(burst), str(period), HOSTS["h4"]],
            stdout=client_file,
            stderr=subprocess.STDOUT,
        )
        time.sleep(1)
        if client_proc.poll() is not None:
            raise RuntimeError(
                f"TCP burst client exited early. Check {client_log}."
            )

        # Start ping and iperf while the burst sender is active.
        ping_proc = h1.popen(
            ["ping", "-n", "-c", str(PING_COUNT), "-W", "1", HOSTS["h4"]],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        iperf_server = h4.popen(
            ["iperf3", "-s", "-1", "-p", str(IPERF_PORT)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1)
        iperf_proc = h1.popen(
            ["iperf3", "-c", HOSTS["h4"], "-p", str(IPERF_PORT),
             "-t", str(min(IPERF_DURATION, duration)), "-J"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        ping_output, _ = ping_proc.communicate(timeout=PING_COUNT + 15)
        with open(log_file, "a", encoding="utf-8") as file:
            file.write("\n--- attack-phase ping h2->h4 ---\n")
            file.write(ping_output + "\n")
        print(ping_output, flush=True)
        parse_ping_output(ping_output, "attack", "h2", "h4",
                          csv_file, log_file)

        iperf_output, _ = iperf_proc.communicate(timeout=min(IPERF_DURATION, duration) + 20)
        with open(log_file, "a", encoding="utf-8") as file:
            file.write("\n--- attack-phase iperf3 JSON output ---\n")
            file.write(iperf_output + "\n")
        print(iperf_output, flush=True)
        write_log(f"TCP burst client return code: {client_proc.poll()}", log_file)

    finally:
        for proc in (client_proc, receiver_proc, iperf_server):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        # Clean up any receiver left behind in h4's namespace.
        h4.cmd(f"pkill -f 'tcp_burst.py server' 2>/dev/null || true")
        h4.cmd("pkill -f 'iperf3 -s -1 -p 5201' 2>/dev/null || true")
        receiver_file.close()
        client_file.close()

    write_log(f"TCP receiver output: {receiver_log}", log_file)
    write_log(f"TCP client output: {client_log}", log_file)
    write_log("Attack phase completed.", log_file)


def main():
    parser = argparse.ArgumentParser(
        description="Run Mininet baseline and/or controlled TCP-burst measurements."
    )
    parser.add_argument(
        "--mode", choices=("baseline", "attack", "both"), default="both",
        help="Which measurements to run (default: both).",
    )
    parser.add_argument(
        "--output-dir", default=str(Path(__file__).with_name("results")),
        help="Directory for CSV, logs, and TCP receiver/client output.",
    )
    parser.add_argument(
        "--tcp-script", default=str(Path(__file__).with_name("tcp_burst.py")),
        help="Path to tcp_burst.py.",
    )
    parser.add_argument("--attack-duration", type=int, default=ATTACK_DURATION)
    parser.add_argument("--burst", type=float, default=ATTACK_BURST_SECONDS)
    parser.add_argument("--period", type=float, default=ATTACK_PERIOD_SECONDS)
    args = parser.parse_args()

    if args.attack_duration <= 0:
        parser.error("--attack-duration must be greater than zero")
    if args.burst <= 0 or args.period <= 0 or args.burst >= args.period:
        parser.error("Require 0 < --burst < --period")

    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    tcp_script = Path(args.tcp_script).expanduser().resolve()
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_file = output_dir / f"experiment_{args.mode}_{run_id}.csv"
    log_file = output_dir / f"experiment_{args.mode}_{run_id}.log"
    net = None

    write_log(f"Experiment mode: {args.mode}", log_file)
    write_log(f"Controller target: {CONTROLLER_IP}:{CONTROLLER_PORT}", log_file)
    write_log(f"CSV results: {csv_file}", log_file)

    try:
        write_log("Creating and starting Mininet topology.", log_file)
        net = create_topology()
        net.build()
        net.start()
        time.sleep(2)

        for host_name, expected_ip in HOSTS.items():
            if host_name not in net:
                raise RuntimeError(f"Expected host {host_name} is missing from topology.")
            actual_ip = net.get(host_name).IP()
            if actual_ip != expected_ip:
                raise RuntimeError(
                    f"{host_name} has IP {actual_ip}; expected {expected_ip}."
                )
        write_log("Expected host names and IP addresses verified.", log_file)

        if args.mode in ("baseline", "both"):
            run_baseline(net, csv_file, log_file)

        if args.mode in ("attack", "both"):
            run_attack_phase(
                net, csv_file, log_file, tcp_script,
                args.attack_duration, args.burst, args.period,
            )

        write_log("Experiment completed.", log_file)
        write_log(f"CSV results: {csv_file}", log_file)
        write_log(f"Text log: {log_file}", log_file)

    except Exception as exc:
        write_log(f"EXPERIMENT FAILED: {type(exc).__name__}: {exc}", log_file)
        raise
    finally:
        if net is not None:
            write_log("Stopping Mininet.", log_file)
            net.stop()


if __name__ == "__main__":
    main()
