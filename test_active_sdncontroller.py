#!/usr/bin/env python3
"""
Mininet SDN experiment runner.

Runs:
  * baseline: pingAll, five host-to-host TCP tests, and OVS flow/port snapshots
  * attack: the existing bounded TCP-burst test
  * both: baseline followed by the bounded TCP-burst test

Uses the existing lowrate_topo_class.create_topology() factory and an
already-running OS-Ken/OpenFlow controller.

Run from the Ubuntu project directory with sudo:
    sudo python3 experiment.py --mode baseline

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
    "h2": "10.0.0.2",
    "h3": "10.0.0.3",
    "h4": "10.0.0.4",
    "h5": "10.0.0.5",
    "h6": "10.0.0.6",
}

# These five tests exercise both same-switch and cross-switch paths.
# h1 and h5 are the two TCP server destinations used by the baseline.
BASELINE_TCP_TESTS = [
    ("h1", "h5"),
    ("h2", "h1"),
    ("h6", "h1"),
    ("h3", "h5"),
    ("h4", "h5"),
]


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
               "packets_received",
               round(PING_COUNT * (1 - loss / 100), 2), "packets")
    else:
        write_log(
            f"WARNING: Could not parse packet loss for "
            f"{source_name}->{destination_name}.", log_file
        )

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
        write_log(
            f"WARNING: Could not parse RTT statistics for "
            f"{source_name}->{destination_name}.", log_file
        )


def run_ping(net, phase, source_name, destination_name,
             csv_file, log_file):
    source = net.get(source_name)
    destination_ip = HOSTS[destination_name]
    command = [
        "ping", "-n", "-c", str(PING_COUNT), "-W", "1", destination_ip
    ]
    write_log(
        f"{phase.upper()} PING: {source_name} -> {destination_name}",
        log_file,
    )
    result = source.popen(
        command, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True
    )
    output, _ = result.communicate(timeout=PING_COUNT + 10)
    print(output, flush=True)

    with open(log_file, "a", encoding="utf-8") as file:
        file.write(
            f"\n--- {phase} ping {source_name}->{destination_name} ---\n"
            f"{output}\n"
        )

    parse_ping_output(
        output, phase, source_name, destination_name, csv_file, log_file
    )
    record(
        csv_file, phase, "ping", source_name, destination_name,
        "return_code", result.returncode, "exit_status"
    )
    return result.returncode == 0


def run_iperf_pair(net, phase, source_name, destination_name,
                   csv_file, log_file, duration=IPERF_DURATION):
    """Run one receiver-side iperf3 TCP measurement for a host pair."""
    client = net.get(source_name)
    server = net.get(destination_name)
    server_ip = HOSTS[destination_name]
    server_log = (
        f"/tmp/mininet_iperf3_{phase}_{source_name}_{destination_name}.log"
    )

    write_log(
        f"{phase.upper()} IPERF3 TCP: {source_name} -> {destination_name}, "
        f"{duration}s",
        log_file,
    )

    server_proc = server.popen(
        ["iperf3", "-s", "-1", "-p", str(IPERF_PORT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    client_proc = None

    try:
        time.sleep(1)
        if server_proc.poll() is not None:
            server_output, _ = server_proc.communicate()
            raise RuntimeError(
                f"iperf3 server on {destination_name} exited early: "
                f"{server_output}"
            )

        client_proc = client.popen(
            [
                "iperf3", "-c", server_ip, "-p", str(IPERF_PORT),
                "-t", str(duration), "-J",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        output, _ = client_proc.communicate(timeout=duration + 20)

        with open(log_file, "a", encoding="utf-8") as file:
            file.write(
                f"\n--- {phase} iperf3 {source_name}->{destination_name} "
                f"JSON output ---\n{output}\n"
            )
        print(output, flush=True)

        record(
            csv_file, phase, "iperf3_tcp", source_name, destination_name,
            "client_return_code", client_proc.returncode, "exit_status"
        )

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
                record(
                    csv_file, phase, "iperf3_tcp",
                    source_name, destination_name,
                    "receiver_throughput", mbps, "Mbit/s",
                    f"Duration: {duration}s; receiver-side measurement",
                )
                write_log(
                    f"{phase.upper()} {source_name}->{destination_name} "
                    f"receiver throughput: {mbps:.4f} Mbit/s",
                    log_file,
                )

            if sent_bps is not None:
                record(
                    csv_file, phase, "iperf3_tcp",
                    source_name, destination_name,
                    "sender_throughput",
                    round(sent_bps / 1_000_000, 4), "Mbit/s",
                    f"Duration: {duration}s",
                )

            retransmits = sender.get("retransmits")
            if retransmits is not None:
                record(
                    csv_file, phase, "iperf3_tcp",
                    source_name, destination_name,
                    "tcp_retransmits", retransmits, "count",
                )

            record(
                csv_file, phase, "iperf3_tcp",
                source_name, destination_name,
                "connection_success", 1, "boolean",
            )

        except (ValueError, json.JSONDecodeError, RuntimeError) as exc:
            record(
                csv_file, phase, "iperf3_tcp",
                source_name, destination_name,
                "connection_success", 0, "boolean", str(exc),
            )
            write_log(
                f"ERROR parsing {source_name}->{destination_name} "
                f"iperf3 results: {exc}",
                log_file,
            )

    except subprocess.TimeoutExpired:
        if client_proc is not None:
            client_proc.kill()
            client_proc.communicate()
        record(
            csv_file, phase, "iperf3_tcp", source_name, destination_name,
            "connection_success", 0, "boolean", "iperf3 client timed out",
        )
        write_log(
            f"ERROR: iperf3 {source_name}->{destination_name} timed out.",
            log_file,
        )
    finally:
        if client_proc is not None and client_proc.poll() is None:
            client_proc.terminate()
            try:
                client_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                client_proc.kill()

        if server_proc.poll() is None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server_proc.kill()

        try:
            server_output, _ = server_proc.communicate(timeout=2)
        except (subprocess.TimeoutExpired, ValueError):
            server_output = ""

        if server_output:
            with open(server_log, "w", encoding="utf-8") as file:
                file.write(server_output)


def capture_ovs_state(phase, csv_file, log_file):
    """Save switch flow and port counters to the experiment log."""
    for switch in ("s1", "s2"):
        for command_name, command in (
            (
                "flows",
                ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch],
            ),
            (
                "ports",
                ["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", switch],
            ),
        ):
            try:
                result = subprocess.run(
                    command, capture_output=True, text=True, timeout=10
                )
                output = result.stdout or result.stderr
                heading = f"\n--- {phase} {switch} {command_name} ---\n"
                with open(log_file, "a", encoding="utf-8") as file:
                    file.write(heading + output + "\n")
                write_log(
                    f"Captured {switch} {command_name} "
                    f"(exit status {result.returncode}).",
                    log_file,
                )
                record(
                    csv_file, phase, "ovs_snapshot", switch, switch,
                    f"{command_name}_command_return_code",
                    result.returncode, "exit_status",
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                write_log(
                    f"WARNING: Could not capture {switch} {command_name}: "
                    f"{exc}",
                    log_file,
                )


def run_baseline(net, csv_file, log_file, iperf_duration):
    write_log("Starting baseline measurements.", log_file)

    loss = net.pingAll()
    write_log(f"Baseline initial pingAll packet loss: {loss}%", log_file)
    if loss is not None:
        record(
            csv_file, "baseline", "pingAll_before",
            "all_hosts", "all_hosts", "packet_loss", float(loss), "%"
        )

    # Run a ping and an iperf3 throughput test for each proposed host pair.
    for source_name, destination_name in BASELINE_TCP_TESTS:
        write_log(
            f"Starting baseline pair test: {source_name} -> {destination_name}",
            log_file,
        )
        run_ping(
            net, "baseline", source_name, destination_name,
            csv_file, log_file
        )
        run_iperf_pair(
            net, "baseline", source_name, destination_name,
            csv_file, log_file, duration=iperf_duration
        )

    capture_ovs_state("baseline", csv_file, log_file)

    loss_after = net.pingAll()
    write_log(f"Baseline final pingAll packet loss: {loss_after}%", log_file)
    if loss_after is not None:
        record(
            csv_file, "baseline", "pingAll_after",
            "all_hosts", "all_hosts", "packet_loss", float(loss_after), "%"
        )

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
        f"burst={burst}s, period={period}s; h2 -> h4:{ATTACK_PORT}",
        log_file,
    )

    receiver_file = open(receiver_log, "w", encoding="utf-8")
    client_file = open(client_log, "w", encoding="utf-8")
    receiver_proc = None
    client_proc = None
    iperf_server = None
    ping_proc = None
    iperf_proc = None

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
            [
                "python3", str(tcp_script), "client",
                str(duration), str(burst), str(period), HOSTS["h4"],
            ],
            stdout=client_file,
            stderr=subprocess.STDOUT,
        )
        time.sleep(1)
        if client_proc.poll() is not None:
            raise RuntimeError(
                f"TCP burst client exited early. Check {client_log}."
            )

        ping_proc = h1.popen(
            [
                "ping", "-n", "-c", str(PING_COUNT), "-W", "1",
                HOSTS["h4"],
            ],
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
            [
                "iperf3", "-c", HOSTS["h4"], "-p", str(IPERF_PORT),
                "-t", str(min(IPERF_DURATION, duration)), "-J",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        ping_output, _ = ping_proc.communicate(timeout=PING_COUNT + 15)
        with open(log_file, "a", encoding="utf-8") as file:
            file.write("\n--- attack-phase ping h1->h4 ---\n")
            file.write(ping_output + "\n")
        print(ping_output, flush=True)
        parse_ping_output(
            ping_output, "attack", "h1", "h4", csv_file, log_file
        )

        iperf_output, _ = iperf_proc.communicate(
            timeout=min(IPERF_DURATION, duration) + 20
        )
        with open(log_file, "a", encoding="utf-8") as file:
            file.write("\n--- attack-phase iperf3 JSON output ---\n")
            file.write(iperf_output + "\n")
        print(iperf_output, flush=True)

        try:
            start = iperf_output.find("{")
            end = iperf_output.rfind("}")
            if start >= 0 and end >= start:
                iperf_json = json.loads(iperf_output[start:end + 1])
                receiver = iperf_json.get("end", {}).get("sum_received", {})
                received_bps = receiver.get("bits_per_second")
                if received_bps is not None:
                    record(
                        csv_file, "attack", "iperf3_tcp", "h1", "h4",
                        "receiver_throughput",
                        round(received_bps / 1_000_000, 4), "Mbit/s",
                        "Measured while TCP burst traffic was active",
                    )
        except (ValueError, json.JSONDecodeError) as exc:
            write_log(f"Could not parse attack iperf3 JSON: {exc}", log_file)

        write_log(
            f"TCP burst client return code: {client_proc.poll()}",
            log_file,
        )

    finally:
        for proc in (ping_proc, iperf_proc, client_proc,
                     receiver_proc, iperf_server):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

        # Clean up only the known test listeners in h4's network namespace.
        h4.cmd("pkill -f 'tcp_burst.py server' 2>/dev/null || true")
        h4.cmd("pkill -f 'iperf3 -s -1 -p 5201' 2>/dev/null || true")
        receiver_file.close()
        client_file.close()

    write_log(f"TCP receiver output: {receiver_log}", log_file)
    write_log(f"TCP client output: {client_log}", log_file)
    write_log("Attack phase completed.", log_file)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Run Mininet baseline host-pair measurements and/or a "
            "controlled TCP-burst test."
        )
    )
    parser.add_argument(
        "--mode", choices=("baseline", "attack", "both"), default="baseline",
        help="Which measurements to run (default: baseline).",
    )
    parser.add_argument(
        "--output-dir", default=str(Path(__file__).with_name("results")),
        help="Directory for CSV, logs, and TCP receiver/client output.",
    )
    parser.add_argument(
        "--tcp-script", default=str(Path(__file__).with_name("tcp_burst.py")),
        help="Path to tcp_burst.py.",
    )
    parser.add_argument(
        "--iperf-duration", type=int, default=IPERF_DURATION,
        help="Seconds for each baseline iperf3 TCP test (default: 10).",
    )
    parser.add_argument("--attack-duration", type=int, default=ATTACK_DURATION)
    parser.add_argument("--burst", type=float, default=ATTACK_BURST_SECONDS)
    parser.add_argument("--period", type=float, default=ATTACK_PERIOD_SECONDS)
    args = parser.parse_args()

    if args.iperf_duration <= 0:
        parser.error("--iperf-duration must be greater than zero")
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
                raise RuntimeError(
                    f"Expected host {host_name} is missing from topology."
                )
            actual_ip = net.get(host_name).IP()
            if actual_ip != expected_ip:
                raise RuntimeError(
                    f"{host_name} has IP {actual_ip}; expected {expected_ip}."
                )

        write_log("All six host names and IP addresses verified.", log_file)

        if args.mode in ("baseline", "both"):
            run_baseline(
                net, csv_file, log_file, args.iperf_duration
            )

        if args.mode in ("attack", "both"):
            run_attack_phase(
                net, csv_file, log_file, tcp_script,
                args.attack_duration, args.burst, args.period,
            )

        write_log("Experiment completed.", log_file)
        write_log(f"CSV results: {csv_file}", log_file)
        write_log(f"Text log: {log_file}", log_file)

    except Exception as exc:
        write_log(
            f"EXPERIMENT FAILED: {type(exc).__name__}: {exc}", log_file
        )
        raise
    finally:
        if net is not None:
            write_log("Stopping Mininet.", log_file)
            net.stop()


if __name__ == "__main__":
    main()
