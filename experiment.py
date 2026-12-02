#!/usr/bin/env python3

"""
Automated 40-trial SDN low-rate TCP DoS experiment.

Groups:
A: 10 legitimate-only trials
B: 10 attack trials with mitigation
C: 10 attack trials without mitigation
D: 10 attack trials with varied burst profiles

Each trial uses a fresh OS-Ken controller and Mininet topology.
The attack starts only after the controller establishes its baseline.
"""

import argparse
import csv
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import time

from datetime import datetime
from pathlib import Path

from lowrate_topo_class import create_topology


# ------------------------------------------------------------
# Experiment configuration
# ------------------------------------------------------------

CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6653

CONTROLLER_SCRIPT = "SDN_Mittigation_Stage2_5.py"
IPERF_PORT = 1200
ATTACK_PORT = 5001

PROBE_DURATION = 100
ATTACK_DURATION = 70

BASELINE_TIMEOUT = 55
SWITCH_TIMEOUT = 25

HOSTS = {
    "h1": "10.0.0.1",
    "h2": "10.0.0.2",
    "h4": "10.0.0.4",
}

PROJECT_DIR = Path(__file__).resolve().parent


# ------------------------------------------------------------
# Four-group experiment design
# ------------------------------------------------------------

GROUPS = {
    "A": {
        "name": "Legitimate baseline",
        "trials": [
            {"burst": None, "period": None}
            for _ in range(10)
        ],
        "mitigation": True,
    },

    "B": {
        "name": "Attack with mitigation",
        "trials": [
            {"burst": 0.8, "period": 1.0}
            for _ in range(10)
        ],
        "mitigation": True,
    },

    "C": {
        "name": "Attack without mitigation",
        "trials": [
            {"burst": 0.8, "period": 1.0}
            for _ in range(10)
        ],
        "mitigation": False,
    },

    "D": {
        "name": "Attack profile variation",
        "trials": (
            [{"burst": 0.4, "period": 1.0} for _ in range(4)]
            + [{"burst": 0.8, "period": 1.0} for _ in range(3)]
            + [{"burst": 1.5, "period": 2.0} for _ in range(3)]
        ),
        "mitigation": True,
    },
}


# ------------------------------------------------------------
# Logging and CSV
# ------------------------------------------------------------

def log(message, logfile):
    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )
    line = f"[{timestamp}] {message}"

    print(line, flush=True)

    with open(logfile, "a", encoding="utf-8") as file:
        file.write(line + "\n")


def append_csv(path, row, columns):
    exists = path.exists()

    with open(path, "a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)

        if not exists:
            writer.writeheader()

        writer.writerow(row)


# ------------------------------------------------------------
# Controller startup and synchronization
# ------------------------------------------------------------

def ensure_controller_port_available():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((CONTROLLER_IP, CONTROLLER_PORT))
        except OSError as exc:
            raise RuntimeError(
                f"Controller port {CONTROLLER_PORT} is already in use. "
                "Stop the manually running OS-Ken controller first."
            ) from exc


def wait_for_controller(controller_proc, timeout=20):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if controller_proc.poll() is not None:
            raise RuntimeError(
                "OS-Ken exited during startup. Check its controller log."
            )

        try:
            with socket.create_connection(
                (CONTROLLER_IP, CONTROLLER_PORT),
                timeout=0.5,
            ):
                return
        except OSError:
            time.sleep(0.25)

    raise TimeoutError("OS-Ken did not open its controller port.")


def wait_for_switches(controller_proc, controller_log, timeout=SWITCH_TIMEOUT):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if controller_proc.poll() is not None:
            raise RuntimeError("OS-Ken exited while waiting for switches.")

        content = controller_log.read_text(
            encoding="utf-8",
            errors="replace",
        ) if controller_log.exists() else ""

        connected = len(
            re.findall(r"SWITCH CONNECTED", content)
        )

        if connected >= 2:
            return

        time.sleep(0.25)

    raise TimeoutError(
        "Both switches did not connect to the controller in time."
    )


def wait_for_baseline(controller_proc, controller_log, timeout=BASELINE_TIMEOUT):
    log(
        "Waiting for controller to establish its 40-sample legitimate baseline.",
        CURRENT_LOG,
    )

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if controller_proc.poll() is not None:
            raise RuntimeError(
                "Controller exited before baseline establishment."
            )

        content = controller_log.read_text(
            encoding="utf-8",
            errors="replace",
        ) if controller_log.exists() else ""

        if "P BASELINE ESTABLISHED:" in content:
            match = re.search(
                r"P BASELINE ESTABLISHED: h1 -> h4 median =([\d.]+) Mbps",
                content,
            )

            if match:
                return float(match.group(1))

            return None

        time.sleep(0.25)

    raise TimeoutError(
        "Controller did not establish its baseline within "
        f"{timeout} seconds. Check the controller log."
    )


# ------------------------------------------------------------
# Controller process management
# ------------------------------------------------------------

def start_controller(mitigation_enabled, controller_log):
    controller_path = PROJECT_DIR / CONTROLLER_SCRIPT

    if not controller_path.is_file():
        raise FileNotFoundError(
            f"Controller script not found: {controller_path}"
        )

    env = os.environ.copy()

    env["SDN_ENABLE_MITIGATION"] = (
        "1" if mitigation_enabled else "0"
    )

    controller_file = open(
        controller_log,
        "w",
        encoding="utf-8",
    )

    process = subprocess.Popen(
        ["osken-manager", CONTROLLER_SCRIPT],
        cwd=PROJECT_DIR,
        env=env,
        stdout=controller_file,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        wait_for_controller(process)
    except Exception:
        process.terminate()
        process.wait(timeout=5)
        controller_file.close()
        raise

    return process, controller_file


def stop_controller(process, controller_file):
    if process is not None and process.poll() is None:
        process.terminate()

        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    if controller_file is not None:
        controller_file.close()


# ------------------------------------------------------------
# Mininet validation
# ------------------------------------------------------------

def start_network():
    net = create_topology()
    net.build()
    net.start()

    time.sleep(2)

    for host, expected_ip in HOSTS.items():
        actual_ip = net.get(host).IP()

        if actual_ip != expected_ip:
            raise RuntimeError(
                f"{host} has IP {actual_ip}; expected {expected_ip}."
            )

    return net


# ------------------------------------------------------------
# Legitimate probe
# ------------------------------------------------------------

def start_probe(net, trial_dir):
    h1 = net.get("h1")
    h4 = net.get("h4")

    server_log = trial_dir / "iperf_server.log"
    probe_log = trial_dir / "probe.json"

    server_file = open(server_log, "w", encoding="utf-8")

    server_proc = h4.popen(
        [
            "iperf3",
            "-s",
            "-1",
            "-p",
            str(IPERF_PORT),
        ],
        stdout=server_file,
        stderr=subprocess.STDOUT,
    )

    time.sleep(1)

    if server_proc.poll() is not None:
        server_file.close()
        raise RuntimeError(
            "The h4 iperf3 server exited before the probe started."
        )

    probe_file = open(probe_log, "w", encoding="utf-8")

    probe_proc = h1.popen(
        [
            "iperf3",
            "-c",
            HOSTS["h4"],
            "-p",
            str(IPERF_PORT),
            "-t",
            str(PROBE_DURATION),
            "-i",
            "1",
            "-J",
        ],
        stdout=probe_file,
        stderr=subprocess.STDOUT,
    )

    return (
        probe_proc,
        server_proc,
        probe_file,
        server_file,
        probe_log,
    )


def finish_probe(probe_proc, server_proc, probe_file, server_file):
    try:
        probe_proc.wait(timeout=PROBE_DURATION + 30)
    except subprocess.TimeoutExpired:
        probe_proc.terminate()
        raise TimeoutError("The legitimate iperf3 probe timed out.")

    probe_file.close()
    server_file.close()

    if server_proc.poll() is None:
        server_proc.terminate()

        try:
            server_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server_proc.kill()
            server_proc.wait(timeout=3)


def parse_iperf_results(probe_log):
    if not probe_log.exists():
        return None, None, None

    try:
        data = json.loads(probe_log.read_text(encoding="utf-8"))

        if data.get("error"):
            return None, None, None

        end = data.get("end", {})
        receiver = end.get("sum_received", {})
        sender = end.get("sum_sent", {})

        receiver_bps = receiver.get("bits_per_second")
        sender_bps = sender.get("bits_per_second")
        retransmits = sender.get("retransmits")

        receiver_mbps = (
            round(receiver_bps / 1_000_000, 4)
            if receiver_bps is not None else None
        )

        sender_mbps = (
            round(sender_bps / 1_000_000, 4)
            if sender_bps is not None else None
        )

        return receiver_mbps, sender_mbps, retransmits

    except (json.JSONDecodeError, OSError, TypeError):
        return None, None, None


# ------------------------------------------------------------
# Attack execution
# ------------------------------------------------------------

def start_attack(net, tcp_script, trial_dir, burst, period):
    h2 = net.get("h2")
    h4 = net.get("h4")

    receiver_log = trial_dir / "attack_receiver.log"
    client_log = trial_dir / "attack_client.log"

    receiver_file = open(receiver_log, "w", encoding="utf-8")
    client_file = open(client_log, "w", encoding="utf-8")

    receiver_proc = h4.popen(
        ["python3", str(tcp_script), "server"],
        stdout=receiver_file,
        stderr=subprocess.STDOUT,
    )

    time.sleep(1)

    if receiver_proc.poll() is not None:
        receiver_file.close()
        client_file.close()
        raise RuntimeError("The TCP attack receiver failed to start.")

    client_proc = h2.popen(
        [
            "python3",
            str(tcp_script),
            "client",
            str(ATTACK_DURATION),
            str(burst),
            str(period),
            HOSTS["h4"],
        ],
        stdout=client_file,
        stderr=subprocess.STDOUT,
    )

    time.sleep(1)

    if client_proc.poll() is not None:
        receiver_proc.terminate()
        receiver_file.close()
        client_file.close()
        raise RuntimeError("The TCP attack client exited prematurely.")

    return (
        client_proc,
        receiver_proc,
        client_file,
        receiver_file,
        client_log,
    )


def finish_attack(client_proc, receiver_proc, client_file, receiver_file):
    try:
        client_proc.wait(timeout=ATTACK_DURATION + 20)
    except subprocess.TimeoutExpired:
        client_proc.terminate()
        raise TimeoutError("The TCP attack client timed out.")

    if receiver_proc.poll() is None:
        receiver_proc.terminate()

        try:
            receiver_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            receiver_proc.kill()
            receiver_proc.wait(timeout=3)

    client_file.close()
    receiver_file.close()


def parse_attack_bytes(client_log):
    if not client_log.exists():
        return None

    content = client_log.read_text(
        encoding="utf-8",
        errors="replace",
    )

    match = re.search(
        r"bytes accepted by local TCP socket:\s*([\d,]+)",
        content,
    )

    if match:
        return int(match.group(1).replace(",", ""))

    return None


# ------------------------------------------------------------
# Controller log analysis
# ------------------------------------------------------------

def analyze_controller_log(controller_log):
    content = controller_log.read_text(
        encoding="utf-8",
        errors="replace",
    ) if controller_log.exists() else ""

    def timing(event):
        match = re.search(
            rf"TIMING event={re.escape(event)} elapsed_s=([\d.]+)",
            content,
        )
        return float(match.group(1)) if match else None

    baseline_match = re.search(
        r"P BASELINE ESTABLISHED: h1 -> h4 median =([\d.]+) Mbps",
        content,
    )

    return {
        "baseline_mbps": (
            float(baseline_match.group(1))
            if baseline_match else None
        ),
        "probe_first_seen_s": timing("Probe_first_seen"),
        "baseline_established_s": timing("BASELINE_ESTABLISHED"),
        "attack_first_seen_s": timing("ATTACK_FIRST_SEEN"),
        "attack_detected_s": timing("ATTACK_DETECTED"),
        "mitigation_installed_s": timing("MITIGATION_INSTALLED"),
        "mitigation_removed_s": timing("MITIGATION_REMOVED"),
        "attack_detected": "ATTACK CONDITIONS MET" in content,
        "mitigation_installed": "MITIGATION INSTALLED:" in content,
        "mitigation_disabled": "MITIGATION DISABLED:" in content,
        "dtw_candidate_found": "DTW VICTIM CANDIDATE:" in content,
        "dtw_expected_victim": (
            "ip=10.0.0.4" in content
        ),
    }


# ------------------------------------------------------------
# One complete experiment
# ------------------------------------------------------------

def run_trial(group, trial_number, config, output_dir, tcp_script):
    global CURRENT_LOG

    trial_name = f"group_{group}_trial_{trial_number:02d}"
    trial_dir = output_dir / trial_name
    trial_dir.mkdir(parents=True, exist_ok=True)

    CURRENT_LOG = trial_dir / "experiment.log"
    controller_log = trial_dir / "controller.log"

    mitigation_enabled = GROUPS[group]["mitigation"]
    burst = config["burst"]
    period = config["period"]

    log("=" * 65, CURRENT_LOG)
    log(f"STARTING {trial_name}", CURRENT_LOG)
    log(f"Group: {GROUPS[group]['name']}", CURRENT_LOG)
    log(f"Mitigation enabled: {mitigation_enabled}", CURRENT_LOG)
    log(f"Probe duration: {PROBE_DURATION}s", CURRENT_LOG)

    if burst is not None:
        log(
            f"Attack duration={ATTACK_DURATION}s "
            f"burst={burst}s period={period}s",
            CURRENT_LOG,
        )
    else:
        log("No attack in this trial.", CURRENT_LOG)

    controller_proc = None
    controller_file = None
    net = None

    probe_proc = None
    probe_server = None
    probe_file = None
    probe_server_file = None

    attack_client = None
    attack_receiver = None
    attack_client_file = None
    attack_receiver_file = None
    attack_client_log = None

    try:
        # Start a new controller for this trial.
        ensure_controller_port_available()

        controller_proc, controller_file = start_controller(
            mitigation_enabled,
            controller_log,
        )

        # Start a fresh Mininet topology.
        log("Starting Mininet topology.", CURRENT_LOG)
        net = start_network()

        wait_for_switches(controller_proc, controller_log)

        log("Both switches connected to OS-Ken.", CURRENT_LOG)

        # Start the legitimate probe first.
        log(
            "Starting legitimate h1 -> h4 iperf3 probe "
            f"on port {IPERF_PORT}.",
            CURRENT_LOG,
        )

        (
            probe_proc,
            probe_server,
            probe_file,
            probe_server_file,
            probe_log,
        ) = start_probe(net, trial_dir)

        # Do not start the attack until the controller has its baseline.
        baseline_mbps = wait_for_baseline(
            controller_proc,
            controller_log,
        )

        log(
            f"Controller baseline established: {baseline_mbps} Mbps",
            CURRENT_LOG,
        )

        # Start attack only in Groups B, C, and D.
        if burst is not None:
            log(
                "Starting attack after baseline establishment.",
                CURRENT_LOG,
            )

            (
                attack_client,
                attack_receiver,
                attack_client_file,
                attack_receiver_file,
                attack_client_log,
            ) = start_attack(
                net,
                tcp_script,
                trial_dir,
                burst,
                period,
            )

            log("Attack processes started.", CURRENT_LOG)

            finish_attack(
                attack_client,
                attack_receiver,
                attack_client_file,
                attack_receiver_file,
            )

            log("Attack traffic completed.", CURRENT_LOG)

        # The legitimate probe always runs for its full 100 seconds.
        finish_probe(
            probe_proc,
            probe_server,
            probe_file,
            probe_server_file,
        )

        log("Legitimate probe completed.", CURRENT_LOG)

        # Allow final controller statistics to be processed.
        time.sleep(2)

        controller_data = analyze_controller_log(controller_log)

        receiver_mbps, sender_mbps, retransmits = (
            parse_iperf_results(probe_log)
        )

        attack_bytes = (
            parse_attack_bytes(attack_client_log)
            if attack_client_log is not None else None
        )

        result = {
            "trial": trial_name,
            "group": group,
            "group_name": GROUPS[group]["name"],
            "trial_number": trial_number,
            "mitigation_enabled": mitigation_enabled,
            "burst_seconds": burst,
            "period_seconds": period,
            "probe_duration_seconds": PROBE_DURATION,
            "attack_duration_seconds": (
                ATTACK_DURATION if burst is not None else 0
            ),
            "baseline_mbps": (
                controller_data["baseline_mbps"] or baseline_mbps
            ),
            "probe_receiver_mbps": receiver_mbps,
            "probe_sender_mbps": sender_mbps,
            "tcp_retransmits": retransmits,
            "attack_bytes_accepted": attack_bytes,
            "probe_first_seen_s": controller_data["probe_first_seen_s"],
            "baseline_established_s": controller_data["baseline_established_s"],
            "attack_first_seen_s": controller_data["attack_first_seen_s"],
            "attack_detected_s": controller_data["attack_detected_s"],
            "mitigation_installed_s": controller_data["mitigation_installed_s"],
            "mitigation_removed_s": controller_data["mitigation_removed_s"],
            "attack_detected": controller_data["attack_detected"],
            "mitigation_installed": controller_data["mitigation_installed"],
            "mitigation_disabled": controller_data["mitigation_disabled"],
            "dtw_candidate_found": controller_data["dtw_candidate_found"],
            "dtw_expected_victim": controller_data["dtw_expected_victim"],
            "status": "COMPLETED",
        }

        log(f"Trial completed: {trial_name}", CURRENT_LOG)
        log(
            f"Probe receiver throughput: {receiver_mbps} Mbps",
            CURRENT_LOG,
        )
        log(
            f"Attack detected: {result['attack_detected']}",
            CURRENT_LOG,
        )
        log(
            f"Mitigation installed: {result['mitigation_installed']}",
            CURRENT_LOG,
        )

        return result

    except Exception as exc:
        log(
            f"TRIAL FAILED: {type(exc).__name__}: {exc}",
            CURRENT_LOG,
        )

        return {
            "trial": trial_name,
            "group": group,
            "group_name": GROUPS[group]["name"],
            "trial_number": trial_number,
            "mitigation_enabled": mitigation_enabled,
            "burst_seconds": burst,
            "period_seconds": period,
            "probe_duration_seconds": PROBE_DURATION,
            "attack_duration_seconds": (
                ATTACK_DURATION if burst is not None else 0
            ),
            "status": f"FAILED: {type(exc).__name__}: {exc}",
        }

    finally:
        # Stop any remaining host-side processes.
        for process in (
            attack_client,
            attack_receiver,
            probe_proc,
            probe_server,
        ):
            if process is not None and process.poll() is None:
                process.terminate()

                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)

        for file_handle in (
            attack_client_file,
            attack_receiver_file,
            probe_file,
            probe_server_file,
        ):
            if file_handle is not None and not file_handle.closed:
                file_handle.close()

        # Stop Mininet before stopping the controller.
        if net is not None:
            log("Stopping Mininet.", CURRENT_LOG)
            net.stop()

        stop_controller(controller_proc, controller_file)

        log(f"Finished cleanup for {trial_name}.", CURRENT_LOG)


# ------------------------------------------------------------
# Summary
# ------------------------------------------------------------

def write_summary(results, summary_path):
    columns = [
        "group",
        "group_name",
        "total_trials",
        "completed_trials",
        "failed_trials",
        "mean_probe_receiver_mbps",
        "mean_baseline_mbps",
        "detected_trials",
        "mitigation_trials",
        "expected_victim_trials",
    ]

    with open(summary_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for group in ("A", "B", "C", "D"):
            group_results = [
                row for row in results
                if row.get("group") == group
            ]

            completed = [
                row for row in group_results
                if row.get("status") == "COMPLETED"
            ]

            probe_values = [
                row["probe_receiver_mbps"]
                for row in completed
                if row.get("probe_receiver_mbps") is not None
            ]

            baseline_values = [
                row["baseline_mbps"]
                for row in completed
                if row.get("baseline_mbps") is not None
            ]

            writer.writerow({
                "group": group,
                "group_name": GROUPS[group]["name"],
                "total_trials": len(group_results),
                "completed_trials": len(completed),
                "failed_trials": len(group_results) - len(completed),
                "mean_probe_receiver_mbps": (
                    round(statistics.mean(probe_values), 4)
                    if probe_values else ""
                ),
                "mean_baseline_mbps": (
                    round(statistics.mean(baseline_values), 4)
                    if baseline_values else ""
                ),
                "detected_trials": sum(
                    bool(row.get("attack_detected"))
                    for row in completed
                ),
                "mitigation_trials": sum(
                    bool(row.get("mitigation_installed"))
                    for row in completed
                ),
                "expected_victim_trials": sum(
                    bool(row.get("dtw_expected_victim"))
                    for row in completed
                ),
            })


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Run the complete four-group, 40-trial SDN experiment."
    )

    parser.add_argument(
        "--output-dir",
        default=str(PROJECT_DIR / "results_40_trials"),
    )

    parser.add_argument(
        "--start-group",
        choices=("A", "B", "C", "D"),
        default="A",
        help="Start at this group. Useful for resuming after a failure.",
    )

    args = parser.parse_args()

    if os.geteuid() != 0:
        parser.error("Run this script with sudo.")

    if not shutil.which("osken-manager"):
        parser.error("osken-manager was not found in PATH.")

    tcp_script = PROJECT_DIR / "tcp_burst.py"
    controller_script = PROJECT_DIR / CONTROLLER_SCRIPT

    if not tcp_script.is_file():
        parser.error(f"Missing TCP attack script: {tcp_script}")

    if not controller_script.is_file():
        parser.error(f"Missing controller script: {controller_script}")

    controller_source = controller_script.read_text(
        encoding="utf-8",
        errors="replace",
    )

    if "SDN_ENABLE_MITIGATION" not in controller_source:
        parser.error(
            "Controller mitigation switch is missing. "
            "Apply the SDN_ENABLE_MITIGATION change first."
        )

    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")

    master_csv = output_dir / f"master_results_{run_id}.csv"
    summary_csv = output_dir / f"group_summary_{run_id}.csv"
    master_log = output_dir / f"full_experiment_{run_id}.log"

    global CURRENT_LOG
    CURRENT_LOG = master_log

    columns = [
        "trial",
        "group",
        "group_name",
        "trial_number",
        "mitigation_enabled",
        "burst_seconds",
        "period_seconds",
        "probe_duration_seconds",
        "attack_duration_seconds",
        "baseline_mbps",
        "probe_receiver_mbps",
        "probe_sender_mbps",
        "tcp_retransmits",
        "attack_bytes_accepted",
        "probe_first_seen_s",
        "baseline_established_s",
        "attack_first_seen_s",
        "attack_detected_s",
        "mitigation_installed_s",
        "mitigation_removed_s",
        "attack_detected",
        "mitigation_installed",
        "mitigation_disabled",
        "dtw_candidate_found",
        "dtw_expected_victim",
        "status",
    ]

    results = []

    start_index = ("A", "B", "C", "D").index(args.start_group)
    groups_to_run = ("A", "B", "C", "D")[start_index:]

    log("=" * 70, master_log)
    log("STARTING AUTOMATED 40-TRIAL SDN EXPERIMENT", master_log)
    log(f"Output directory: {output_dir}", master_log)
    log(f"Master CSV: {master_csv}", master_log)
    log(f"Summary CSV: {summary_csv}", master_log)
    log(f"Probe: h1 -> h4, TCP port {IPERF_PORT}, {PROBE_DURATION}s", master_log)
    log(f"Attack: h2 -> h4, TCP port {ATTACK_PORT}, {ATTACK_DURATION}s", master_log)
    log(f"Groups selected: {groups_to_run}", master_log)

    for group in groups_to_run:
        log("=" * 70, master_log)
        log(f"STARTING GROUP {group}: {GROUPS[group]['name']}", master_log)

        for trial_number, config in enumerate(
            GROUPS[group]["trials"],
            start=1,
        ):
            log(
                f"Starting Group {group}, trial {trial_number}/10.",
                master_log,
            )

            result = run_trial(
                group,
                trial_number,
                config,
                output_dir,
                tcp_script,
            )

            results.append(result)
            append_csv(master_csv, result, columns)

            # Update summary after every trial so partial runs retain results.
            write_summary(results, summary_csv)

            log(
                f"Recorded {result.get('trial')} "
                f"with status {result.get('status')}.",
                master_log,
            )

        log(f"GROUP {group} COMPLETED.", master_log)

    log("=" * 70, master_log)
    log("AUTOMATED EXPERIMENT FINISHED.", master_log)
    log(f"Master results: {master_csv}", master_log)
    log(f"Group summary: {summary_csv}", master_log)

    completed = sum(
        row.get("status") == "COMPLETED"
        for row in results
    )

    failed = len(results) - completed

    log(
        f"Trials recorded: {len(results)}; "
        f"completed: {completed}; failed: {failed}.",
        master_log,
    )


if __name__ == "__main__":
    CURRENT_LOG = Path("/tmp/sdn_experiment_startup.log")
    main()
