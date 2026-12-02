#!/usr/bin/env python3
"""
SDN Mitigation Controller
Stage 2: Learning switch + network-wide monitoring + TCP low-rate attack
detection, DTW victim validation, and targeted OpenFlow mitigation.

OpenFlow 1.3 / OS-Ken

Topology assumed by this experiment:
    h1 (10.0.0.1) -- s1 port 1
    h2 (10.0.0.2) -- s1 port 2  [attacker]
    h3 (10.0.0.3) -- s1 port 3
                         s1 port 4 -- s2 port 1
    h4 (10.0.0.4) -- s2 port 2  [victim]
    h5 (10.0.0.5) -- s2 port 3
    h6 (10.0.0.6) -- s2 port 4

Important experiment requirement:
    Keep a legitimate TCP performance flow from h1 to h4 active during
    baseline and attack measurements. P measures this flow, not the attack
    flow, so attack traffic cannot artificially inflate the P metric.
"""
from datetime import datetime
import math
import statistics
import time
from collections import deque
import os
from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    DEAD_DISPATCHER,
    set_ev_cls,
)
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet, ethernet, ipv4, tcp, udp
from os_ken.lib import hub


# ---------------------------------------------------------------------
# Controller / topology configuration
# ---------------------------------------------------------------------

POLL_INTERVAL = 0.5

FLOW_PRIORITY = 10
LEARNING_PRIORITY = 1

# Mininet datapath IDs are normally 1 and 2 for this topology.
S1_DPID = 1
S2_DPID = 2

S1_TRUNK_PORT = 4
S2_TRUNK_PORT = 1
S2_HOST_PORTS = {
    2: ("h4", "10.0.0.4"),
    3: ("h5", "10.0.0.5"),
    4: ("h6", "10.0.0.6"),
}

ATTACKER_IP = "10.0.0.2"       # h2
EXPECTED_VICTIM_IP = "10.0.0.4"  # h4
PERFORMANCE_SRC_IP = "10.0.0.1"  # h1: legitimate TCP probe
VICTIM_TCP_PORT = None           # None means match all TCP destination ports

# Detection-window settings. These are starting experimental parameters,
# not validated universal thresholds.
WINDOW_SAMPLES = 20              # 20 * 0.5 seconds = 10 seconds
WARMUP_SAMPLES = 40              # 20 seconds of legitimate baseline
P_THRESHOLD = 0.85               # P triggers below 85% of baseline
P_CONFIRM_SAMPLES = 3            # require three consecutive low samples
TCP_BURST_RATIO = 3.0            # current rate / previous rate
TCP_BURST_MIN_MBPS = 0.02        # ignore tiny rate changes
TCP_BURST_COUNT = 2              # number of upward transitions in window

TCP_SUSTAINED_MIN_MBPS = 0.10
TCP_SUSTAINED_MIN_SAMPLES = 8

MITIGATION_PRIORITY = 65535
MITIGATION_HARD_TIMEOUT = 30
DETECTION_CORRELATION_WINDOW = 5.0
MITIGATION_COOKIE = 0x53444E0000000001

ENABLE_MITTIGATION = (os.getenv("SDN_ENABLE_MITIGATION", "1") != "0")

class SDNMitigation(app_manager.OSKenApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SDNMitigation, self).__init__(*args, **kwargs)

        self.controller_start_monotonic = time.monotonic()
        self.probe_first_seen_logged = False
        self.attack_first_seen_logged = False

        self.mac_to_port = {}
        self.datapaths = {}

        self.previous_flow_stats = {}
        self.previous_port_stats = {}

        # P: legitimate h1 -> h4 TCP throughput samples.
        self.performance_samples = deque(maxlen=WARMUP_SAMPLES)
        self.performance_baseline = None
        self.probe_detected = False
        self.p_low_count = 0

        # F: h2 -> h4 TCP throughput samples.
        self.attack_samples = deque(maxlen=WINDOW_SAMPLES)

        # Port-rate histories used by DTW. Values are Mbps.
        self.port_rate_history = {}
        self.trunk_rate_history = deque(maxlen=WINDOW_SAMPLES)

        self.p_condition = False
        self.f_condition = False
        self.p_condition_since = None
        self.f_condition_since = None
        self.attack_confirmed = False

        self.mitigation_active = False
        self.mitigation_until = 0.0
        self.last_dtw_result = None

        self.monitor_thread = hub.spawn(self._monitor)

        self.logger.info(
            "SDN Mitigation Controller initialized: attacker=%s victim=%s",
            ATTACKER_IP, EXPECTED_VICTIM_IP
        )

    # -----------------------------------------------------------------
    # General OpenFlow helpers
    # -----------------------------------------------------------------

    def add_flow(
        self, datapath, priority, match, actions,
        idle_timeout=60, hard_timeout=0
    ):
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        flow_mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout
        )
        datapath.send_msg(flow_mod)

    def log_timing(self, event):
        elapsed = time.monotonic() - self.controller_start_monotonic
        wall_time = datetime.now().astimezone().isoformat(
            timespec="milliseconds"
        )

        self.logger.info(
            "TIMING event=%s elapsed_s=%.3f wall_time=%s",
            event,
            elapsed,
            wall_time
        )

    def install_mitigation(self, victim_ip):
        """Drop TCP packets from the configured attacker to the victim."""
        datapath = self.datapaths.get(S1_DPID)
        if datapath is None:
            self.logger.error("MITIGATION FAILED: s1 is not connected")
            return

        if self.mitigation_active:
            self.logger.info("Mitigation already active; not reinstalling")
            return

        parser = datapath.ofproto_parser

        match_fields = {
            "in_port": 2,
            "eth_type": 0x0800,
            "ipv4_src": ATTACKER_IP,
            "ipv4_dst": victim_ip,
            "ip_proto": 6,  # TCP
        }
        if VICTIM_TCP_PORT is not None:
            match_fields["tcp_dst"] = VICTIM_TCP_PORT

        match = parser.OFPMatch(**match_fields)

        # An empty instruction list means matching packets are dropped.
        flow_mod = parser.OFPFlowMod(
            datapath=datapath,
            cookie=MITIGATION_COOKIE,
            cookie_mask=0xFFFFFFFFFFFFFFFF,
            table_id=0,
            command=datapath.ofproto.OFPFC_ADD,
            priority=MITIGATION_PRIORITY,
            match=match,
            instructions=[],
            idle_timeout=0,
            hard_timeout=MITIGATION_HARD_TIMEOUT
        )
        datapath.send_msg(flow_mod)

        self.mitigation_active = True
        self.mitigation_until = time.monotonic() + MITIGATION_HARD_TIMEOUT
        self.log_timing("MITIGATION_INSTALLED")
        self.logger.warning(
            "MITIGATION INSTALLED: attacker=%s victim=%s protocol=TCP "
            "switch=s1 ingress_port=2 hard_timeout=%ss",
            ATTACKER_IP, victim_ip, MITIGATION_HARD_TIMEOUT
        )

    def remove_mitigation(self):
        datapath = self.datapaths.get(S1_DPID)
        if datapath is None:
            self.mitigation_active = False
            self.mitigation_until = 0.0
            return

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        flow_mod = parser.OFPFlowMod(
            datapath=datapath,
            cookie=MITIGATION_COOKIE,
            cookie_mask=0xFFFFFFFFFFFFFFFF,
            table_id=ofproto.OFPTT_ALL,
            command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
            match=parser.OFPMatch()
        )
        datapath.send_msg(flow_mod)

        self.mitigation_active = False
        self.mitigation_until = 0.0
        # Allow a still-active attack to be detected and mitigated again.
        self.attack_confirmed = False
        self.p_condition_since = None
        self.f_condition_since = None
        self.log_timing("MITIGATION_REMOVED")
        self.logger.info("MITIGATION REMOVED")

    # -----------------------------------------------------------------
    # Switch connection
    # -----------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        # Table-miss: send unknown packets to the controller.
        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]
        self.add_flow(datapath, 0, match, actions, idle_timeout=0)

        self.logger.info("SWITCH CONNECTED: dpid=%s", datapath.id)

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER]
    )
    def state_change_handler(self, ev):
        datapath = ev.datapath

        if ev.state == MAIN_DISPATCHER:
            self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(datapath.id, None)
            self.logger.info("SWITCH DISCONNECTED: dpid=%s", datapath.id)

    # -----------------------------------------------------------------
    # Learning-switch packet forwarding
    # -----------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None or eth.ethertype == 0x88CC:
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # Learn source MAC address.
        self.mac_to_port[dpid][eth.src] = in_port

        # Determine destination port.
        out_port = self.mac_to_port[dpid].get(
            eth.dst, ofproto.OFPP_FLOOD
        )
        actions = [parser.OFPActionOutput(out_port)]

        # Install an individual monitoring rule for known-destination
        # IPv4 traffic.
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if ip_pkt is not None and out_port != ofproto.OFPP_FLOOD:
            match_fields = {
                "in_port": in_port,
                "eth_type": 0x0800,
                "ipv4_src": ip_pkt.src,
                "ipv4_dst": ip_pkt.dst,
                "ip_proto": ip_pkt.proto
            }

            tcp_pkt = pkt.get_protocol(tcp.tcp)
            udp_pkt = pkt.get_protocol(udp.udp)

            if tcp_pkt is not None:
                match_fields["tcp_src"] = tcp_pkt.src_port
                match_fields["tcp_dst"] = tcp_pkt.dst_port
            elif udp_pkt is not None:
                match_fields["udp_src"] = udp_pkt.src_port
                match_fields["udp_dst"] = udp_pkt.dst_port

            match = parser.OFPMatch(**match_fields)
            self.add_flow(
                datapath, FLOW_PRIORITY, match, actions
            )

        # Ordinary L2 forwarding rule for non-IPv4 traffic, such as ARP.
        elif out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(
                in_port=in_port,
                eth_dst=eth.dst
            )
            self.add_flow(
                datapath, LEARNING_PRIORITY, match, actions
            )

        # Forward the current packet.
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )
        datapath.send_msg(out)

    # -----------------------------------------------------------------
    # Periodic OpenFlow statistics collection
    # -----------------------------------------------------------------

    def _monitor(self):
        while True:
            for datapath in list(self.datapaths.values()):
                parser = datapath.ofproto_parser
                ofproto = datapath.ofproto

                flow_request = parser.OFPFlowStatsRequest(datapath)
                datapath.send_msg(flow_request)

                port_request = parser.OFPPortStatsRequest(
                    datapath, 0, ofproto.OFPP_ANY
                )
                datapath.send_msg(port_request)

            if self.mitigation_active and time.monotonic() >= self.mitigation_until:
                self.logger.info(
                    "Mitigation timeout reached; removing controller rule"
                )
                self.remove_mitigation()

            hub.sleep(POLL_INTERVAL)

    # -----------------------------------------------------------------
    # TCP burst feature detector
    # -----------------------------------------------------------------

    @staticmethod
    def dss_burst_count(samples):
        """
        Count significant upward rate transitions in a sample window.
        This adapts the reference DSS-KB idea to TCP Mbps samples.
        It is a candidate feature detector and must be calibrated against
        normal traffic and the actual low-rate attack generator.
        """
        if len(samples) < 2:
            return 0

        bursts = 0
        for previous, current in zip(samples, list(samples)[1:]):
            if (
                current >= TCP_BURST_MIN_MBPS
                and current > max(previous, 0.001) * TCP_BURST_RATIO
            ):
                bursts += 1
        return bursts

    # -----------------------------------------------------------------
    # DTW victim identification
    # -----------------------------------------------------------------

    @staticmethod
    def _normalize_sequence(sequence):
        values = list(sequence)
        if len(values) < 3:
            return None

        mean_value = statistics.mean(values)
        std_value = statistics.pstdev(values)

        if std_value < 1e-9:
            return None

        return [(value - mean_value) / std_value for value in values]

    @classmethod
    def dtw_distance(cls, first, second):
        """Z-normalized DTW distance; lower means more similar shape."""
        a = cls._normalize_sequence(first)
        b = cls._normalize_sequence(second)

        if a is None or b is None:
            return float("inf")

        rows = len(a)
        cols = len(b)
        previous = [float("inf")] * (cols + 1)
        previous[0] = 0.0

        for i in range(1, rows + 1):
            current = [float("inf")] * (cols + 1)
            for j in range(1, cols + 1):
                cost = abs(a[i - 1] - b[j - 1])
                current[j] = cost + min(
                    previous[j],
                    current[j - 1],
                    previous[j - 1]
                )
            previous = current

        return previous[cols] / max(rows, cols)

    def identify_victim_dtw(self):
        trunk = list(self.trunk_rate_history)
        if len(trunk) < WINDOW_SAMPLES:
            self.logger.info(
                "DTW waiting for samples: trunk=%s/%s",
                len(trunk), WINDOW_SAMPLES
            )
            return None

        results = {}
        for port, (host, ip_addr) in S2_HOST_PORTS.items():
            history = self.port_rate_history.get((S2_DPID, port))
            if history is None or len(history) < WINDOW_SAMPLES:
                continue

            distance = self.dtw_distance(
                trunk[-WINDOW_SAMPLES:],
                list(history)[-WINDOW_SAMPLES:]
            )
            results[ip_addr] = (distance, host, port)

        finite_results = {
            ip: result for ip, result in results.items()
            if math.isfinite(result[0])
        }
        if not finite_results:
            self.logger.warning("DTW could not identify a victim: insufficient variation")
            return None

        victim_ip, (distance, host, port) = min(
            finite_results.items(), key=lambda item: item[1][0]
        )

        self.last_dtw_result = (victim_ip, distance)
        self.logger.warning(
            "DTW VICTIM CANDIDATE: host=%s ip=%s s2_port=%s distance=%.4f",
            host, victim_ip, port, distance
        )
        return victim_ip

    # -----------------------------------------------------------------
    # Detection decision and mitigation
    # -----------------------------------------------------------------
    def evaluate_detection(self, current_probe_mbps):
        #Waiting: do not collect baseline samples until legitimate
        #h1 -> h4 TCP traffic has actually been observed.

        if current_probe_mbps > 0 and not self.probe_first_seen_logged:
            self.probe_first_seen_logged = True
            self.log_timing("Probe_first_seen")

        if(
            not self.attack_first_seen_logged
            and any(rate > 0 for rate in self.attack_samples)
        ):
            self.attack_first_seen_logged = True
            self.log_timing("ATTACK_FIRST_SEEN")

        if not self.probe_detected:
            if current_probe_mbps > 0:
                self.probe_detected = True
                self.logger.info("LEGITIMATE PROBE DETECTED: Beginning baseline collection")
            else:
                return

        if self.performance_baseline is None:
            if current_probe_mbps <= 0:
                return

            self.performance_samples.append(current_probe_mbps)
            self.logger.info(
                "BASELINE COLLECTION: %s/%s samples probe=%.3f Mbps",
                len(self.performance_samples),
                WARMUP_SAMPLES,
                current_probe_mbps
            )
            if len(self.performance_samples) >= WARMUP_SAMPLES:
                baseline = statistics.median(self.performance_samples)

                if baseline <= 0:
                    self.logger.warning(
                        "P BASELINE INVALID: legitimate probe throughput was zero"
                    )

                    self.performance_samples.clear()
                    self.probe_detected = False
                else:
                    self.performance_baseline = baseline
                    self.log_timing("BASELINE_ESTABLISHED")
                    self.logger.info(
                        "P BASELINE ESTABLISHED: h1 -> h4 median =%.3f Mbps "
                        "from %s samples",
                        baseline,
                        WARMUP_SAMPLES
                    )

                return
        if self.performance_baseline is None:
            return
        threshold = self.performance_baseline * P_THRESHOLD

        if current_probe_mbps < threshold:
            self.p_low_count += 1
        else:
            self.p_low_count = 0

        self.p_condition = self.p_low_count >= P_CONFIRM_SAMPLES

        attack_samples = list(self.attack_samples)
        burst_count = self.dss_burst_count(attack_samples)

        sustained_count = sum(
            rate >= TCP_SUSTAINED_MIN_MBPS
            for rate in attack_samples
        )

        self.f_condition = (
            len(attack_samples) >= WINDOW_SAMPLES
            and (
		burst_count >= TCP_BURST_COUNT
		or sustained_count >= TCP_SUSTAINED_MIN_SAMPLES
		)
	)

        self.logger.info(
            "[DETECTION_CHECK] P=%s F=%s probe=%.3f "
            "Threshold=%.3f p_low_count=%s "
            "attack_samples=%s burst_count=%s sustained_count=%s",
            self.p_condition,
            self.f_condition,
            current_probe_mbps,
            threshold,
            self.p_low_count,
            len(attack_samples),
            burst_count,
            sustained_count
        )

            # Temporal correlation of P and F conditions.
        now = time.monotonic()

        if self.p_condition and self.p_condition_since is None:
            self.p_condition_since = now
            self.logger.info("P CONDITION LATCHED")

        if self.f_condition and self.f_condition_since is None:
            self.f_condition_since = now
            self.logger.info("F CONDITION LATCHED")

        # Expire conditions outside the correlation window.
        if (
            self.p_condition_since is not None
            and now - self.p_condition_since > DETECTION_CORRELATION_WINDOW
        ):
            self.p_condition_since = None

        if (
            self.f_condition_since is not None
            and now - self.f_condition_since > DETECTION_CORRELATION_WINDOW
        ):
            self.f_condition_since = None

        p_recent = self.p_condition_since is not None
        f_recent = self.f_condition_since is not None

        if p_recent and f_recent and not self.attack_confirmed:
            self.attack_confirmed = True

            self.log_timing("ATTACK_DETECTED")

            self.logger.warning(
                "ATTACK CONDITIONS MET WITHIN %.1f SECOND CORRELATION WINDOW: "
                "P=TRUE and F=TRUE attacker=%s expected_victim=%s",
                DETECTION_CORRELATION_WINDOW,
                ATTACKER_IP,
                EXPECTED_VICTIM_IP
            )

            victim_ip = self.identify_victim_dtw()

            if victim_ip is None:
                self.logger.warning(
                    "No mitigation installed: DTW victim identification unavailable"
                )

            elif victim_ip != EXPECTED_VICTIM_IP:
                self.logger.warning(
                    "No mitigation installed: DTW candidate %s does not match "
                    "configured victim %s",
                    victim_ip,
                    EXPECTED_VICTIM_IP
                )

            else:
                if ENABLE_MITIGATION:
                    self.install_mitigation(victim_ip)
                else:
                    self.logger.warning(
                        "MITIGATION DISABLED: attack detected and victim "
                        "identified, but no drop rule will be installed"
                    )

    # -----------------------------------------------------------------
    # Process flow statistics
    # -----------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        msg = ev.msg
        dpid = msg.datapath.id
        now = time.monotonic()

        total_tcp_mbps = 0.0
        probe_tcp_mbps = 0.0
        attack_tcp_mbps = 0.0

        for stat in msg.body:
            # Only analyze our individual IPv4 flow rules.
            if stat.priority != FLOW_PRIORITY:
                continue

            match = stat.match
            src = match.get("ipv4_src")
            dst = match.get("ipv4_dst")
            in_port = match.get("in_port")
            protocol = match.get("ip_proto")

            src_port = match.get("tcp_src")
            dst_port = match.get("tcp_dst")

            if src_port is None:
                src_port = match.get("udp_src")
            if dst_port is None:
                dst_port = match.get("udp_dst")

            key = (
                dpid, in_port, src, dst, protocol, src_port, dst_port
            )

            current = (stat.packet_count, stat.byte_count, now)
            previous = self.previous_flow_stats.get(key)

            packet_rate = 0.0
            mbps = 0.0

            if previous is not None:
                old_packets, old_bytes, old_time = previous
                elapsed = max(now - old_time, 0.001)

                packet_rate = max(
                    0, stat.packet_count - old_packets
                ) / elapsed

                byte_delta = max(0, stat.byte_count - old_bytes)
                mbps = byte_delta * 8 / elapsed / 1_000_000

            self.previous_flow_stats[key] = current

#            self.logger.info(
 #               "FLOWSTATS dpid=%s in_port=%s src=%s:%s dst=%s:%s "
  #              "protocol=%s packets=%s bytes=%s pps=%.2f Mbps=%.3f",
   #             dpid, in_port, src, src_port, dst, dst_port,
    #            protocol, stat.packet_count, stat.byte_count,
     #           packet_rate, mbps
      #      )

            # Only use s1 ingress-side flow counters for detection.
            if dpid != S1_DPID or protocol != 6:
                continue

            total_tcp_mbps += mbps

            if (
                in_port == 1
                and src == PERFORMANCE_SRC_IP
                and dst == EXPECTED_VICTIM_IP
            ):
                probe_tcp_mbps += mbps

            if (
                in_port == 2
                and src == ATTACKER_IP
                and dst == EXPECTED_VICTIM_IP
            ):
                attack_tcp_mbps += mbps

        # Record one aggregate sample per s1 flow-stat reply.
        if dpid == S1_DPID:
            self.attack_samples.append(attack_tcp_mbps)

            elapsed = time.monotonic() - self.controller_start_monotonic
            wall_time = datetime.now().astimezone().isoformat(
                timespec="milliseconds"
            )

            self.logger.info(
                "TCP_SAMPLE elapsed_s=%.3f wall_time%s "
                "total_s1=%.3f Mbps probe_h1_to_h4=%.3f Mbps"
                "attack_h2_to_h4=%.3f Mbps",
                elapsed,
                wall_time,
                total_tcp_mbps,
                probe_tcp_mbps,
                attack_tcp_mbps
            )

            self.evaluate_detection(probe_tcp_mbps)

    # -----------------------------------------------------------------
    # Process switch port statistics
    # -----------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        now = time.monotonic()

        for stat in msg.body:
            if stat.port_no >= datapath.ofproto.OFPP_MAX:
                continue

            key = (dpid, stat.port_no)
            current = (
                stat.rx_bytes,
                stat.tx_bytes,
                stat.rx_packets,
                stat.tx_packets,
                now
            )
            previous = self.previous_port_stats.get(key)

            rx_mbps = 0.0
            tx_mbps = 0.0

            if previous is not None:
                old_rx, old_tx, _, _, old_time = previous
                elapsed = max(now - old_time, 0.001)

                rx_mbps = (
                    max(0, stat.rx_bytes - old_rx)
                    * 8 / elapsed / 1_000_000
                )
                tx_mbps = (
                    max(0, stat.tx_bytes - old_tx)
                    * 8 / elapsed / 1_000_000
                )

            self.previous_port_stats[key] = current

#            self.logger.info(
 #               "PORTSTATS dpid=%s port=%s rx_bytes=%s tx_bytes=%s "
  #              "rx_mbps=%.3f tx_mbps=%.3f",
   #             dpid, stat.port_no, stat.rx_bytes, stat.tx_bytes,
    #            rx_mbps, tx_mbps
     #       )

            # s1 port 4 TX is traffic sent across the inter-switch link.
            if dpid == S1_DPID and stat.port_no == S1_TRUNK_PORT:
                self.trunk_rate_history.append(tx_mbps)

            # s2 ports 2, 3, 4 TX represent traffic sent to h4, h5, h6.
            if dpid == S2_DPID and stat.port_no in S2_HOST_PORTS:
                self.port_rate_history.setdefault(
                    key, deque(maxlen=WINDOW_SAMPLES)
                ).append(tx_mbps)
