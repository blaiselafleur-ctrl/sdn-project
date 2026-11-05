
#!/usr/bin/env python3

"""
SDN Mitigation Controller
Stage 1: Learning switch + network-wide flow and port monitoring.

OpenFlow 1.3 / OS-Ken
"""

import time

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


# Controller configuration
POLL_INTERVAL = 0.5

FLOW_PRIORITY = 10
LEARNING_PRIORITY = 1


class SDNMitigation(app_manager.OSKenApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SDNMitigation, self).__init__(*args, **kwargs)

        self.mac_to_port = {}
        self.datapaths = {}

        self.previous_flow_stats = {}
        self.previous_port_stats = {}

        self.monitor_thread = hub.spawn(self._monitor)

        self.logger.info("SDN Mitigation Controller initialized")

    # --------------------------------------------------
    # Install an OpenFlow rule
    # --------------------------------------------------

    def add_flow(self, datapath, priority, match, actions, idle_timeout=60, hard_timeout=0):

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

    # --------------------------------------------------
    # Switch connection
    # --------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPSwitchFeatures,
        CONFIG_DISPATCHER
    )
    def switch_features_handler(self, ev):

        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        # Table-miss rule: send unknown packets to controller.
        match = parser.OFPMatch()

        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]

        self.add_flow(datapath, 0, match, actions, idle_timeout=0)

        self.logger.info(
            "SWITCH CONNECTED: dpid=%s",
            datapath.id
        )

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

            self.logger.info(
                "SWITCH DISCONNECTED: dpid=%s",
                datapath.id
            )

    # --------------------------------------------------
    # Learning-switch packet forwarding
    # --------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPPacketIn,
        MAIN_DISPATCHER
    )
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
            eth.dst,
            ofproto.OFPP_FLOOD
        )

        actions = [
            parser.OFPActionOutput(out_port)
        ]

        # Install an individual monitoring rule for
        # known-destination IPv4 traffic.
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
                datapath,
                FLOW_PRIORITY,
                match,
                actions
            )

        # Install ordinary L2 forwarding rule for
        # non-IPv4 traffic, such as ARP.
        elif out_port != ofproto.OFPP_FLOOD:

            match = parser.OFPMatch(
                in_port=in_port,
                eth_dst=eth.dst
            )

            self.add_flow(
                datapath,
                LEARNING_PRIORITY,
                match,
                actions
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

    # --------------------------------------------------
    # Periodic OpenFlow statistics collection
    # --------------------------------------------------

    def _monitor(self):

        while True:

            for datapath in list(self.datapaths.values()):

                parser = datapath.ofproto_parser
                ofproto = datapath.ofproto

                # Request flow statistics.
                flow_request = parser.OFPFlowStatsRequest(
                    datapath
                )

                datapath.send_msg(flow_request)

                # Request port statistics.
                port_request = parser.OFPPortStatsRequest(
                    datapath,
                    0,
                    ofproto.OFPP_ANY
                )

                datapath.send_msg(port_request)

            hub.sleep(POLL_INTERVAL)

    # --------------------------------------------------
    # Process flow statistics
    # --------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPFlowStatsReply,
        MAIN_DISPATCHER
    )
    def flow_stats_reply_handler(self, ev):

        msg = ev.msg
        dpid = msg.datapath.id

        now = time.monotonic()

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
                dpid,
                in_port,
                src,
                dst,
                protocol,
                src_port,
                dst_port
            )

            current = (
                stat.packet_count,
                stat.byte_count,
                now
            )

            previous = self.previous_flow_stats.get(key)

            if previous is None:

                packet_rate = 0.0
                mbps = 0.0

            else:

                old_packets, old_bytes, old_time = previous

                elapsed = max(now - old_time, 0.001)

                packet_rate = max(
                    0,
                    stat.packet_count - old_packets
                ) / elapsed

                mbps = (
                    max(0, stat.byte_count - old_bytes)
                    * 8 / elapsed / 1_000_000
                )

            self.previous_flow_stats[key] = current

            self.logger.info(
                "FLOWSTATS dpid=%s in_port=%s "
                "src=%s:%s dst=%s:%s protocol=%s "
                "packets=%s bytes=%s pps=%.2f Mbps=%.3f",
                dpid,
                in_port,
                src,
                src_port,
                dst,
                dst_port,
                protocol,
                stat.packet_count,
                stat.byte_count,
                packet_rate,
                mbps
            )

    # --------------------------------------------------
    # Process switch port statistics
    # --------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPPortStatsReply,
        MAIN_DISPATCHER
    )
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

            if previous is None:

                rx_mbps = 0.0
                tx_mbps = 0.0

            else:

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

            self.logger.info(
                "PORTSTATS dpid=%s port=%s "
                "rx_bytes=%s tx_bytes=%s "
                "rx_mbps=%.3f tx_mbps=%.3f",
                dpid,
                stat.port_no,
                stat.rx_bytes,
                stat.tx_bytes,
                rx_mbps,
                tx_mbps
            )
