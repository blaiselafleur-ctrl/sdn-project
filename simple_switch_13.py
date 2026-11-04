from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet, ethernet, ipv4
from os_ken.lib import hub
import time


VICTIM_IP = "10.0.0.3"
POLL_INTERVAL = 5


class SimpleSwitch13(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch13, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.previous_stats = {}
        self.monitor_thread = hub.spawn(self._monitor)

    def add_flow(self, datapath, priority, match, actions):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS, actions
            )
        ]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
        )
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER,
            )
        ]
        self.add_flow(datapath, 0, match, actions)

        self.logger.info(
            "Switch connected: dpid=%s", datapath.id
        )

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER])
    def state_change_handler(self, ev):
        datapath = ev.datapath
        if datapath is not None:
            self.datapaths[datapath.id] = datapath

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
        self.mac_to_port[dpid][eth.src] = in_port

        out_port = self.mac_to_port[dpid].get(
            eth.dst, ofproto.OFPP_FLOOD
        )
        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            ip_pkt = pkt.get_protocol(ipv4.ipv4)

            # Higher-priority per-source flow for victim-bound IPv4.
            # This allows the controller to collect per-flow counters.
            if ip_pkt is not None and ip_pkt.dst == VICTIM_IP:
                monitor_match = parser.OFPMatch(
                    in_port=in_port,
                    eth_type=0x0800,
                    ipv4_src=ip_pkt.src,
                    ipv4_dst=ip_pkt.dst,
                )
                self.add_flow(
                    datapath, 2, monitor_match, actions
                )

            # General learning-switch forwarding rule.
            match = parser.OFPMatch(
                in_port=in_port,
                eth_dst=eth.dst,
            )
            self.add_flow(datapath, 1, match, actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    def _monitor(self):
        while True:
            for datapath in list(self.datapaths.values()):
                parser = datapath.ofproto_parser
                request = parser.OFPFlowStatsRequest(datapath)
                datapath.send_msg(request)

            hub.sleep(POLL_INTERVAL)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        msg = ev.msg
        dpid = msg.datapath.id
        now = time.monotonic()

        for stat in msg.body:
            if stat.priority != 2:
                continue

            src = stat.match.get("ipv4_src")
            dst = stat.match.get("ipv4_dst")

            if dst != VICTIM_IP:
                continue

            key = (dpid, src, dst, stat.match.get("in_port"))
            current = (stat.packet_count, stat.byte_count, now)
            previous = self.previous_stats.get(key)

            if previous is None:
                packet_rate = 0.0
                byte_rate = 0.0
            else:
                old_packets, old_bytes, old_time = previous
                elapsed = max(now - old_time, 0.001)
                packet_rate = max(
                    0, stat.packet_count - old_packets
                ) / elapsed
                byte_rate = max(
                    0, stat.byte_count - old_bytes
                ) * 8 / elapsed / 1_000_000

            self.previous_stats[key] = current

            self.logger.info(
                "FLOWSTATS dpid=%s src=%s dst=%s "
                "packets=%s bytes=%s pps=%.1f Mbps=%.3f",
                dpid,
                src,
                dst,
                stat.packet_count,
                stat.byte_count,
                packet_rate,
                byte_rate,
            )
