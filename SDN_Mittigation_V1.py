#!/usr/bin/env python3

"""
SDN Mitigation Controller
Stage 1: Learning switch + network-wide flow and port monitoring.


OpenFlow 1.3 / os-ken
"""

import time

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
	CONFIG_DISPATCHER,
	MAIN_DISPATCHER,
	DEAD_DISPATCHER,
	set_eve_cls,
)

from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet, ethernet, ipv4, tcp, udp
from os_ken.lib import hub

#Controller config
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

	#
	#Install an openflow rule
	#

	def add_flow(self, datapath, priority, match, actions):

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
			idle_timeout=60,
			hard_timeout=0
		)

		#
		# switch connection
		#

	@set_ev_cls(
		ofp_event.EventOFPSwitchFeatures,
		CONFIG_DISPATCHER
	)
	def switch_features_handler(self, ev):
		datapath = ev.msg.datapath
		self.datapaths[datapath.id] = datapath

		parser = datapath.ofproto_parser
		ofproto = datapath.ofproto

		match = parser.OFPMatch()
		
		actions = [
			parser.OFPActionOutput(
				ofproto.OFPP_ONTROLLER,
				ofproto.OFPCML_NO_BUFFER
			)
		]

		self.logger.info(
			"SWITCH CONNECTED: DPID=%s",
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
			dpid = datapath.id

			self.mac_to_port.setdefault(dpid, {})

			self.mac_to_po
