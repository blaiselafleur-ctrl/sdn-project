
#!/usr/bin/env python3

from mininet.net import Mininet
from mininet.node import OVSKernelSwitch, RemoteController
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel, info


CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6653


def create_topology():
    """Create the existing six-host, two-switch SDN topology."""

    net = Mininet(
        controller=None,
        switch=OVSKernelSwitch,
        link=TCLink,
        autoSetMacs=True,
        build=False,
    )

    net.addController(
        "c0",
        controller=RemoteController,
        ip=CONTROLLER_IP,
        port=CONTROLLER_PORT,
    )

    s1 = net.addSwitch("s1", protocols="OpenFlow13")
    s2 = net.addSwitch("s2", protocols="OpenFlow13")

    h1 = net.addHost("h1", ip="10.0.0.1/24")
    h2 = net.addHost("h2", ip="10.0.0.2/24")
    h3 = net.addHost("h3", ip="10.0.0.3/24")
    h4 = net.addHost("h4", ip="10.0.0.4/24")
    h5 = net.addHost("h5", ip="10.0.0.5/24")
    h6 = net.addHost("h6", ip="10.0.0.6/24")

    net.addLink(h1, s1, bw=100)
    net.addLink(h2, s1, bw=100)
    net.addLink(h3, s1, bw=100)

    # Preserve the original inter-switch traffic shaping.
    net.addLink(s1, s2, bw=10, delay="5ms", max_queue_size=100)

    net.addLink(h4, s2, bw=100)
    net.addLink(h5, s2, bw=100)
    net.addLink(h6, s2, bw=100)

    return net


def run_topology():
    """Launch the topology interactively, as before."""

    net = create_topology()

    try:
        info("*** Starting network\n")
        net.build()
        net.start()

        info("*** Waiting for OpenFlow switches\n")
        info("*** Suggested roles: h1-h3 clients, h4-h5 generators, h6 victim\n")

        CLI(net)

    finally:
        info("*** Stopping network\n")
        net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    run_topology()
