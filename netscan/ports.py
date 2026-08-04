"""Static port data: the most common TCP ports and a port->service map.

The ``TOP_PORTS`` list is ordered (roughly) by how frequently each port is
found open on the public internet, mirroring the spirit of nmap's
``--top-ports``. ``PORT_SERVICES`` maps a port number to the IANA/registered
service name, used as a fallback guess when no banner can be grabbed.
"""

from __future__ import annotations

# Ordered by rough real-world frequency. ``--top-ports N`` takes the first N.
TOP_PORTS: list[int] = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139,
    143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
    1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001,
    10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
    26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646,
    5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800, 106,
    2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543,
    544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
    7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051,
    6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
]

# Fallback service names by port when no banner is available.
PORT_SERVICES: dict[int, str] = {
    7: "echo",
    9: "discard",
    13: "daytime",
    19: "chargen",
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    37: "time",
    43: "whois",
    53: "domain",
    67: "dhcps",
    68: "dhcpc",
    69: "tftp",
    79: "finger",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    113: "ident",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    427: "svrloc",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    543: "klogin",
    544: "kshell",
    548: "afp",
    554: "rtsp",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    646: "ldp",
    873: "rsync",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1025: "NFS-or-IIS",
    1080: "socks",
    1194: "openvpn",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    1900: "upnp",
    2049: "nfs",
    2082: "cpanel",
    2083: "cpanel-ssl",
    2121: "ccproxy-ftp",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-ssl",
    3000: "ppp",
    3128: "squid-http",
    3306: "mysql",
    3389: "ms-wbt-server",
    3690: "svn",
    4444: "krb524",
    5000: "upnp",
    5060: "sip",
    5432: "postgresql",
    5601: "kibana",
    5672: "amqp",
    5900: "vnc",
    5984: "couchdb",
    6000: "x11",
    6379: "redis",
    6443: "kube-apiserver",
    6666: "irc",
    7070: "realserver",
    8000: "http-alt",
    8008: "http-alt",
    8009: "ajp13",
    8080: "http-proxy",
    8081: "http-alt",
    8443: "https-alt",
    8888: "sun-answerbook",
    9000: "cslistener",
    9092: "kafka",
    9100: "jetdirect",
    9200: "elasticsearch",
    9999: "abyss",
    11211: "memcached",
    27017: "mongodb",
    50000: "db2",
}


def top_ports(n: int) -> list[int]:
    """Return the ``n`` most common TCP ports, sorted ascending.

    Args:
        n: How many of the most common ports to return. Values greater than
            the size of the table return the entire table.

    Returns:
        A sorted list of unique port numbers.

    Raises:
        ValueError: If ``n`` is not a positive integer.
    """
    if n <= 0:
        raise ValueError("--top-ports must be a positive integer")
    return sorted(TOP_PORTS[:n])


def guess_service(port: int) -> str | None:
    """Return the registered service name for ``port`` or ``None`` if unknown."""
    return PORT_SERVICES.get(port)
