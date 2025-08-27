import sys
import socket
import ipaddress
import struct
import time
from getmac import get_mac_address as gma

# Check if args are valid
if len(sys.argv) != 2:
    print("Usage: python3 arp_request.py <IP/Subnet>")
    sys.exit(1)

# Retrieve argument
ip_input = sys.argv[1]

# Converts input ipaddress into ip/subnet object "IPv4Interface"
try:
    ip_interface = ipaddress.IPv4Interface(ip_input)
except ipaddress.AddressValueError:
    print(f"Invalid IP address: {ip_input}")
    sys.exit(1)

# Splits ip address in ip and subnet 
ip = ip_interface.ip # e.g. 192.168.0.1
subnet = ip_interface.network # e.g. 192.168.0.0/24

# Retrieve local MAC address 
interface = "eth0"
mac_str = gma(interface=interface)
if not mac_str:
    print(f"Could not get MAC for {interface}")
    sys.exit(1)

# Converts local MAC from string to ints to bytes
src_mac = bytes(int(x, 16) for x in mac_str.split(":"))
dst_mac = b'\xFF\xFF\xFF\xFF\xFF\xFF'  # Broadcast MAC


# Method builds ether and arp request
def build_arp_request(src_mac, src_ip, target_ip):
    # Ethernet header (14 Bytes)
    eth_header = dst_mac + src_mac + struct.pack('!H', 0x0806)  # 0x0806 is ARP EtherType

    # ARP header (28 Bytes)
    arp_header = struct.pack(
        '!HHBBH6s4s6s4s', # Details about formation
        1,                # Hardware type: Ethernet (1)
        0x0800,           # Protocol type: IPv4 (0x0800)
        6,                # Size of MAC (6)
        4,                # Protocol size (IPv4 = 4)
        1,                # Opcode: 1 = Request, 2 = Answer
        src_mac,          # Sender MAC
        socket.inet_aton(str(src_ip)),  # Sender IP (in bytes)
        b'\x00'*6,        # Target MAC empty on request
        socket.inet_aton(str(target_ip))  # Target IP address
    )

    # ARP request should be 42 Bytes
    return eth_header + arp_header

def main():
    # Creates a layer 2 RAW socket to manually send and retrieve data
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    s.bind((interface, 0))

    active_hosts = []

    # loops through all ip addresses in subnet
    for host in subnet:
        if host == subnet.network_address or host == subnet.broadcast_address:
            continue

        # Creates request and sends it
        packet = build_arp_request(src_mac, ip, host)
        s.send(packet)
        print(f"Sent ARP request to {host}")
        time.sleep(0.1)

        # TWaits 0.3s for an answer
        s.settimeout(0.3)
        try:
            reply = s.recv(65535)
            # Check if there is an answer from the ip address (Sender Ip is between Byte 28 and 32)
            if socket.inet_ntoa(reply[28:32]) == str(host):
                print(f"[ACTIVE] {host} is up")
                active_hosts.append(str(host))
        except socket.timeout:
            pass

    print("\nScan complete. Active hosts:")
    for h in active_hosts:
        print(f" - {h}")


if __name__ == "__main__":
    main()
