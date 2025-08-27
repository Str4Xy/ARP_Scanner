# ARP Host Discovery Script

## Overview
This is a small educational Python project designed to help me learn about **ARP**, Ethernet frames, and Layer-2 networking in Python.  

The script sends ARP requests to IP addresses in a specified subnet and identifies which hosts are active by waiting for ARP replies.  

---

## Disclaimer
- This project is **for learning and testing purposes only**.  
- **Do not run this script on networks you do not own or have explicit permission to scan.**  

---

## Features
- Sends ARP requests to all hosts in a subnet (except network and broadcast addresses).  
- Detects and lists active hosts based on ARP replies.  
- Uses raw sockets to construct Ethernet + ARP headers manually.  
- Works on Linux with Python 3.  

---

## Usage
```bash
sudo python3 arp_host_discovery.py <IP/Subnet>
