# KETOO — Traffic Monitor

A passive network traffic monitor for authorized lab environments.
Performs ARP-based MITM to observe target device traffic metadata
(DNS queries, HTTP requests, HTTPS SNI, QUIC, DoT) on Linux.

## Requirements

- Linux (tested on Linux Mint / Ubuntu)
- Python 3.10+
- Root privileges
- `scapy`

## Install

```bash
git clone https://github.com/<your-user>/ketoo.git
cd ketoo
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
sudo venv/bin/python ketoo.py
```

1. Choose `[1] Monitor`
2. Pick the target device from the scan list
3. Go to the target device and open anything
4. `CTRL+C` to stop and restore network

## What it shows

- DNS queries (port 53)
- HTTP requests on port 80
- HTTPS SNI (domain name only, not content)
- QUIC / HTTP3 connections
- DoT (DNS over TLS) on port 853
- ICMP

## What it does not do

- Decrypt HTTPS content
- MITM TLS

## Legal

Use only on networks you own or have explicit written permission to test.
