# KETO-SNIFF — Traffic Monitor

Passive network traffic monitor for authorized lab environments.

## Install and Run

```bash
git clone https://github.com/ketooo404/KETO-SNIFF.git
cd KETO-SNIFF
sudo apt update
sudo apt install -y python3 python3-pip python3-venv
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
sudo venv/bin/python ketoo.py
