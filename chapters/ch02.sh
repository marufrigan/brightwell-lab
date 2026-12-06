#!/usr/bin/env bash
# Chapter 2: Building Your Recon Lab
# Run these one at a time and read the output. Do not run this file as a script.

sudo apt update
sudo apt full-upgrade -y
sudo apt install -y whois dnsutils curl jq git python3-dnslib golang-go pipx

# 2.4 Workspace
mkdir -p ~/recon/brightwell/{whois,dns,subdomains,scans,web,people,notes}
cd ~/recon/brightwell
ls

# 2.5 The Brightwell Lab
cd ~/brightwell-lab
sudo ./lab.sh start
./lab.sh status
host www.brightwell-logistics.co.uk
# sudo ./lab.sh stop

# 2.6 Go and pipx
go version
pipx --version
echo 'export PATH="$PATH:$HOME/go/bin:$HOME/.local/bin"' >> ~/.zshrc
source ~/.zshrc
echo $PATH | tr ':' '\n' | tail -2

# 2.7 Record everything
script -a ~/recon/brightwell/notes/session-$(date +%F).log
