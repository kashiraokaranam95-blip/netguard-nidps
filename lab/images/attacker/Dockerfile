# Attacker toolbox: the standard tools from the proposal's test plan (section 10).
# Used ONLY against the lab containers (proposal section 13, Ethics).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap hping3 hydra curl dnsutils iputils-ping iproute2 dsniff python3-scapy \
        netcat-openbsd tcpdump ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp   # hydra writes hydra.restore in the working dir; /attacks is read-only
