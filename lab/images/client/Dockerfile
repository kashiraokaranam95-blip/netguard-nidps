# Normal office user 172.16.0.10: generates the legitimate traffic for the false-alarm test (O6).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl wget dnsutils iputils-ping iproute2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
