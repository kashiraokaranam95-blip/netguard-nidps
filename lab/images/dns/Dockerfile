# Lab DNS server 172.16.0.68 (dnsmasq). Answers *.netguard.lab; everything else gets NXDOMAIN
# (the lab has no Internet access by design).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends dnsmasq \
    && rm -rf /var/lib/apt/lists/*
COPY dnsmasq.conf /etc/dnsmasq.conf
EXPOSE 53/udp
CMD ["dnsmasq", "--keep-in-foreground", "--conf-file=/etc/dnsmasq.conf"]
