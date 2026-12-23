# Victim FTP server 172.16.0.67 (vsftpd). Wrong passwords get "530 Login incorrect."
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends vsftpd iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/vsftpd/empty \
    && useradd -m -s /bin/bash admin && echo 'admin:N3tGuard-Lab!' | chpasswd \
    && echo "Welcome to the NetGuard lab FTP server." > /home/admin/welcome.txt \
    && head -c 1000000 /dev/urandom > /home/admin/dataset.bin \
    && chown admin:admin /home/admin/*
COPY vsftpd.conf /etc/vsftpd.conf
EXPOSE 21 30000-30010
CMD ["/usr/sbin/vsftpd", "/etc/vsftpd.conf"]
