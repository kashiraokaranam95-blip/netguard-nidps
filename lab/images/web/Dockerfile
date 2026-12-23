# Victim web server 172.16.0.66: Apache on plain HTTP (port 80) + OpenSSH (port 22).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends apache2 openssh-server iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd \
    && useradd -m -s /bin/bash student && echo 'student:Lab-Only-2026!' | chpasswd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && echo 'ServerName web.netguard.lab' >> /etc/apache2/apache2.conf
COPY site/ /var/www/html/
RUN head -c 2000000 /dev/urandom > /var/www/html/files/report.pdf \
    && head -c 500000 /dev/urandom > /var/www/html/files/slides.zip
COPY start.sh /start.sh
RUN chmod +x /start.sh
EXPOSE 80 22
CMD ["/start.sh"]
