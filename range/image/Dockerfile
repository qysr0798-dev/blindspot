# One image for both lab machines: the target (a telecom core host) and the attacker.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN echo "deb http://archive.ubuntu.com/ubuntu noble main universe" > /etc/apt/sources.list.d/range.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends openssh-server sshpass rsyslog strace netcat-openbsd socat curl wget \
      python3 perl openssl cron sudo procps iproute2 coreutils passwd adduser ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# lab accounts: weak, shared-style passwords on purpose (password spraying target)
RUN useradd -m -s /bin/bash ops && echo 'ops:Winter2026!' | chpasswd \
 && useradd -m -s /bin/bash noc && echo 'noc:Noc#2026-core' | chpasswd \
 && useradd -m -s /bin/bash admin && echo 'admin:Adm1n-Core-77' | chpasswd && usermod -aG sudo admin \
 && mkdir -p /run/sshd /var/log/bs /srv/www \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i 's/^module(load="imklog"/#module(load="imklog"/' /etc/rsyslog.conf \
 && printf 'echo range-payload-ran > /tmp/.range_payload\n' > /srv/www/payload.sh
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
