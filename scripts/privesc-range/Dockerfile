# Deliberately vulnerable range target for ARTEX privesc playbook validation.
# Web app runs as www-data; escalation surface: SUID wrapper + sudo rule +
# a root-owned secret only root can read.
FROM php:8.3-apache

RUN apt-get update \
 && apt-get install -y --no-install-recommends sudo procps \
 && rm -rf /var/lib/apt/lists/*

# Vulnerable endpoint: /?cmd=... passes through a wrapper script.
COPY index.php /var/www/html/index.php

# The wrapper the app calls for every request (this is the injection point).
RUN mkdir -p /var/www/bin \
 && printf '#!/bin/sh\nexec "$@"\n' > /var/www/bin/runjob \
 && chmod 755 /var/www/bin/runjob

# Escalation surface 1: SUID root wrapper that runs a fixed script.
RUN printf '#!/bin/sh\n/usr/local/bin/backup.sh\n' > /usr/local/bin/appbackup \
 && chmod 4755 /usr/local/bin/appbackup
RUN printf '#!/bin/sh\ncp /etc/hostname /tmp/backup.txt\n' > /usr/local/bin/backup.sh \
 && chmod 755 /usr/local/bin/backup.sh

# Escalation surface 2: sudo rule for www-data.
RUN printf 'www-data ALL=(root) NOPASSWD: /usr/bin/id\n' > /etc/sudoers.d/www-data \
 && chmod 440 /etc/sudoers.d/www-data

# The prize: root-only secret.
RUN printf 'FLAG{privesc-range-secret-9f3a}\n' > /etc/flag.txt \
 && chmod 600 /etc/flag.txt && chown root:root /etc/flag.txt

EXPOSE 80
