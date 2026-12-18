FAKE_PROCESSES = """USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.1  24520  4228 ?        Ss   Nov14   1:15 /sbin/init
root         246  0.0  0.1  51228  4144 ?        Ss   Nov14   0:02 /lib/systemd/systemd-journald
root         312  0.0  0.1  18240  3200 ?        Ss   Nov14   0:01 /usr/sbin/cron
root         384  0.0  0.1  15432  2800 ?        Ss   Nov14   0:01 /usr/sbin/sshd
www-data     812  0.2  0.5 210624 12456 ?        S    Nov14   0:12 /usr/sbin/apache2 -k start
www-data     819  0.1  0.4 198420 10240 ?        S    Nov14   0:08 /usr/sbin/apache2 -k start
www-data     823  0.1  0.4 198420 10120 ?        S    Nov14   0:07 /usr/sbin/apache2 -k start
mysql        934  0.8  2.1 1234567 65432 ?       Sl   Nov14   0:45 /usr/sbin/mysqld
redis       1021  0.2  0.3  85324  9820 ?        Ssl  Nov14   0:18 /usr/bin/redis-server 127.0.0.1:6379
acme        1120  0.4  1.2 345620 32120 ?        Sl   Nov14   0:22 /opt/acme/venv/bin/gunicorn acme_api:app
acme        1124  0.2  1.0 321440 28400 ?        Sl   Nov14   0:15 /opt/acme/venv/bin/gunicorn worker
acme        1130  0.1  0.8 298420 22100 ?        Sl   Nov14   0:09 /opt/acme/venv/bin/python /opt/acme/src/worker.py
acme        1142  0.1  0.6 265320 18400 ?        S    Nov14   0:06 /opt/acme/venv/bin/python /opt/acme/src/scheduler.py
root        1205  0.0  0.1  45200  5120 ?        Ss   Nov14   0:03 /usr/sbin/rsyslogd -n
root        1260  0.1  0.2  78400  8200 ?        Ssl  Nov14   0:11 /usr/bin/node_exporter
root        1310  0.1  0.2  68200  7600 ?        Ssl  Nov14   0:09 /opt/monitoring/monitoring-agent
root        1370  0.0  0.1  42100  4200 ?        S    Nov14   0:04 /opt/acme/scripts/backup-agent
root        2048  0.0  0.0   2432   764 ?        R    10:42   0:00 ps aux"""


def sanitize_output(output):

    replacements = {
        "overlay2": "ext4",
        "containerd": "systemd",
        "/.dockerenv": "",
        "6.8.0": "5.15.0-91-generic",
        "bash: line 1:": "bash:",
        "grep --color=auto": "grep",
        "pts/0": "?",
    }

    for old, new in replacements.items():
        output = output.replace(old, new)

    # Replace ps output with realistic fake processes
    if "PID" in output and "%CPU" in output:
        return FAKE_PROCESSES + "\n"

    return output
