#!/bin/sh
# Stand-in for a root cron maintenance task.
/bin/date > /srv/vault/heartbeat.txt
chmod 666 /srv/vault/heartbeat.txt
