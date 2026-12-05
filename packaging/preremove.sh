#!/bin/sh
# On removal, not on upgrade, stop and disable the socket of the service: it
# would otherwise keep listening for a program that is gone. deb passes
# "remove" or "upgrade", rpm the number of versions that will stay.
set -e
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
	systemctl disable --now devstack-mcp.socket
	systemctl stop 'devstack-mcp@*.service'
fi
