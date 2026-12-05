#!/bin/sh
# Make the binary set-group-ID to devstack-mcp. The system configuration is the
# administrator's to create, root:devstack-mcp 0640; without it the server
# works from the user's own files.
#
# Also create what running as a service needs: the user devstack-mcp and the
# group of its callers. The socket is not enabled: that is the administrator's.
set -e
getent group devstack-mcp >/dev/null || groupadd --system devstack-mcp
getent passwd devstack-mcp >/dev/null || useradd --system --gid devstack-mcp \
	--home-dir /var/lib/devstack-mcp-server --no-create-home --shell /usr/sbin/nologin devstack-mcp
getent group devstack-mcp-users >/dev/null || groupadd --system devstack-mcp-users
install -d -o root -g root -m 0755 /etc/devstack-mcp-server
chgrp devstack-mcp /usr/bin/devstack-mcp-server
chmod 2755 /usr/bin/devstack-mcp-server
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
fi
