#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  exec sudo "$0" "$@"
fi

systemctl disable --now aegis-ebpf.service aegis-agent.service aegis-backend.service 2>/dev/null || true
rm -f /etc/systemd/system/aegis-backend.service \
      /etc/systemd/system/aegis-agent.service \
      /etc/systemd/system/aegis-ebpf.service
systemctl daemon-reload

rm -f /etc/nginx/sites-enabled/project-aegis.conf /etc/nginx/sites-available/project-aegis.conf
if systemctl is-active --quiet nginx; then
  nginx -t && systemctl reload nginx
fi

rm -rf /opt/aegis

if [[ "${1:-}" == "--purge" ]]; then
  rm -rf /etc/aegis /var/lib/aegis
  userdel aegis 2>/dev/null || true
  echo "Removed PROJECT AEGIS services, Nginx site, binaries, dashboard, config, and SQLite database."
else
  echo "Removed PROJECT AEGIS services, Nginx site, binaries, and dashboard. Preserved /etc/aegis and /var/lib/aegis (pass --purge to delete)."
fi
