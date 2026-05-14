#!/usr/bin/env bash
set -euo pipefail

# Uso:
#   ./scripts/run_mass_ssh.sh hosts.txt
#
# Requiere acceso SSH autorizado a cada host.

HOSTS_FILE="${1:-hosts.txt}"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
COLLECTED_DIR="$PROJECT_DIR/collected"

mkdir -p "$COLLECTED_DIR"

while read -r host; do
  [[ -z "$host" || "$host" =~ ^# ]] && continue

  echo "[+] Procesando $host"
  ssh "$host" "rm -rf /tmp/linux_audit_system && mkdir -p /tmp/linux_audit_system"
  tar -C "$PROJECT_DIR" --exclude output --exclude collected -czf - . | ssh "$host" "tar -C /tmp/linux_audit_system -xzf -"
  ssh "$host" "cd /tmp/linux_audit_system && sudo python3 -m linux_audit.main --output output"

  mkdir -p "$COLLECTED_DIR/$host"
  scp "$host:/tmp/linux_audit_system/output/"*.zip "$COLLECTED_DIR/$host/" || true
  scp "$host:/tmp/linux_audit_system/output/"*.json "$COLLECTED_DIR/$host/" || true
done < "$HOSTS_FILE"

echo "[OK] Recolección finalizada en $COLLECTED_DIR"
