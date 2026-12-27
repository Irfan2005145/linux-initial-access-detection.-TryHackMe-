# Lab Setup

## Safe topology
Use an isolated host-only/internal virtual network. The Ubuntu VM is the monitored server. Your workstation or second VM is the analyst system. Do not expose a deliberately vulnerable or password-authenticated SSH service to the public internet.

## Install telemetry on Ubuntu
```bash
sudo apt update
sudo apt install -y openssh-server auditd audispd-plugins
sudo systemctl enable --now ssh
sudo systemctl enable --now auditd
```

Check SSH and authentication logs:
```bash
sudo systemctl status ssh
sudo ss -tulpn | grep ':22'
sudo tail -f /var/log/auth.log
sudo journalctl -u ssh --since "1 hour ago"
```

## Enable process execution auditing
```bash
sudo auditctl -a always,exit -F arch=b64 -S execve -k exec
sudo auditctl -a always,exit -F arch=b32 -S execve -k exec
sudo auditctl -l
sudo ausearch -k exec -i
```
Broad process-execution auditing can generate substantial log volume. Use a disposable lab VM, monitor disk usage, and tune rules for production. Runtime rules may not persist after reboot. Persistent rules are usually managed under `/etc/audit/rules.d/` and loaded with `augenrules --load`.

## Optional Nginx extension
```bash
sudo apt install -y nginx
sudo systemctl enable --now nginx
sudo tail -f /var/log/nginx/access.log
```
Only test with benign strings in your own isolated lab. Do not attempt exploitation against systems without explicit authorization.

## Export logs
```bash
sudo cp /var/log/auth.log ~/auth-lab.log
sudo chown "$USER":"$USER" ~/auth-lab.log
```
Transfer exports securely and sanitize sensitive values before committing evidence to GitHub.
