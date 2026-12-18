# Quick setup

Start with [Linux hosts](SETUP.md#prerequisites) running Docker and your stack. All hosts need
internet access. The manager needs [root SSH access](SETUP.md#manager-setup) to each remote host.

**On the manager only**, open a root shell with `sudo -i` and run

```bash
git clone https://github.com/NullNet-ai/nullnet.git /root/nullnet
cd /root/nullnet
./setup.sh
```

1. Enter the manager's IPv4 address, then worker IPs separated by spaces. Omit the manager and proxy. Leave blank for no workers.
2. Press Enter for defaults. The proxy runs on the manager. Leave the UI domain blank for self-signed TLS.
3. Review the firewall ports. Defaults include Swarm, Portainer and DHCP. Add any custom SSH and application ports.

After **SETUP SUCCESS**, open `https://<manager-ip>:8080`, sign in with `admin/admin` and change the password.

If setup fails, fix the reported error and rerun `./setup.sh` with the same hosts.
