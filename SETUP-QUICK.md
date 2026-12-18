# Quick setup

Start with Debian 13 amd64 hosts running Docker and your existing stack. Check the
[client kernel requirements](SETUP.md#prerequisites). The manager needs SSH access as root to each additional host.
Verify each new host fingerprint when prompted. Setup reuses existing SSH keys or your agent.
For passphrase-protected keys, load them into the agent before starting. If needed, setup
creates a dedicated passphrase-free key at `/root/.ssh/nullnet_setup_ed25519` and uses
`ssh-copy-id` to authorize it. SSH may ask for the remote root password. If the host accepts
only keys and access is missing, authorize the public key through a trusted login or console
and retry. Setup leaves SSH server settings unchanged.
Use SSH aliases for custom ports. Each host needs access to the repository and package downloads.

For multi-host setup, use a clean checkout at a commit available on GitHub.
Existing worker checkouts must have the same commit and no tracked edits.
Setup leaves local edits in place and stops if these checks fail.

Use a root login shell (`sudo -i`) on the manager. Setup uses root's Cargo directory and the standard system paths.

```bash
git clone https://github.com/NullNet-ai/nullnet.git /root/nullnet
cd /root/nullnet
./setup.sh
```

1. Enter the manager's reachable IPv4 address, then space-separated worker SSH hosts.
   Omit the manager and proxy, which also run clients. Leave blank for no workers.
   Setup checks root SSH access to each worker immediately.
2. The proxy defaults to the manager. For a separate proxy, enter its source IP as
   seen by the manager and its SSH host. Setup checks SSH access before continuing.
3. Choose the control port (default `50051`). Leave the UI domain blank for self-signed TLS.
   Review retention (seven days each for sessions and events) and the global firewall lists.
   Defaults cover SSH, HTTP(S), the UI, Swarm, DNS, NTP, DHCP and control traffic.
   Portainer defaults allow inbound TCP 9443 (UI), 8000 (Edge tunnel) and 9001 (Agent),
   plus outbound TCP 9001 from the server to agents. Remove unused ports.
   **Add custom SSH ports and any ports your stack needs before enabling clients.**
   Enter `-` to clear a list other than inbound TCP, which must keep SSH port 22.

Setup clones the manager's revision into `/root/nullnet` on new hosts. It checks every
host for conflicting configuration, CA files and occupied ports before starting services.
Setup shares the per-host lock used by rolling deployments. It installs Rust
and build dependencies, generates four independent server keys and verifies the UI and
control TLS before distributing the public CA and control settings. It checks both proxy
listeners and waits for each client to attach its firewall and open its control stream.
The final success summary lists the verified control endpoint, proxy, clients and UI.
On failure, check the host, stage and exit code in the summary and the error just above it.
Back up the server `.env`, database and `grpc-tls/` together.

If SSH drops during remote installation, setup makes up to three reconnect attempts.
It continues only after verifying the remote configuration and running services.
If setup stops, run `./setup.sh` again with the same hosts. It reuses the saved settings and
keys, checks running services without restarting them and installs missing or stopped roles.
It checks that each running process uses the installed executable. If an established CA
is lost, restore it from backup before retrying.

Open `https://<manager-ip>:8080`, sign in with `admin/admin` and change the password
immediately. Install the UI certificate on the Certificates page if you supplied a domain.

For [upgrades](SETUP.md#upgrades), use `prepare.sh`, `deploy.sh` and `rollback.sh`.
