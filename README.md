# open-tacacs — Standalone TACACS+ Authentication Server

A lightweight TACACS+ server with Active Directory integration supporting multi-vendor network devices (Juniper, ADVA, RAD, Cisco).

## Features

- **Active Directory Authentication**: Authenticate users against AD/LDAP
- **Multi-Vendor Support**: Auto-detects and handles Juniper, ADVA, RAD, and Cisco devices
- **Privilege Level Mapping**: Maps AD groups to TACACS+ privilege levels (1-15)
- **Multiple Auth Methods**: Supports PAP, CHAP, and ASCII authentication
- **Auto-Detection**: Automatically identifies device vendor and adjusts protocol handling

## Quick Start

Tested on Debian/Ubuntu and RHEL/Fedora-family Linux with Python 3.6+.

```bash
git clone https://github.com/<your-username>/open-tacacs.git
cd open-tacacs
cp config.ini.example config.ini
nano config.ini        # set secret_key, AD server, domain, base_dn, groups
chmod +x start.sh
sudo ./start.sh         # port 49 is privileged, needs root or a capability (see below)
```

That's it — the server is now listening on port 49 and logging authentication
attempts to the console. Point a network device's TACACS+ config at this
host with the same `secret_key` and try a login.

To run without `sudo` every time, grant the port-bind capability once instead:
```bash
sudo setcap 'cap_net_bind_service=+ep' $(readlink -f $(which python3))
./start.sh
```

For a permanent, boots-on-startup deployment, see [Systemd Service](#option-3-systemd-service-production-recommended)
or just run `sudo ./install-service.sh` after your manual test above succeeds.

## Requirements

### System Requirements
- Linux (Debian/Ubuntu, RHEL/Fedora, or similar)
- Python 3.6 or higher
- Network connectivity to Active Directory server
- Port 49 available (TACACS+ standard port)
- Root/sudo access (for binding to port 49) OR CAP_NET_BIND_SERVICE capability

### Network Requirements
- Access to Active Directory server on port 389 (LDAP) or 636 (LDAPS)
- Network devices must be able to reach this server on port 49
- Firewall rules allowing inbound TCP port 49

## Installation

### 1. Install Python Dependencies

```bash
# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure the Server

```bash
# Copy example config
cp config.ini.example config.ini

# Edit configuration
nano config.ini
```

### 3. Configuration Parameters

Edit `config.ini` with your environment details:

#### TACACS Section
```ini
[tacacs]
listen_address = 0.0.0.0          # Listen on all interfaces
listen_port = 49                   # Standard TACACS+ port
secret_key = YOUR_SHARED_SECRET    # Must match network device config
```

#### Active Directory Section
```ini
[active_directory]
server = 192.168.1.10              # AD server IP address
domain = example.com               # AD domain name
base_dn = DC=example,DC=com        # LDAP base DN for user searches
bind_user =                        # Optional: service account for group lookups
bind_password =                    # Optional: only needed if bind_user is set
```
`bind_user`/`bind_password` are optional. Each login already authenticates by
binding as that user; the service account, if configured, is used only for the
follow-up group-membership lookup, which some locked-down AD environments
restrict for regular users. Leave both blank to use the logging-in user's own
connection for that lookup instead.

#### Permissions Section
Map AD groups to privilege levels:
```ini
[permissions]
admin_group = Network-Admins       # Default admin group (privilege 15)
operator_group = Network-Operators # Default operator group (privilege 9)
privilege_15 = Network-Admins      # Full admin access
privilege_9 = Network-Operators    # Read-only access
privilege_7 = Network-Viewers      # Limited access
# privilege_1-14 can be mapped to other groups as needed
```

#### Devices Section (optional)
List device IPs that need ADVA116-specific handling:
```ini
[devices]
adva116_ips = 10.0.0.5,10.0.0.6           # Comma-separated, environment-specific

# Optional range-based detection, if your Juniper/RAD devices live in
# predictable, distinct subnets. Leave empty to disable.
juniper_ip_prefixes = 10.0.1.
rad_ip_prefixes = 10.0.2.
```

#### CHAP Section (optional)
CHAP support is limited by design: TACACS+ CHAP requires the server to know
a device's plaintext password to compute the expected hash, and Active
Directory does not expose plaintext passwords. If you need CHAP against a
specific device, list known passwords to test here. PAP/ASCII auth against
AD works normally without this and does not have this limitation.
```ini
[chap]
test_passwords = password1,password2   # Comma-separated, leave empty to disable CHAP
```

## Running the Server

### Option 1: Direct Execution (Requires Root)

```bash
# Run as root (needed for port 49)
sudo python3 tacacs_server.py
```

### Option 2: Using Capabilities (Recommended)

```bash
# Grant capability to bind privileged ports
sudo setcap 'cap_net_bind_service=+ep' $(which python3)

# Run without root
python3 tacacs_server.py
```

### Option 3: Systemd Service (Production, recommended)

After you've confirmed the server works with `./start.sh` and a real device,
install it as a persistent service with one command:

```bash
sudo ./install-service.sh
```

This creates a dedicated `tacacs` system user, installs the app + a
virtualenv to `/opt/open-tacacs`, locks down `config.ini` permissions
(`chmod 600`), and registers + starts a systemd unit that restarts
automatically on failure or reboot.

```bash
sudo systemctl status tacacs     # check it's running
sudo journalctl -u tacacs -f     # follow logs
```

To do it by hand instead, copy `tacacs.service.example` to
`/etc/systemd/system/tacacs.service`, adjust the paths, then:
```bash
sudo systemctl daemon-reload
sudo systemctl enable tacacs.service
sudo systemctl start tacacs.service
sudo systemctl status tacacs.service
```

## Network Device Configuration

### Juniper MX/QFX

```
set system tacplus-server 192.168.1.100 secret "YOUR_SHARED_SECRET"
set system tacplus-server 192.168.1.100 timeout 10
set system authentication-order tacplus
set system authentication-order password

set system login class tacacs-readwrite permissions all
set system login class tacacs-readonly permissions view
set system login class tacacs-readonly permissions view-configuration

set system login user remote-readwrite class tacacs-readwrite
set system login user remote-readonly class tacacs-readonly
```

### Cisco ASR/IOS-XR

```
tacacs-server host 192.168.1.100 key YOUR_SHARED_SECRET
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
```

### ADVA FSP 150

```
# Enable TACACS+ in web UI or CLI
tacacs-server host 192.168.1.100
tacacs-server key YOUR_SHARED_SECRET
aaa authentication login default tacacs+ local
```

### RAD ETX-2

```
# Configure via web interface:
# System > Security > TACACS+
# Server: 192.168.1.100
# Secret: YOUR_SHARED_SECRET
```

## Privilege Level Mapping

| Level | Typical Use | Default Group |
|-------|-------------|---------------|
| 15    | Full admin access | admin_group |
| 9-14  | Operator/limited admin | operator_group |
| 1-8   | Read-only/restricted | Custom groups |

## Vendor-Specific Behavior

### Juniper
- Uses `local-user-name` and `junos-class` attributes
- Maps privilege 15 → tacacs-readwrite class
- Maps privilege 9 → tacacs-readonly class

### ADVA
- Uses standard privilege levels
- Supports PAP authentication
- May require "Send Vendor AVP" enabled on device

### RAD
- Auto-detected by empty username + tty port pattern
- Prompts for username first, then password
- Maps to admin/operator roles

### Cisco
- Standard TACACS+ implementation
- Uses privilege levels directly
- Supports command authorization

## Logging

Logs are written to:
- **Console**: Real-time authentication attempts
- **File**: `/tmp/tacacs_auth_logs.json` (last 50 entries)

Log format:
```json
{
  "timestamp": "2024-01-15T10:30:45",
  "username": "john.doe",
  "remote_addr": "192.168.1.50",
  "success": true,
  "priv_level": 15,
  "vendor": "juniper"
}
```

## Troubleshooting

### Port 49 Already in Use
```bash
# Check what's using port 49
sudo netstat -tulpn | grep :49

# Kill existing process
sudo systemctl stop tacacs
```

### AD Connection Failed
```bash
# Test AD connectivity
ldapsearch -x -H ldap://YOUR_AD_SERVER -D "Administrator@example.com" -W -b "DC=example,DC=com"

# Check firewall
sudo ufw allow from YOUR_AD_SERVER to any port 389
```

### Authentication Fails
1. Verify shared secret matches on device and server
2. Check AD credentials are correct
3. Verify user is member of configured AD groups
4. Review logs for detailed error messages

### Device Not Detected Correctly
- Check logs for vendor detection messages
- Verify device IP range matches expected patterns
- May need to add device IP to vendor detection logic

## Security Considerations

1. **Shared Secret**: Use strong, unique secrets for each deployment
2. **AD Credentials**: Use dedicated service account with minimal permissions
3. **Network Security**: Restrict port 49 access to known device IPs only
4. **Logging**: Monitor authentication logs for suspicious activity
5. **Updates**: Keep ldap3 library updated for security patches

## File Structure

```
open-tacacs/
├── tacacs_server.py          # Main server code
├── config.ini                # Configuration (create from .example, gitignored)
├── config.ini.example        # Example configuration
├── requirements.txt          # Python dependencies
├── start.sh                  # Quick-start script (manual run)
├── install-service.sh        # One-command systemd production install
├── tacacs.service.example    # Systemd unit template
├── DEPLOYMENT_CHECKLIST.md   # Full pre/post-deployment checklist
├── VERSION                   # Version and supported-device info
├── LICENSE                   # Unlicense (public domain)
└── README.md                 # This file
```

## Support

For issues or questions:
1. Check logs for error messages
2. Verify configuration matches your environment
3. Test AD connectivity independently
4. Review device-specific configuration requirements

## License

Public domain (Unlicense) — see [LICENSE](LICENSE). Do whatever you want with
it. Provided as-is, no warranty; this started as a personal/lab project, so
review the code before relying on it for anything critical.
