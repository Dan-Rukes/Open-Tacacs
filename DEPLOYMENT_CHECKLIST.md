# TACACS+ Server Deployment Checklist

## Pre-Deployment

- [ ] Python 3.6+ installed
- [ ] Network connectivity to Active Directory server verified
- [ ] Port 49 available (check: `sudo netstat -tulpn | grep :49`)
- [ ] Firewall rules configured to allow:
  - [ ] Inbound TCP port 49 from network devices
  - [ ] Outbound TCP port 389/636 to AD server
- [ ] AD service account credentials available
- [ ] AD group names for admin/operator roles identified
- [ ] TACACS+ shared secret generated (strong, random)

## Installation Steps

- [ ] Copy open-tacacs folder to deployment location
- [ ] Create virtual environment: `python3 -m venv venv`
- [ ] Activate venv: `source venv/bin/activate`
- [ ] Install dependencies: `pip install -r requirements.txt`
- [ ] Copy config.ini.example to config.ini
- [ ] Edit config.ini with environment-specific values:
  - [ ] TACACS secret_key
  - [ ] AD server IP
  - [ ] AD domain
  - [ ] AD base_dn
  - [ ] AD bind credentials
  - [ ] Admin group name
  - [ ] Operator group name
  - [ ] Privilege level mappings

## Testing

- [ ] Test AD connectivity: `ldapsearch -x -H ldap://AD_SERVER -D "user@domain" -W`
- [ ] Start server manually: `sudo python3 tacacs_server.py`
- [ ] Verify server listening: `sudo netstat -tulpn | grep :49`
- [ ] Check logs for startup errors
- [ ] Test authentication from one network device
- [ ] Verify privilege levels assigned correctly
- [ ] Test with different user accounts (admin and operator)

## Network Device Configuration

- [ ] Configure TACACS+ server IP on devices
- [ ] Set shared secret (must match config.ini)
- [ ] Configure authentication order (tacacs+ then local)
- [ ] Configure authorization (if needed)
- [ ] Test login from each device type:
  - [ ] Juniper
  - [ ] Cisco
  - [ ] ADVA
  - [ ] RAD

## Production Deployment

Quickest path: run `sudo ./install-service.sh` from the project directory —
it does everything below automatically (dedicated user, /opt install, venv,
permissions, systemd unit, start).

Manual steps (if you want more control):
- [ ] Create dedicated user account: `sudo useradd -r -s /bin/false tacacs`
- [ ] Move files to /opt/open-tacacs
- [ ] Set ownership: `sudo chown -R tacacs:tacacs /opt/open-tacacs`
- [ ] Copy systemd service: `sudo cp tacacs.service.example /etc/systemd/system/tacacs.service`
- [ ] Edit service file paths if needed
- [ ] Reload systemd: `sudo systemctl daemon-reload`
- [ ] Enable service: `sudo systemctl enable tacacs.service`
- [ ] Start service: `sudo systemctl start tacacs.service`
- [ ] Check status: `sudo systemctl status tacacs.service`
- [ ] Verify logs: `sudo journalctl -u tacacs.service -f`

## Security Hardening

- [ ] Restrict config.ini permissions: `chmod 600 config.ini`
- [ ] Use firewall to limit port 49 access to known device IPs
- [ ] Use dedicated AD service account with minimal permissions
- [ ] Rotate TACACS+ shared secret periodically
- [ ] Monitor authentication logs for suspicious activity
- [ ] Set up log rotation for /tmp/tacacs_auth_logs.json
- [ ] Consider using LDAPS (port 636) instead of LDAP (port 389)

## Monitoring

- [ ] Set up service monitoring (systemd status checks)
- [ ] Configure log aggregation
- [ ] Set up alerts for authentication failures
- [ ] Monitor AD connectivity
- [ ] Track privilege level assignments

## Documentation

- [ ] Document shared secret storage location
- [ ] Document AD group membership requirements
- [ ] Create runbook for common issues
- [ ] Document device-specific configurations
- [ ] Record deployment date and version

## Backup

- [ ] Backup config.ini (encrypted)
- [ ] Document recovery procedure
- [ ] Test restore process

## Post-Deployment

- [ ] Verify all devices authenticating successfully
- [ ] Monitor logs for 24-48 hours
- [ ] Address any authentication failures
- [ ] Update documentation with any changes
- [ ] Schedule periodic review of AD group memberships
