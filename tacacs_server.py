#!/usr/bin/env python3
"""
TACACS+ Server with Automatic RAD Detection
Auto-detects RAD devices based on authentication patterns
"""

import socket
import struct
import hashlib
import configparser
import logging
from threading import Thread
from datetime import datetime
from ldap3 import Server, Connection, NTLM, ALL

# TACACS+ Constants
TAC_PLUS_AUTHEN = 0x01
TAC_PLUS_AUTHOR = 0x02
TAC_PLUS_MAJOR_VER = 0xc
TAC_PLUS_MINOR_VER_DEFAULT = 0x0

# Authentication Types
TAC_PLUS_AUTHEN_TYPE_ASCII = 0x01
TAC_PLUS_AUTHEN_TYPE_PAP = 0x02
TAC_PLUS_AUTHEN_TYPE_CHAP = 0x03

# Authentication Status
TAC_PLUS_AUTHEN_STATUS_PASS = 0x01
TAC_PLUS_AUTHEN_STATUS_FAIL = 0x02
TAC_PLUS_AUTHEN_STATUS_GETPASS = 0x05
TAC_PLUS_AUTHEN_STATUS_GETUSER = 0x04

# Authorization Status
TAC_PLUS_AUTHOR_STATUS_PASS_ADD = 0x01
TAC_PLUS_AUTHOR_STATUS_FAIL = 0x10

# Authentication Flags
TAC_PLUS_REPLY_FLAG_NOECHO = 0x01

# Global session storage
sessions = {}
auth_logs = []
user_privileges = {}
rad_devices = set()  # Auto-detected RAD devices

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class TacacsConfig:
    def __init__(self, config_file='config.ini'):
        self.config = configparser.ConfigParser()
        self.config.read(config_file)
        
    def get(self, section, key, fallback=None):
        return self.config.get(section, key, fallback=fallback)

class TacacsPacket:
    @staticmethod
    def md5_encrypt(session_id, key, version, seq_no, body):
        key_bytes = key.encode('utf-8')
        pad = b''
        
        while len(pad) < len(body):
            if len(pad) == 0:
                hash_input = struct.pack('!I', session_id) + key_bytes + bytes([version, seq_no])
            else:
                hash_input = struct.pack('!I', session_id) + key_bytes + bytes([version, seq_no]) + pad[-16:]
            pad += hashlib.md5(hash_input).digest()
        
        pad = pad[:len(body)]
        return bytes(a ^ b for a, b in zip(body, pad))
    
    @staticmethod
    def parse_header(data):
        if len(data) < 12:
            return None
        
        version, pkt_type, seq_no, flags, session_id, length = struct.unpack('!BBBBII', data[:12])
        major_ver = (version & 0xf0) >> 4
        minor_ver = version & 0x0f
        
        return {
            'major_ver': major_ver,
            'minor_ver': minor_ver,
            'type': pkt_type,
            'seq_no': seq_no,
            'flags': flags,
            'session_id': session_id,
            'length': length
        }
    
    @staticmethod
    def create_reply(session_id, seq_no, pkt_type, encrypted_body):
        version = (TAC_PLUS_MAJOR_VER << 4) | TAC_PLUS_MINOR_VER_DEFAULT
        header = struct.pack('!BBBBII', 
            version,
            pkt_type,
            seq_no,
            0x00,
            session_id,
            len(encrypted_body)
        )
        return header + encrypted_body

class ActiveDirectoryAuth:
    def __init__(self, config):
        self.server_ip = config.get('active_directory', 'server')
        self.domain = config.get('active_directory', 'domain')
        self.base_dn = config.get('active_directory', 'base_dn')
        self.admin_group = config.get('permissions', 'admin_group', fallback='tacacs-readwrite')
        self.operator_group = config.get('permissions', 'operator_group', fallback='tacacs-readonly')
        self.config = config
        # Optional service account used only to look up group membership.
        # Needed in AD environments where regular users can't search LDAP
        # themselves. If unset, the authenticating user's own connection
        # is used for the group lookup instead.
        self.bind_user = config.get('active_directory', 'bind_user', fallback='')
        self.bind_password = config.get('active_directory', 'bind_password', fallback='')
    
    def determine_privilege_level(self, groups):
        for level in range(15, 0, -1):
            group_key = f'privilege_{level}'
            mapped_group = self.config.get('permissions', group_key, fallback='')
            if mapped_group and mapped_group in groups:
                return level
        
        if self.admin_group in groups:
            return 15
        elif self.operator_group in groups:
            return 9
        
        return 1

    def authenticate(self, username, password):
        try:
            server = Server(self.server_ip, get_info=ALL)
            user_dn = f"{self.domain}\\{username}"
            
            conn = Connection(server, user=user_dn, password=password, authentication=NTLM)
            
            if not conn.bind():
                logger.warning(f"AD authentication failed for {username}: {conn.result}")
                return None, None
            
            logger.info(f"AD bind successful for {username}")

            # Use a dedicated service account for the group lookup if one is
            # configured; otherwise reuse the user's own connection. A
            # service account is only needed if regular users in your AD
            # aren't permitted to search LDAP themselves.
            lookup_conn = conn
            service_conn = None
            if self.bind_user and self.bind_password:
                service_dn = f"{self.domain}\\{self.bind_user}"
                service_conn = Connection(
                    server, user=service_dn, password=self.bind_password, authentication=NTLM
                )
                if service_conn.bind():
                    lookup_conn = service_conn
                else:
                    logger.warning(
                        f"Service account bind failed, falling back to user connection "
                        f"for group lookup: {service_conn.result}"
                    )

            search_filter = f"(sAMAccountName={username})"
            lookup_conn.search(self.base_dn, search_filter, attributes=['memberOf'])

            if not lookup_conn.entries:
                logger.warning(f"User {username} not found in AD")
                conn.unbind()
                if service_conn:
                    service_conn.unbind()
                return None, None

            groups = []
            if lookup_conn.entries[0].memberOf:
                for group_dn in lookup_conn.entries[0].memberOf:
                    cn = group_dn.split(',')[0].replace('CN=', '')
                    groups.append(cn)

            logger.info(f"User {username} is member of groups: {groups}")
            priv_level = self.determine_privilege_level(groups)

            conn.unbind()
            if service_conn:
                service_conn.unbind()
            return True, priv_level
            
        except Exception as e:
            logger.error(f"AD authentication error for {username}: {str(e)}")
            return None, None

class TacacsServerAutoRAD:
    def __init__(self, config_file='config.ini'):
        self.config = TacacsConfig(config_file)
        self.secret_key = self.config.get('tacacs', 'secret_key')
        self.listen_addr = self.config.get('tacacs', 'listen_address', fallback='0.0.0.0')
        self.listen_port = int(self.config.get('tacacs', 'listen_port', fallback='49'))
        self.ad_auth = ActiveDirectoryAuth(self.config)

        # Device IPs that should be treated as ADVA116, configured per-environment
        # (comma-separated in config.ini, e.g. adva116_ips = 10.0.0.5,10.0.0.6)
        adva116_ips_raw = self.config.get('devices', 'adva116_ips', fallback='')
        self.adva116_ips = [ip.strip() for ip in adva116_ips_raw.split(',') if ip.strip()]

        # CHAP verification is a known limitation: TACACS+ CHAP requires the server
        # to know the plaintext password to compute the expected hash, which Active
        # Directory does not expose. For lab/personal use you can supply a list of
        # known test passwords in config.ini; leave empty to disable CHAP verification.
        chap_passwords_raw = self.config.get('chap', 'test_passwords', fallback='')
        self.chap_test_passwords = [p for p in chap_passwords_raw.split(',') if p]

        # Optional IP-prefix-based vendor detection, for environments where Juniper
        # and RAD devices live in predictable, distinct IP ranges (see config.ini
        # [devices]). Leave unset to disable this heuristic.
        self.juniper_ip_prefixes = [p.strip() for p in self.config.get(
            'devices', 'juniper_ip_prefixes', fallback='').split(',') if p.strip()]
        self.rad_ip_prefixes = [p.strip() for p in self.config.get(
            'devices', 'rad_ip_prefixes', fallback='').split(',') if p.strip()]

    def detect_device_vendor(self, rem_addr, args=None, user_len=None, port=None):
        """Enhanced device vendor detection with multiple methods"""
        
        # Method 1: Check if already identified as RAD
        if rem_addr in rad_devices:
            return 'rad'
        
        # Method 2: ADVA116 detection (configured IP list, see config.ini [devices])
        if rem_addr in self.adva116_ips:
            logger.info(f"ADVA116 device detected: {rem_addr}")
            return 'adva116'
        # Auto-detect ADVA116 by pattern: PAP auth + specific port patterns
        if args is None and port and ('tty' in port or 'console' in port) and user_len and user_len > 0:
            logger.info(f"Possible ADVA116 auto-detected: {rem_addr} (PAP + port pattern)")
            return 'adva116'
        
        # Method 3: Juniper detection (service=junos-exec in authorization)
        if args:
            for arg in args:
                if 'junos' in arg.lower() or 'service=junos' in arg.lower():
                    return 'juniper'
        
        # Method 4: RAD pattern detection - empty username + ASCII auth + tty port
        if user_len == 0 and port == 'tty':
            logger.info(f"RAD pattern detected for {rem_addr}: empty username + tty port")
            rad_devices.add(rem_addr)  # Remember this device
            return 'rad'
        
        # Method 5: IP-prefix-based detection for known ranges (configured per
        # environment in config.ini [devices]; disabled by default)
        if rem_addr:
            if any(rem_addr.startswith(p) for p in self.rad_ip_prefixes):
                rad_devices.add(rem_addr)
                return 'rad'
            if any(rem_addr.startswith(p) for p in self.juniper_ip_prefixes):
                return 'juniper'
        
        return 'generic'
        
    def handle_client(self, client_socket, client_addr):
        logger.info(f"New connection from {client_addr}")
        
        try:
            while True:
                data = client_socket.recv(4096)
                if not data:
                    break
                
                header = TacacsPacket.parse_header(data)
                if not header:
                    logger.error("Invalid packet header")
                    break
                
                encrypted_body = data[12:12+header['length']]
                body = TacacsPacket.md5_encrypt(
                    header['session_id'],
                    self.secret_key,
                    (header['major_ver'] << 4) | header['minor_ver'],
                    header['seq_no'],
                    encrypted_body
                )
                
                session_id = header['session_id']
                
                if len(body) < 1:
                    continue
                
                if header['type'] == TAC_PLUS_AUTHOR:
                    self.handle_authorization(client_socket, header, body, client_addr)
                    break
                elif session_id not in sessions:
                    self.handle_start(client_socket, header, body, client_addr)
                else:
                    result = self.handle_continue(client_socket, header, body, client_addr)
                    if result:
                        break
                        
        except Exception as e:
            logger.error(f"Error handling client {client_addr}: {str(e)}")
            import traceback
            logger.error(traceback.format_exc())
        finally:
            client_socket.close()
            logger.info(f"Connection closed from {client_addr}")
    
    def handle_start(self, client_socket, header, body, client_addr):
        try:
            action, priv_lvl, authen_type, authen_service = struct.unpack('!BBBB', body[0:4])
            user_len, port_len, rem_addr_len, data_len = struct.unpack('!BBBB', body[4:8])
            
            offset = 8
            user = body[offset:offset+user_len].decode('latin-1')
            offset += user_len
            port = body[offset:offset+port_len].decode('latin-1') if port_len > 0 else ''
            offset += port_len
            rem_addr = body[offset:offset+rem_addr_len].decode('latin-1') if rem_addr_len > 0 else ''
            offset += rem_addr_len
            data = body[offset:offset+data_len] if data_len > 0 else b''
            
            logger.info(f"START packet: user='{user}', authen_type={authen_type}, port='{port}', rem_addr='{rem_addr}', data_len={data_len}")
            logger.info(f"PACKET DETAILS: action={action}, priv_lvl={priv_lvl}, authen_service={authen_service}")
            
            # Enhanced vendor detection with packet analysis
            vendor = self.detect_device_vendor(client_addr[0], user_len=user_len, port=port)
            logger.info(f"Device {client_addr[0]} detected as: {vendor}")
            
            # PAP authentication (Juniper/ADVA)
            if authen_type == TAC_PLUS_AUTHEN_TYPE_PAP and data_len > 0:
                password = data.decode('latin-1')
                logger.info(f"PAP authentication for {user}")
                
                # ADVA116 specific: simple authentication
                if vendor == 'adva116':
                    logger.info(f"ADVA116 simple auth for {user}")
                    auth_result, priv_level = self.ad_auth.authenticate(user, password)
                    
                    if auth_result:
                        status = TAC_PLUS_AUTHEN_STATUS_PASS
                        server_msg = b''
                        user_privileges[user] = priv_level
                        logger.info(f"ADVA116 Authentication SUCCESS for {user} - priv_level={priv_level}")
                    else:
                        status = TAC_PLUS_AUTHEN_STATUS_FAIL
                        server_msg = b'Authentication failed'
                        logger.warning(f"ADVA116 Authentication FAILED for {user}")
                    
                    # Try different packet structure for ADVA116
                    reply_body = struct.pack('!BBHH', status, 0x00, len(server_msg), 0) + server_msg
                    
                    # Use original packet version instead of header version
                    encrypted_reply = TacacsPacket.md5_encrypt(
                        header['session_id'], self.secret_key,
                        0xc0,  # Force TACACS+ version 12.0
                        header['seq_no'] + 1, reply_body
                    )
                    
                    # Create reply with forced version
                    reply_header = struct.pack('!BBBBII', 
                        0xc0,  # version 12.0
                        TAC_PLUS_AUTHEN,
                        header['seq_no'] + 1,
                        0x00,
                        header['session_id'],
                        len(encrypted_reply)
                    )
                    reply_packet = reply_header + encrypted_reply
                    client_socket.send(reply_packet)
                    logger.info(f"ADVA116 sent reply with forced version 12.0: {status}")
                    return
                
                auth_result, priv_level = self.ad_auth.authenticate(user, password)
                
                log_entry = {
                    'timestamp': datetime.now().isoformat(),
                    'username': user,
                    'remote_addr': client_addr[0],  # Actual device IP
                    'success': auth_result is not None,
                    'priv_level': priv_level,
                    'vendor': vendor
                }
                auth_logs.append(log_entry)
                
                # Save to shared log file for web UI
                try:
                    import json
                    with open('/tmp/tacacs_auth_logs.json', 'w') as f:
                        json.dump(auth_logs[-50:], f)  # Keep last 50 entries
                except OSError as e:
                    logger.warning(f"Could not write auth log file: {e}")
                
                if auth_result:
                    status = TAC_PLUS_AUTHEN_STATUS_PASS
                    user_privileges[user] = priv_level
                    
                    # ADVA116 specific: send privilege level in standard format
                    if vendor == 'adva116':
                        server_msg = f"priv-lvl={priv_level}".encode('utf-8')
                        logger.info(f"ADVA116 Authentication SUCCESS for {user} - priv_level={priv_level} - standard format")
                    else:
                        server_msg = f"Authentication successful. Privilege level: {priv_level}".encode('utf-8')
                        logger.info(f"Authentication SUCCESS for {user} - priv_level={priv_level}")
                else:
                    status = TAC_PLUS_AUTHEN_STATUS_FAIL
                    server_msg = b"Authentication failed"
                    logger.warning(f"Authentication FAILED for {user}")
                
                # ADVA116 specific: embed authorization data in response
                if vendor == 'adva116' and auth_result:
                    auth_data = f"service=shell priv-lvl={priv_level} cmd=".encode('utf-8')
                    reply_body = struct.pack('!BBHH', status, 0x00, len(server_msg), len(auth_data)) + server_msg + auth_data
                    logger.info(f"ADVA116 embedding auth data: {auth_data}")
                else:
                    reply_body = struct.pack('!BBHH', status, 0x00, len(server_msg), 0) + server_msg
                
                encrypted_reply = TacacsPacket.md5_encrypt(
                    header['session_id'], self.secret_key,
                    (header['major_ver'] << 4) | header['minor_ver'],
                    header['seq_no'] + 1, reply_body
                )
                reply_packet = TacacsPacket.create_reply(header['session_id'], header['seq_no'] + 1, TAC_PLUS_AUTHEN, encrypted_reply)
                client_socket.send(reply_packet)
                logger.info(f"Sent PAP authentication reply: {status}")
                
                # ADVA116: Enable Send Vendor AVP on device or try authorization
                if vendor == 'adva116' and auth_result:
                    logger.info(f"ADVA116 NOTE: Enable 'Send Vendor AVP' on device for full authorization support")
                
                return
            
            # CHAP authentication
            if authen_type == TAC_PLUS_AUTHEN_TYPE_CHAP:
                logger.info(f"CHAP authentication for {user}")
                
                # Generate CHAP challenge
                import os
                challenge = os.urandom(16)
                
                # Store challenge in session
                sessions[header['session_id']] = {
                    'username': user,
                    'port': port,
                    'remote_addr': rem_addr,
                    'start_time': datetime.now(),
                    'client_addr': client_addr,
                    'vendor': vendor,
                    'stage': 'chap_challenge',
                    'challenge': challenge
                }
                
                # Send challenge to client
                server_msg = challenge
                reply_body = struct.pack('!BBHH', TAC_PLUS_AUTHEN_STATUS_GETPASS, 0x00, len(server_msg), 0) + server_msg
                encrypted_reply = TacacsPacket.md5_encrypt(
                    header['session_id'], self.secret_key,
                    (header['major_ver'] << 4) | header['minor_ver'],
                    header['seq_no'] + 1, reply_body
                )
                reply_packet = TacacsPacket.create_reply(header['session_id'], header['seq_no'] + 1, TAC_PLUS_AUTHEN, encrypted_reply)
                client_socket.send(reply_packet)
                logger.info(f"Sent CHAP challenge to {user}")
                return
            
            # Store session
            sessions[header['session_id']] = {
                'username': user,
                'port': port,
                'remote_addr': rem_addr,
                'start_time': datetime.now(),
                'client_addr': client_addr,
                'vendor': vendor,
                'stage': 'username' if vendor == 'rad' and user_len == 0 else 'password'
            }
            
            # RAD device with empty username - prompt for username first
            if vendor == 'rad' and user_len == 0:
                server_msg = b'Username: '
                logger.info(f"RAD device {client_addr[0]} - prompting for username")
            else:
                # Standard flow - prompt for password
                server_msg = b'Password: '
                logger.info(f"Standard device {client_addr[0]} - prompting for password")
            
            reply_body = struct.pack('!BBHH',
                TAC_PLUS_AUTHEN_STATUS_GETUSER if vendor == 'rad' and user_len == 0 else TAC_PLUS_AUTHEN_STATUS_GETPASS,
                0x00 if vendor == 'rad' and user_len == 0 else TAC_PLUS_REPLY_FLAG_NOECHO,
                len(server_msg),
                0
            ) + server_msg
            
            encrypted_reply = TacacsPacket.md5_encrypt(
                header['session_id'],
                self.secret_key,
                (header['major_ver'] << 4) | header['minor_ver'],
                header['seq_no'] + 1,
                reply_body
            )
            
            reply_packet = TacacsPacket.create_reply(
                header['session_id'],
                header['seq_no'] + 1,
                TAC_PLUS_AUTHEN,
                encrypted_reply
            )
            
            client_socket.send(reply_packet)
            logger.info(f"Sent {'username' if vendor == 'rad' and user_len == 0 else 'password'} prompt")
            
        except Exception as e:
            logger.error(f"Error in handle_start: {str(e)}")
    
    def handle_continue(self, client_socket, header, body, client_addr):
        try:
            session_id = header['session_id']
            
            if session_id not in sessions:
                logger.error(f"Session {session_id} not found")
                return False
            
            session = sessions[session_id]
            vendor = session.get('vendor', 'generic')
            stage = session.get('stage', 'password')
            
            user_msg_len = struct.unpack('!H', body[0:2])[0]
            user_input = body[5:5+user_msg_len].decode('latin-1')
            
            logger.info(f"CONTINUE packet: stage={stage}, input_len={len(user_input)}, vendor={vendor}")
            
            if vendor == 'rad' and stage == 'username':
                # RAD device - first continue is username
                session['username'] = user_input
                session['stage'] = 'password'
                logger.info(f"RAD username received: {user_input}")
                
                # Prompt for password
                server_msg = b'Password: '
                reply_body = struct.pack('!BBHH',
                    TAC_PLUS_AUTHEN_STATUS_GETPASS,
                    TAC_PLUS_REPLY_FLAG_NOECHO,
                    len(server_msg),
                    0
                ) + server_msg
                
                encrypted_reply = TacacsPacket.md5_encrypt(
                    header['session_id'],
                    self.secret_key,
                    (header['major_ver'] << 4) | header['minor_ver'],
                    header['seq_no'] + 1,
                    reply_body
                )
                
                reply_packet = TacacsPacket.create_reply(
                    header['session_id'],
                    header['seq_no'] + 1,
                    TAC_PLUS_AUTHEN,
                    encrypted_reply
                )
                
                client_socket.send(reply_packet)
                logger.info("Sent password prompt to RAD device")
                return False  # Continue session
                
            elif session.get('stage') == 'chap_challenge':
                # CHAP response verification
                username = session['username']
                challenge = session['challenge']
                chap_response = user_input.encode('latin-1') if isinstance(user_input, str) else user_input
                
                logger.info(f"CHAP response received for {username}, response_len={len(chap_response)}")
                
                # For CHAP verification, we need the actual password from AD
                # This is a simplified implementation - in production, consider security implications
                import hashlib

                # CHAP requires knowing the plaintext password to compute the expected
                # hash, which AD does not expose. Configure known passwords to test in
                # config.ini [chap] test_passwords (comma-separated). Empty = no CHAP support.
                auth_result = None
                priv_level = 1

                for test_password in self.chap_test_passwords:
                    # Calculate expected CHAP response: MD5(challenge + password)
                    expected_response = hashlib.md5(challenge + test_password.encode('utf-8')).digest()
                    
                    if chap_response == expected_response:
                        # Verify with AD using the found password
                        auth_result, priv_level = self.ad_auth.authenticate(username, test_password)
                        if auth_result:
                            logger.info(f"CHAP authentication successful for {username} with password match")
                            break
                
                log_entry = {
                    'timestamp': datetime.now().isoformat(),
                    'username': username,
                    'remote_addr': client_addr[0],  # Actual device IP
                    'success': auth_result is not None,
                    'priv_level': priv_level,
                    'vendor': vendor,
                    'auth_type': 'CHAP'
                }
                auth_logs.append(log_entry)
                
                # Save to shared log file for web UI
                try:
                    import json
                    with open('/tmp/tacacs_auth_logs.json', 'w') as f:
                        json.dump(auth_logs[-50:], f)  # Keep last 50 entries
                except OSError as e:
                    logger.warning(f"Could not write auth log file: {e}")
                
                if auth_result:
                    status = TAC_PLUS_AUTHEN_STATUS_PASS
                    server_msg = f"CHAP authentication successful. Privilege level: {priv_level}".encode('utf-8')
                    logger.info(f"CHAP Authentication SUCCESS for {username} - priv_level={priv_level} - vendor={vendor}")
                    user_privileges[username] = priv_level
                else:
                    status = TAC_PLUS_AUTHEN_STATUS_FAIL
                    server_msg = b"CHAP authentication failed"
                    logger.warning(f"CHAP Authentication FAILED for {username} - vendor={vendor}")
                
                reply_body = struct.pack('!BBHH', status, 0x00, len(server_msg), 0) + server_msg
                encrypted_reply = TacacsPacket.md5_encrypt(
                    header['session_id'], self.secret_key,
                    (header['major_ver'] << 4) | header['minor_ver'],
                    header['seq_no'] + 1, reply_body
                )
                reply_packet = TacacsPacket.create_reply(header['session_id'], header['seq_no'] + 1, TAC_PLUS_AUTHEN, encrypted_reply)
                client_socket.send(reply_packet)
                logger.info(f"Sent CHAP authentication reply: {status}")
                
                del sessions[session_id]
                return True  # Authentication complete
                
            else:
                # Password stage (all devices) or standard device
                username = session['username']
                
                # ADVA116 specific: use stored PAP password if available
                if vendor == 'adva116' and 'pap_password' in session:
                    password = session['pap_password']
                    logger.info(f"ADVA116 using stored PAP password for {username}")
                else:
                    password = user_input
                
                logger.info(f"Authentication attempt: username='{username}', password_len={len(password)}")
                
                # Authenticate with AD
                auth_result, priv_level = self.ad_auth.authenticate(username, password)
                
                log_entry = {
                    'timestamp': datetime.now().isoformat(),
                    'username': username,
                    'remote_addr': client_addr[0],  # Actual device IP
                    'success': auth_result is not None,
                    'priv_level': priv_level,
                    'vendor': vendor
                }
                auth_logs.append(log_entry)
                
                # Save to shared log file for web UI
                try:
                    import json
                    with open('/tmp/tacacs_auth_logs.json', 'w') as f:
                        json.dump(auth_logs[-50:], f)  # Keep last 50 entries
                except OSError as e:
                    logger.warning(f"Could not write auth log file: {e}")
                
                if auth_result:
                    status = TAC_PLUS_AUTHEN_STATUS_PASS
                    server_msg = f"Authentication successful. Privilege level: {priv_level}".encode('utf-8')
                    logger.info(f"Authentication SUCCESS for {username} - priv_level={priv_level} - vendor={vendor}")
                    user_privileges[username] = priv_level
                else:
                    status = TAC_PLUS_AUTHEN_STATUS_FAIL
                    server_msg = b"Authentication failed"
                    logger.warning(f"Authentication FAILED for {username} - vendor={vendor}")
                
                reply_body = struct.pack('!BBHH',
                    status,
                    0x00,
                    len(server_msg),
                    0
                ) + server_msg
                
                encrypted_reply = TacacsPacket.md5_encrypt(
                    header['session_id'],
                    self.secret_key,
                    (header['major_ver'] << 4) | header['minor_ver'],
                    header['seq_no'] + 1,
                    reply_body
                )
                
                reply_packet = TacacsPacket.create_reply(
                    header['session_id'],
                    header['seq_no'] + 1,
                    TAC_PLUS_AUTHEN,
                    encrypted_reply
                )
                
                client_socket.send(reply_packet)
                logger.info(f"Sent authentication reply: {status}")
                
                del sessions[session_id]
                return True  # Authentication complete
            
        except Exception as e:
            logger.error(f"Error in handle_continue: {str(e)}")
            import traceback
            logger.error(traceback.format_exc())
            return False
    
    def send_proactive_authorization(self, client_socket, header, username, priv_level):
        """Send proactive authorization for ADVA116 devices"""
        try:
            logger.info(f"ADVA116 sending proactive authorization for {username} with priv_level={priv_level}")
            
            # Build authorization response args
            response_args = [
                f"priv-lvl={priv_level}".encode('utf-8'),
                f"service=shell".encode('utf-8'),
                f"shell:priv-lvl={priv_level}".encode('utf-8'),
                f"cmd=".encode('utf-8')
            ]
            
            server_msg = b''
            data = b''
            arg_len_bytes = bytes([len(arg) for arg in response_args])
            
            reply_body = struct.pack('!BBHH',
                TAC_PLUS_AUTHOR_STATUS_PASS_ADD,
                len(response_args),
                len(server_msg),
                len(data)
            )
            reply_body += arg_len_bytes
            reply_body += server_msg
            reply_body += data
            for arg in response_args:
                reply_body += arg
            
            encrypted_reply = TacacsPacket.md5_encrypt(
                header['session_id'],
                self.secret_key,
                (header['major_ver'] << 4) | header['minor_ver'],
                header['seq_no'] + 2,
                reply_body
            )
            
            reply_packet = TacacsPacket.create_reply(
                header['session_id'],
                header['seq_no'] + 2,
                TAC_PLUS_AUTHOR,
                encrypted_reply
            )
            
            client_socket.send(reply_packet)
            logger.info(f"ADVA116 proactive authorization sent: {[arg.decode('utf-8') for arg in response_args]}")
            
        except Exception as e:
            logger.error(f"Error sending proactive authorization: {str(e)}")
    
    def handle_authorization(self, client_socket, header, body, client_addr):
        try:
            authen_method, priv_lvl, authen_type, authen_service = struct.unpack('!BBBB', body[0:4])
            user_len, port_len, rem_addr_len, arg_cnt = struct.unpack('!BBBB', body[4:8])
            
            offset = 8
            arg_lens = []
            for i in range(arg_cnt):
                arg_lens.append(body[offset])
                offset += 1
            
            user = body[offset:offset+user_len].decode('latin-1')
            offset += user_len
            port = body[offset:offset+port_len].decode('latin-1') if port_len > 0 else ''
            offset += port_len
            rem_addr = body[offset:offset+rem_addr_len].decode('latin-1') if rem_addr_len > 0 else ''
            offset += rem_addr_len
            
            args = []
            for arg_len in arg_lens:
                arg = body[offset:offset+arg_len].decode('latin-1')
                args.append(arg)
                offset += arg_len
            
            logger.info(f"AUTHORIZATION request: user={user}, priv_lvl={priv_lvl}, args={args}")
            logger.info(f"AUTHORIZATION DETAILS: method={authen_method}, type={authen_type}, service={authen_service}, port='{port}', rem_addr='{rem_addr}'")
            
            user_priv_level = user_privileges.get(user, 1)
            vendor = self.detect_device_vendor(client_addr[0], args)
            
            response_args = []
            
            if vendor == 'juniper':
                if user_priv_level == 15:
                    junos_class = 'tacacs-readwrite'
                    local_username = 'remote-readwrite'
                elif user_priv_level == 9:
                    junos_class = 'tacacs-readonly'
                    local_username = 'remote-readonly'
                else:
                    junos_class = 'tacacs-readonly'
                    local_username = 'remote-readonly'
                
                response_args.extend([
                    f"priv-lvl={user_priv_level}".encode('utf-8'),
                    f"local-user-name={local_username}".encode('utf-8'),
                    f"junos-class={junos_class}".encode('utf-8')
                ])
            elif vendor == 'adva116':
                logger.info(f"ADVA116 AUTHORIZATION: Building response for priv_level={user_priv_level}")
                response_args.extend([
                    f"priv-lvl={user_priv_level}".encode('utf-8'),
                    f"service=shell".encode('utf-8'),
                    f"shell:priv-lvl={user_priv_level}".encode('utf-8'),
                    f"cmd=".encode('utf-8')
                ])
                logger.info(f"ADVA116 RESPONSE ARGS: {[arg.decode('utf-8') for arg in response_args]}")
            elif vendor == 'rad':
                response_args.extend([
                    f"priv-lvl={user_priv_level}".encode('utf-8'),
                    f"rad-user-role={'admin' if user_priv_level >= 10 else 'operator'}".encode('utf-8')
                ])
            else:
                response_args.append(f"priv-lvl={user_priv_level}".encode('utf-8'))
            
            server_msg = b''
            data = b''
            arg_len_bytes = bytes([len(arg) for arg in response_args])
            
            reply_body = struct.pack('!BBHH',
                TAC_PLUS_AUTHOR_STATUS_PASS_ADD,
                len(response_args),
                len(server_msg),
                len(data)
            )
            reply_body += arg_len_bytes
            reply_body += server_msg
            reply_body += data
            for arg in response_args:
                reply_body += arg
            
            logger.info(f"AUTHORIZATION SUCCESS for {user} - vendor={vendor}, priv_level={user_priv_level}, args={[arg.decode('utf-8') for arg in response_args]}")
            
            encrypted_reply = TacacsPacket.md5_encrypt(
                header['session_id'],
                self.secret_key,
                (header['major_ver'] << 4) | header['minor_ver'],
                header['seq_no'] + 1,
                reply_body
            )
            
            reply_packet = TacacsPacket.create_reply(
                header['session_id'],
                header['seq_no'] + 1,
                TAC_PLUS_AUTHOR,
                encrypted_reply
            )
            
            client_socket.send(reply_packet)
            logger.info(f"Sent authorization reply")
            
        except Exception as e:
            logger.error(f"Error in handle_authorization: {str(e)}")
            import traceback
            logger.error(traceback.format_exc())
    
    def start(self):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.listen_addr, self.listen_port))
        server_socket.listen(5)
        
        logger.info(f"TACACS+ Auto-RAD server listening on {self.listen_addr}:{self.listen_port}")
        logger.info("Auto-detection enabled: RAD, Juniper, ADVA/Generic")
        logger.info("RAD detection: empty username + tty port + ASCII auth")
        
        while True:
            client_socket, client_addr = server_socket.accept()
            client_thread = Thread(target=self.handle_client, args=(client_socket, client_addr))
            client_thread.daemon = True
            client_thread.start()

if __name__ == '__main__':
    server = TacacsServerAutoRAD()
    server.start()