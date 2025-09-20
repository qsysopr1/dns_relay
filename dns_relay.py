#!/usr/bin/env python3.11
''' relay ipv6:53 to pihole ipv4:3849 '''

import asyncio
import logging
import sys
import socket
import struct
import time
import os
from logging.handlers import SysLogHandler

# ------------------------------ Configuration ------------------------------

LISTEN_IP = '::'           # Listen on all IPv6 interfaces
LISTEN_PORT = 53           # Standard DNS port
FORWARD_IP = '::1'         # IPv6 localhost or internal DNS server
FORWARD_PORT = 3849        # Internal DNS service port
BUFFER_SIZE = 4096         # DNS packets are typically less than 512 bytes
TIMEOUT = 5                # Seconds to wait for a response

# ------------------------------ Logging Setup ------------------------------

# Retrieve the script's basename (e.g., 'dns_relay.py')
script_name = os.path.basename(sys.argv[0])

# Configure the logger with the script's name
logger = logging.getLogger(script_name)
logger.setLevel(logging.INFO)  # Adjust debugs to info lower in script, seems to be way that works

# Define the log message format including the script's name
formatter = logging.Formatter('[%(asctime)s] %(levelname)s: %(name)s: %(message)s')

# Create a SysLogHandler to send logs to syslog
try:
    syslog_handler = SysLogHandler(address='/dev/log')  # Adjust if your syslog uses a different socket
    syslog_handler.setFormatter(formatter)
    logger.addHandler(syslog_handler)
except Exception as e:
    # If SysLogHandler fails, log the error to stderr and exit
    print(f"Failed to initialize SysLogHandler: {e}", file=sys.stderr)
    sys.exit(1)

# Prevent log messages from propagating to the root logger
logger.propagate = False

# ------------------------------ DNS Relay Classes ------------------------------

class DNSRelay:
    def __init__(self, listen_ip, listen_port, forward_ip, forward_port):
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self.forward_ip = forward_ip
        self.forward_port = forward_port

        # Mapping of (Txn ID, Client IP, Client Port) to timestamp
        self.txn_map = {}
        self.txn_lock = asyncio.Lock()

        # UDP transports
        self.listen_transport = None
        self.forward_transport = None

    async def start(self):
        loop = asyncio.get_running_loop()

        # Create a transport and protocol for forwarding DNS queries
        self.forward_transport, _ = await loop.create_datagram_endpoint(
            lambda: ForwardProtocol(self),
            remote_addr=(self.forward_ip, self.forward_port)
        )

        # Create a transport and protocol for listening to client DNS queries
        self.listen_transport, _ = await loop.create_datagram_endpoint(
            lambda: ListenProtocol(self),
            local_addr=(self.listen_ip, self.listen_port),
            family=socket.AF_INET6
        )

        logger.info(f'DNS Relay listening on [{self.listen_ip}]:{self.listen_port}')
        logger.info(f'Forwarding DNS queries to [{self.forward_ip}]:{self.forward_port}')

    def stop(self):
        if self.listen_transport:
            self.listen_transport.close()
        if self.forward_transport:
            self.forward_transport.close()

class ListenProtocol:
    def __init__(self, relay):
        self.relay = relay

    def connection_made(self, transport):
        self.transport = transport
        logger.debug('Connection made for listening to client queries.')

    def datagram_received(self, data, addr):
        client_ip, client_port, _, _ = addr
        logger.debug(f'Received {len(data)} bytes from [{client_ip}]:{client_port}')

        # Extract transaction ID from DNS query (first 2 bytes)
        if len(data) < 2:
            logger.warning(f'Malformed DNS query from [{client_ip}]:{client_port}')
            return

        txn_id = struct.unpack('!H', data[:2])[0]

        # Create a unique key for mapping
        mapping_key = (txn_id, client_ip, client_port)

        # Store the mapping of (Txn ID, Client IP, Client Port) to timestamp
        asyncio.create_task(self.store_mapping(mapping_key, addr))

        # Forward the DNS query to the internal DNS service
        if self.relay.forward_transport:
            self.relay.forward_transport.sendto(data)
            logger.debug(f'Forwarded DNS query (Txn ID: {txn_id}) to [{self.relay.forward_ip}]:{self.relay.forward_port}')
        else:
            logger.error('No forward transport available.')

    async def store_mapping(self, mapping_key, addr):
        async with self.relay.txn_lock:
            self.relay.txn_map[mapping_key] = time.time()
            logger.debug(f'Mapped {mapping_key} at {self.relay.txn_map[mapping_key]}')

        # Schedule a cleanup for this mapping after timeout
        loop = asyncio.get_running_loop()
        loop.call_later(TIMEOUT, lambda: asyncio.create_task(self.cleanup_mapping(mapping_key)))

    async def cleanup_mapping(self, mapping_key):
        async with self.relay.txn_lock:
            if mapping_key in self.relay.txn_map:
                del self.relay.txn_map[mapping_key]
                logger.debug(f'Cleaned up mapping for {mapping_key}')

class ForwardProtocol:
    def __init__(self, relay):
        self.relay = relay

    def connection_made(self, transport):
        self.transport = transport
        logger.debug('Connection made to forward DNS responses.')

    def datagram_received(self, data, addr):
        logger.debug(f'Received {len(data)} bytes from internal DNS service [{addr[0]}]:{addr[1]}')

        # Extract transaction ID from DNS response (first 2 bytes)
        if len(data) < 2:
            logger.warning('Received malformed DNS response.')
            return

        txn_id = struct.unpack('!H', data[:2])[0]

        # Relay the response back to the appropriate client
        asyncio.create_task(self.send_response(txn_id, data))

    async def send_response(self, txn_id, data):
        async with self.relay.txn_lock:
            # Find all mappings with this Txn ID
            matching_keys = [key for key in self.relay.txn_map if key[0] == txn_id]

            if not matching_keys:
                logger.warning(f'No mapping found for Txn ID {txn_id}. Dropping response.')
                return
            elif len(matching_keys) > 1:
                logger.warning(f'Multiple mappings found for Txn ID {txn_id}. Ambiguous response. Dropping response.')
                return

            mapping_key = matching_keys[0]
            client_addr = (mapping_key[1], mapping_key[2])
            del self.relay.txn_map[mapping_key]
            logger.debug(f'Relaying response for {mapping_key} to [{client_addr[0]}]:{client_addr[1]}')

            self.relay.listen_transport.sendto(data, client_addr)

    def error_received(self, exc):
        logger.error(f'Forward Protocol Error: {exc}')

    def connection_lost(self, exc):
        logger.warning('Forward transport closed.')
        if exc:
            logger.error(f'Forward Protocol connection lost due to error: {exc}')
        else:
            logger.info('Forward Protocol connection closed gracefully.')

# ------------------------------ Main Execution ------------------------------

async def main():
    relay = DNSRelay(LISTEN_IP, LISTEN_PORT, FORWARD_IP, FORWARD_PORT)
    await relay.start()

    try:
        while True:
            await asyncio.sleep(3600)  # Keep the main coroutine running
    except asyncio.CancelledError:
        pass
    finally:
        relay.stop()

if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info('Shutting down DNS Relay...')
    except Exception as e:
        logger.error(f'Unexpected error: {e}')
