#!/usr/bin/env python3
import asyncio
import random
import time
import socket
import argparse
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Set
import ssl

# Setup logging
logger = logging.getLogger('syslog_gen')
logger.setLevel(logging.DEBUG)
handler = logging.StreamHandler()
handler.setLevel(logging.INFO)
formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
handler.setFormatter(formatter)
logger.addHandler(handler)

# --- CONFIGURATION ---
DEFAULT_CONFIG = {
    "target_ip": "127.0.0.1",
    "target_port": 514,

    "protocol": "UDP",        # Options: "UDP", "TCP", "BOTH"
    "format": "RFC5424",      # Options: "RFC3164", "RFC5424", "BOTH"
    "eps": 100,               # Events Per Second
    "host_count": 5,          # Number of unique hostnames to simulate
    "duration": 0             # Seconds (0 for infinite)
}

class TokenBucket:

    def __init__(self, rate: float) -> None:
        """
        Initialize the Token Bucket with specified rate.

        Args:
            rate: Number of tokens to add per second (target EPS)
        """
        self.rate: float = rate
        self.capacity: float = rate
        self.tokens: float = float(rate)
        self.last_refill_time: float = time.monotonic()

    def consume(self, tokens: int = 1) -> bool:

        self._refill()
        if self.tokens >= tokens:
            self.tokens -= tokens
            return True
        return False

    def _refill(self) -> None:
        current_time = time.monotonic()
        elapsed = current_time - self.last_refill_time

        if elapsed > 0:
            # Calculate new tokens: elapsed_seconds * tokens_per_second
            # Cap at capacity to prevent bursting above target rate
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_refill_time = current_time

@dataclass
class Persona:
    """
    Represents a simulated host generating syslog messages.

    Each Persona simulates a unique host with its own hostname, IP address,
    and specific protocol/format combination. This allows realistic simulation
    of multi-host environments.

    Attributes:
        hostname (str): Unique hostname (e.g., "host-1", "host-2")
        ip_address (str): Simulated source IP address (e.g., "10.0.0.1")
        protocol (str): Transport protocol - "UDP" or "TCP"
        format (str): Syslog message format - "RFC3164" or "RFC5424"

    Example:
        >>> persona = Persona(
        ...     hostname="webserver-1",
        ...     ip_address="10.0.0.5",
        ...     protocol="TCP",
        ...     format="RFC5424"
        ... )

    """
    hostname: str
    ip_address: str
    protocol: str
    format: str

class SyslogGenerator:
    """
    Generates RFC-compliant syslog messages.

    This class creates realistic syslog messages conforming to either RFC 3164
    (BSD syslog) or RFC 5424 (The Syslog Protocol) standards.

    Class Attributes:
        FACILITIES (List[int]): Syslog facility codes
            - 1: user-level messages
            - 3: system daemons
            - 4: security/authorization messages
            - 16: local use 0 (local0)

        SEVERITIES (List[int]): Syslog severity levels
            - 3: Error conditions
            - 4: Warning conditions
            - 5: Notice - normal but significant
            - 6: Informational messages

        TEMPLATES (List[str]): Realistic log message templates simulating:
            - SSH authentication
            - PAM authentication failures
            - Nginx access logs
            - Database connection errors
            - Kernel warnings

    Note:
        Priority (PRI) is calculated as: (Facility * 8) + Severity
        This follows the syslog standard formula.
    """

    # Syslog facility codes (what subsystem generated the message)
    FACILITIES = [1, 3, 4, 16]  # user, daemon, auth, local0

    # Syslog severity levels (importance of the message)
    SEVERITIES = [3, 4, 5, 6]  # err, warning, notice, info

    # Realistic message templates for various system events
    TEMPLATES = [
        "Accepted password for root from 192.168.1.100 port 54322 ssh2",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.1.100",
        "GET /index.html HTTP/1.1 200 1043",
        "PostgreSQL: could not connect to server: Connection refused",
        "kernel: [12345.6789] Thermal throttle: CPU0 temperature above threshold"
    ]

    @staticmethod
    def generate(persona: Persona) -> str:
        """
        Generate a syslog message for the given persona.

        Creates a complete syslog message with randomly selected facility,
        severity, and message content, formatted according to the persona's
        specified format (RFC3164 or RFC5424).

        Args:
            persona: The Persona object containing hostname and format info

        Returns:
            str: Complete syslog message string ready for transmission

        Example:
            RFC3164 output:
                <134>Jan 08 18:50:03 host-1 gen: Accepted password for root...

            RFC5424 output:
                <134>1 2026-01-08T18:50:03.123456Z host-1 gen - - - Accepted password...
        """
        # Randomly select facility and severity for realistic variety
        facility = random.choice(SyslogGenerator.FACILITIES)
        severity = random.choice(SyslogGenerator.SEVERITIES)

        # Calculate Priority value: PRI = (Facility * 8) + Severity
        pri = (facility * 8) + severity

        # Select random message template
        msg = random.choice(SyslogGenerator.TEMPLATES)

        if persona.format == "RFC3164":
            # RFC 3164 (BSD Syslog) Format:
            # <PRI>TIMESTAMP HOSTNAME TAG: MESSAGE
            # Timestamp format: Mmm dd hh:mm:ss
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
            return f"<{pri}>{timestamp} {persona.hostname} gen: {msg}"
        else:
            # RFC 5424 (The Syslog Protocol) Format:
            # <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
            # Timestamp format: ISO 8601 with UTC timezone
            from datetime import timezone
            timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            return f"<{pri}>1 {timestamp} {persona.hostname} gen - - - {msg}"

class SyslogSender:
    """
    Manages network transmission of syslog messages over UDP and TCP.

    This class handles all network operations including:
    - Fire-and-forget UDP transmission
    - Persistent TCP connections with automatic reconnection
    - Protocol-specific message framing
    - Connection state management

    Attributes:
        tcp_connections (Dict[str, StreamWriter]): Active TCP connections keyed by hostname
        connecting (Set[str]): Hostnames currently attempting connection (prevents duplicate attempts)

    TCP Connection Strategy:
        - Maintains one persistent connection per persona (hostname)
        - Connection attempts happen in background asyncio tasks
        - Messages are dropped if connection not yet established (syslog fire-and-forget semantic)
        - Automatic reconnection triggered when next message for disconnected persona arrives
    """

    def __init__(self) -> None:
        """
        Initialize the SyslogSender with empty connection tracking.
        """
        # Maps hostname -> StreamWriter for persistent TCP connections
        self.tcp_connections: Dict[str, any] = {}

        # Tracks hostnames currently attempting TCP connection (prevents duplicate attempts)
        self.connecting: Set[str] = set()

    async def send(self, persona: Persona, message: str, target_ip: str, target_port: int) -> None:
        """
        Send a syslog message using the persona's specified protocol.

        Routes the message to either UDP or TCP sender based on persona configuration.

        """
        if persona.protocol == "UDP":
            await self._send_udp(message, target_ip, target_port)
        else:
            await self._send_tcp(persona, message, target_ip, target_port)

    async def _send_udp(self, message: str, target_ip: str, target_port: int) -> None:
        """
        Send message via UDP (fire-and-forget).

        Creates a new UDP socket, sends the message, and immediately closes the socket.
        No delivery guarantees or acknowledgments.

        Args:
            message: Syslog message string
            target_ip: Destination IP address
            target_port: Destination port number

        Note:
            UDP messages have no framing - the raw message is sent as-is.
            Failures are logged but do not stop execution.
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(message.encode(), (target_ip, target_port))
            sock.close()
        except Exception as e:
            logger.warning(f"UDP send failed to {target_ip}:{target_port}: {e}")

    async def _send_tcp(self, persona: Persona, message: str, target_ip: str, target_port: int) -> None:
        """
        Send message via TCP with automatic connection management.

        Handles persistent TCP connections with the following logic:
        1. If no connection exists, trigger background connection attempt and drop message
        2. If connection exists, frame the message and send it
        3. If send fails, clean up connection (will reconnect on next attempt)

        Args:
            persona: Persona object (used for connection tracking and framing format)
            message: Syslog message string
            target_ip: Destination IP address
            target_port: Destination port number

        Framing:
            - RFC 5424: Octet Counting format: "{length} {message}"
            - RFC 3164: Non-Transparent Framing: "{message}\\n"

        Note:
            Messages are dropped if connection not established (syslog fire-and-forget).
            This prevents blocking the main loop while waiting for connections.
        """
        writer = self.tcp_connections.get(persona.hostname)

        # If no connection exists and not currently connecting, start connection attempt
        if writer is None:
            if persona.hostname not in self.connecting:
                self.connecting.add(persona.hostname)
                # Run connection in background - don't block main loop
                asyncio.create_task(self._connect_tcp(persona, target_ip, target_port))
            # Drop message - will send future messages once connected (syslog fire-and-forget)
            return

        try:
            # Apply protocol-specific framing before transmission
            if persona.format == "RFC5424":
                # RFC 5424 over TCP: Octet Counting (length prefix)
                # Format: "{byte_count} {message}"
                framed_msg = f"{len(message)} {message}"
            else:
                # RFC 3164 over TCP: Non-Transparent Framing (newline delimiter)
                # Format: "{message}\\n"
                framed_msg = f"{message}\n"

            writer.write(framed_msg.encode())
            await writer.drain()  # Wait for data to be sent
        except Exception as e:
            # Connection lost during write - clean up and log
            logger.warning(f"TCP write failed for {persona.hostname}: {e}")
            self.tcp_connections.pop(persona.hostname, None)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass  # Ignore errors during cleanup

    async def _connect_tcp(self, persona: Persona, target_ip: str, target_port: int) -> None:
        """
        Establish TCP or TLS connection for a persona.
        """
        try:
            # TLS Kontext erstellen (Standard für Client-Verbindungen)
            ssl_context = None
            if self.use_tls: # Wir fügen eine Flag 'use_tls' hinzu
                ssl_context = ssl.create_default_context()
                # Optional: Wenn der Server ein selbstsigniertes Zertifikat nutzt,
                # kann man die Verifizierung hier deaktivieren (nur für Tests!):
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE

            _, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    target_ip,
                    target_port,
                    ssl=ssl_context  # Hier wird der SSL-Kontext übergeben

                ),
                timeout=2.0
            )
            self.tcp_connections[persona.hostname] = writer
            protocol_name = "TLS" if ssl_context else "TCP"
            logger.info(f"{protocol_name} connection established for {persona.hostname}")
        except Exception as e:
            logger.error(f"Connection failed for {persona.hostname}: {e}")
        finally:
            self.connecting.discard(persona.hostname)

    async def close_all(self) -> None:
        """
        Close all active TCP connections gracefully.

        Iterates through all open connections and closes them properly.
        Should be called during shutdown to clean up resources.

        Note:
            Ignores errors during close operations to ensure all connections
            are attempted. Clears the connections dictionary when complete.
        """
        for writer in self.tcp_connections.values():
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass  # Ignore close errors during shutdown
        self.tcp_connections.clear()

class Orchestrator:
    """
    Coordinates all components to generate syslog traffic at target rate.

    The Orchestrator is the main controller that:
    - Initializes all components (TokenBucket, Personas, SyslogSender)
    - Runs the main generation loop
    - Enforces rate limiting via TokenBucket
    - Tracks and reports statistics
    - Handles graceful shutdown

    Attributes:
        config (Dict): Configuration dictionary with all runtime parameters
        token_bucket (TokenBucket): Rate limiter enforcing target EPS
        personas (List[Persona]): List of simulated hosts
        sender (SyslogSender): Network transmission handler
        total_sent (int): Counter for total messages sent

    Main Loop Logic:
        1. Check if duration limit reached (exit if so)
        2. Try to consume token from bucket
        3. If token available: select random persona, generate message, send
        4. If no token: sleep briefly to yield CPU
        5. Periodically print statistics (every 1000 messages or 1 second)
    """


    def __init__(self, config: Dict) -> None:
        """
        Initialize the Orchestrator with given configuration.

        Args:
            config: Dictionary containing all configuration parameters:
                - target_ip: Destination IP address
                - target_port: Destination port number
                - protocol: "UDP", "TCP", or "BOTH"
                - format: "RFC3164", "RFC5424", or "BOTH"
                - eps: Target events per second
                - host_count: Number of simulated hosts
                - duration: Test duration in seconds (0=infinite)
        """
        self.config = config
        self.token_bucket = TokenBucket(config['eps'])
        self.personas = self._init_personas()
        self.sender = SyslogSender()
        self.sender.use_tls = config.get('tls', False) # Flag an Sender übergeben
        self.total_sent = 0

    def _init_personas(self) -> List[Persona]:
        """
        Create the list of personas (simulated hosts).

        Distributes protocol and format combinations evenly across personas
        when "BOTH" options are specified. Uses round-robin distribution.

        Returns:
            List[Persona]: List of initialized Persona objects

        Example:
            With protocol="BOTH", format="BOTH", host_count=4:
            - host-1: UDP, RFC3164
            - host-2: TCP, RFC5424
            - host-3: UDP, RFC3164
            - host-4: TCP, RFC5424
        """
        personas = []

        # Expand "BOTH" options into lists for distribution
        protocols = ["UDP", "TCP"] if self.config['protocol'] == "BOTH" else [self.config['protocol']]
        formats = ["RFC3164", "RFC5424"] if self.config['format'] == "BOTH" else [self.config['format']]

        # Create personas with round-robin distribution of protocols and formats
        for i in range(self.config['host_count']):
            protocol = protocols[i % len(protocols)]
            fmt = formats[i % len(formats)]
            hostname = f"host-{i+1}"
            ip = f"10.0.0.{i+1}"
            personas.append(Persona(hostname, ip, protocol, fmt))

        return personas

    async def run(self) -> None:
        """
        Execute the main syslog generation loop.

        This is the core loop that:
        1. Runs until duration expires (or indefinitely if duration=0)
        2. Uses TokenBucket for precise rate limiting
        3. Randomly selects personas using cryptographically secure random
        4. Generates and sends messages
        5. Tracks statistics and prints progress
        6. Handles Ctrl+C gracefully
        7. Ensures cleanup on exit

        Loop Behavior:
            - When tokens available: Generate and send message
            - When no tokens: Sleep 0.1ms to yield CPU without busy-waiting
            - Stats printed every 1000 messages OR every 1 second

        Note:
            Uses secrets.choice() for cryptographic-quality randomness,
            ensuring non-predictable traffic patterns.
        """
        import secrets

        # Track timing for duration checks and stats reporting
        start_time = time.monotonic()
        last_stats_time = start_time

        try:
            while True:
                # Check duration limit (if set)
                if self.config['duration'] > 0 and (time.monotonic() - start_time) >= self.config['duration']:
                    break

                # Attempt to consume a token for rate limiting
                if self.token_bucket.consume():
                    # Token available - generate and send message
                    persona = secrets.choice(self.personas)  # Cryptographically secure random
                    message = SyslogGenerator.generate(persona)
                    await self.sender.send(persona, message, self.config['target_ip'], self.config['target_port'])
                    self.total_sent += 1

                    # Print statistics periodically
                    # Trigger: Every 1000 messages OR every 1 second (whichever comes first)
                    if self.total_sent % 1000 == 0 or (time.monotonic() - last_stats_time) >= 1.0:
                        elapsed = time.monotonic() - start_time
                        eps = self.total_sent / elapsed if elapsed > 0 else 0
                        print(f"Sent: {self.total_sent} | Current EPS: {eps:.2f}")
                        last_stats_time = time.monotonic()
                else:
                    # No tokens available - yield CPU briefly
                    # 0.1ms sleep prevents busy-waiting while maintaining responsiveness
                    await asyncio.sleep(0.0001)
      

	   except KeyboardInterrupt:
            # User pressed Ctrl+C - exit gracefully
            pass
        finally:
            # Cleanup: Close all TCP connections and print final stats
            await self.sender.close_all()
            print(f"Finished. Total sent: {self.total_sent}")

async def main() -> None:
    """
    Parse command line arguments and execute the syslog generator.

    Sets up argument parser with all configuration options, using DEFAULT_CONFIG
    values as defaults. Parses arguments, creates Orchestrator, and runs the
    generation loop.

    Command Line Arguments:
        --target-ip: Destination IP address
        --target-port: Destination port (1-65535)
        --protocol: UDP, TCP, or BOTH
        --format: RFC3164, RFC5424, or BOTH
        --eps: Events per second (rate limit)
        --host-count: Number of simulated hosts
        --duration: Test duration in seconds (0=infinite)

    Example:
        $ python3 syslog_gen.py --target-ip 192.168.1.100 --eps 1000 --duration 60
    """
    # Set up command line argument parser
    parser = argparse.ArgumentParser(description="High-Performance Asyncio Syslog Generator")
    parser.add_argument("--target-ip", default=DEFAULT_CONFIG['target_ip'],
                        help="Destination IP address (default: %(default)s)")
    parser.add_argument("--target-port", type=int, default=DEFAULT_CONFIG['target_port'],
                        help="Destination port number (default: %(default)s)")
    parser.add_argument("--protocol", default=DEFAULT_CONFIG['protocol'],
                        choices=["UDP", "TCP", "BOTH"],
                        help="Transport protocol (default: %(default)s)")
    parser.add_argument("--format", default=DEFAULT_CONFIG['format'],
                        choices=["RFC3164", "RFC5424", "BOTH"],
                        help="Syslog message format (default: %(default)s)")
    parser.add_argument("--eps", type=int, default=DEFAULT_CONFIG['eps'],
                        help="Events per second (rate limit, default: %(default)s)")
    parser.add_argument("--host-count", type=int, default=DEFAULT_CONFIG['host_count'],
                        help="Number of simulated hosts (default: %(default)s)")
    parser.add_argument("--duration", type=int, default=DEFAULT_CONFIG['duration'],
                        help="Test duration in seconds, 0=infinite (default: %(default)s)")
    parser.add_argument("--tls", action="store_true", help="Use TLS for TCP connections")

    # Parse arguments and convert to dictionary
    args = parser.parse_args()
    config = vars(args)

    # Create orchestrator and run the generation loop
    orchestrator = Orchestrator(config)
    await orchestrator.run()

if __name__ == "__main__":
    # Entry point: run the async main function
    asyncio.run(main())

