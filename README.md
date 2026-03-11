# syslog-generator_tls
An RFC5424 syslog generator with added TLS support. Adapted from phxntninja/syslog_generator to enable secure log ingestion testing in Grafana Alloy

## Improvements & Changes
While the original script provided a great foundation for simulating syslog traffic, this version introduces the following key enhancements:

- **TLS Support:** Added the ability to send logs over encrypted connections using server and root certificates.
- **Visible Severity Levels:** Unlike standard syslog clients that hide the priority in the header, this script prepends the severity (e.g., [ERROR], [INFO]) directly to the message string. This makes log levels instantly visible and searchable in Grafana without complex LogQL parsing.
- **Direct Ingestion Testing:** Optimized for virtual environments where network devices struggle to send reliable encrypted telemetry, allowing you to bypass intermediate nodes like rsyslog.

## Usage
### Requirements
Ensure you have Python 3.x installed. No external libraries are required as the script uses standard Python libraries (socket, ssl, sys).

### Certificate Setup
To use TLS, you need a valid Server Certificate and a Root CA Certificate. Place them in a directory (e.g., /certs) and ensure the script points to their paths.
**Create Root CA:**
```bash
openssl req -x509 -new -nodes -sha256 -days 1825 \
  -keyout ca.key \
  -out ca.crt \
  -subj "/C=BT/ST=Terra/L=Geneva/O=ComStar-CA/CN=ComStar-Root"
```

**Create Root CA:**
```bash
openssl req -new -nodes \
  -keyout alloy.key \
  -out alloy.csr \
  -subj "/C=BT/ST=Terra/L=Geneva/O=ComStar/CN=alloy.net.inner.sphere"

openssl x509 -req -in alloy.csr \
  -CA ca.crt \
  -CAkey ca.key \
  -CAcreateserial \
  -out alloy.crt \
  -days 1825 -sha256
```
**Feature: Enhanced Log Readability**<br>
The generator automatically maps numeric syslog severities to human-readable tags within the message body:

3 -> `[ERROR]`<br>
4 -> `[WARNING]`<br>
5 -> `[NOTICE]`<br>
6 -> `[INFO]`

This allows for immediate visual feedback in Grafana's Explore view:
[ERROR] PostgreSQL: could not connect to server: Connection refused
### Command Line Arguments
You can run the generator by specifying with several parameters
<br>
| Argument | Default | Options | Description |
|----------|---------|---------|-------------|
| `--target-ip` | `127.0.0.1` | Any IP | Destination syslog receiver IP |
| `--target-port` | `514` | 1-65535 | Destination port |
| `--protocol` | `UDP` | `UDP`, `TCP`, `BOTH` | Transport protocol |
| `--format` | `RFC5424` | `RFC3164`, `RFC5424`, `BOTH` | Syslog message format |
| `--eps` | `100` | 1+ | Events Per Second (target rate) |
| `--host-count` | `5` | 1+ | Number of simulated hosts |
| `--duration` | `0` | 0+ | Test duration in seconds (0=infinite) |
| `--tls` | `false` | Flag | Enable TLS encryption (TCP only) |

### Example
```bash
 python3 tls-syslog_gen.py --target-port 6514 --protocol TCP --tls --format RFC5424
```
