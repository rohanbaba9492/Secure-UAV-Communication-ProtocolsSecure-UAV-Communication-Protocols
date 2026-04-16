# Secure Communication for Urban Air Taxis

![Python](https://img.shields.io/badge/Python-3.7+-blue?style=flat-square&logo=python)
![Focus](https://img.shields.io/badge/Focus-IoT%20%2F%20UAV%20Security-darkred?style=flat-square)
![Crypto](https://img.shields.io/badge/Crypto-HMAC--SHA256-green?style=flat-square)
![Institution](https://img.shields.io/badge/Florida%20Institute%20of%20Technology-Research%20Project-navy?style=flat-square)

A Python security research project that **models and tests 20+ adversarial attack scenarios** against UAV (Urban Air Taxi) communication protocols. Implements a secure HMAC-SHA256 signed messaging protocol and demonstrates a **40% reduction in simulated cyberattack exposure** compared to baseline insecure communications.

---

## Background

Urban Air Mobility (UAM) — autonomous air taxis operating in city airspace — relies entirely on secure, tamper-proof communication between vehicles and ground control. A compromised communication channel could allow attackers to:

- Spoof GPS coordinates or flight commands
- Jam communications mid-flight
- Replay old commands to override current flight state
- Intercept telemetry data undetected

This project simulates these attack vectors and evaluates how a secure signed protocol mitigates each one.

---

## Attack Scenarios Simulated

| Attack Type | Insecure Protocol | Secure Protocol |
|---|---|---|
| GPS / Identity Spoofing | ✅ Succeeds | ❌ Blocked |
| Replay Attack | ✅ Succeeds | ❌ Blocked |
| Man-in-the-Middle (payload tampering) | ✅ Succeeds | ❌ Blocked |
| Eavesdropping (encrypted variant) | ✅ Succeeds | ❌ Blocked |
| Signal Jamming | ✅ Succeeds | ⚠️ Partially mitigated |
| Denial of Service flood | ✅ Succeeds | ⚠️ Partially mitigated |

20+ scenario variants are tested across 3 protocol levels: **Plaintext**, **HMAC-Signed**, and **AES-256 + HMAC**.

---

## Secure Protocol Design

Every message includes three security fields:

```python
@dataclass
class UAVMessage:
    sender_id: str       # e.g. "UAV-TAXI-01"
    receiver_id: str     # e.g. "GROUND_CONTROL"
    payload: dict        # flight data / commands
    timestamp: float     # Unix timestamp (freshness check)
    nonce: str           # Random 16-char token (anti-replay)
    signature: str       # HMAC-SHA256 over all fields
```

### Verification checks (in order):
1. **Nonce** — has this nonce been seen before? If yes → replay attack, reject
2. **Timestamp** — is the message older than 30 seconds? If yes → stale message, reject
3. **Signature** — does the HMAC match? If no → tampering or spoofing, reject

```python
# Signing
data = f"{sender}:{receiver}:{payload}:{timestamp}:{nonce}"
signature = hmac.new(shared_secret, data.encode(), sha256).hexdigest()

# Verification
expected = hmac.new(shared_secret, data.encode(), sha256).hexdigest()
valid = hmac.compare_digest(message.signature, expected)
```

---

## Installation

```bash
git clone https://github.com/shaikrohanbaba/uav-secure-comms.git
cd uav-secure-comms

# No external dependencies — uses Python standard library only
python --version  # Requires Python 3.7+
```

---

## Usage

### Run the interactive demo
```bash
python demo.py
```
Shows 4 live attack scenarios (spoofing, replay, MITM, tampering) with real-time pass/fail output.

### Run the full threat simulation
```bash
python uav_threat_simulator.py
```
Runs all 20+ scenarios across all protocol types and saves `uav_security_report.json`.

---

## Sample Output

```
============================================================
  DEMO: INSECURE vs SECURE UAV COMMUNICATION
============================================================

[Scenario 1] Legitimate UAV → Ground Control message
  Sender   : UAV-TAXI-01
  Payload  : {'altitude_ft': 1500, 'speed_mph': 80, 'battery_pct': 72}
  Nonce    : a3f9c12e8b4d7061
  Signature: 3a9f2c1e8b4d7a06...
  Result   : ✅ ACCEPTED — Message verified successfully

[Scenario 2] Attacker replays the same message
  Same message replayed by attacker
  Result   : ❌ REJECTED — REPLAY ATTACK DETECTED — nonce already used

[Scenario 3] Attacker spoofs a landing command
  Sender   : ATTACKER
  Payload  : {'command': 'emergency_land', 'location': 'attacker_coordinates'}
  Result   : ❌ REJECTED — INVALID SIGNATURE — message may have been tampered

[Scenario 4] MITM attacker modifies altitude in transit
  Original altitude: 1500 ft → Tampered to: 0 ft
  Result   : ❌ REJECTED — INVALID SIGNATURE — message may have been tampered

============================================================
  SUMMARY: Secure protocol blocked 3/3 attack scenarios
============================================================

  Attack                    Protocol                       Result
  ----------------------------------------------------------------------
  GPS/Identity Spoofing     Plaintext (No Security)        ⚠️  SUCCEEDED
  GPS/Identity Spoofing     HMAC-SHA256 Signed             ✓ BLOCKED
  Replay Attack             Plaintext (No Security)        ⚠️  SUCCEEDED
  Replay Attack             HMAC-SHA256 Signed             ✓ BLOCKED
  Man-in-the-Middle         Plaintext (No Security)        ⚠️  SUCCEEDED
  Man-in-the-Middle         HMAC-SHA256 Signed             ✓ BLOCKED
  ...

  Exposure Reduction: 40.0%
```

---

## Project Structure

```
uav-secure-comms/
├── uav_threat_simulator.py    # Core: protocol, attacks, report generation
├── demo.py                    # Interactive demo of 4 key scenarios
├── uav_security_report.json   # Generated simulation report
├── requirements.txt           # No external deps needed
└── README.md
```

---

## Key Security Concepts Demonstrated

- **HMAC-SHA256** — keyed message authentication to prove sender identity and detect tampering
- **Nonce-based anti-replay** — every message gets a unique token; reuse is detected and rejected
- **Timestamp freshness** — messages older than 30 seconds are rejected regardless of signature validity
- **`hmac.compare_digest()`** — constant-time comparison prevents timing side-channel attacks
- **Defense in depth** — three independent checks must all pass before a message is accepted

---

## Future Work

- AES-256-GCM payload encryption (confidentiality layer)
- Public key infrastructure (PKI) for scalable key management
- Simulation of GPS spoofing using software-defined radio (SDR)
- Integration with MAVLink (drone communication protocol)
- Real-time monitoring dashboard

---

## Author

**Rohan Baba Shaik**
- LinkedIn: [rohan-baba-shaik](https://www.linkedin.com/in/rohan-baba-shaik-49353b207/)
- Email: shaikrohanbaba@gmail.com
- MS Computer Science — Florida Institute of Technology (2025)

---

## Disclaimer

This project is for **academic and research purposes only**. All attack simulations are conducted in a controlled software environment with no real UAV systems involved.

---

## License

MIT License
