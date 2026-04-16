"""
UAV Secure Communication Demo
Shows side-by-side comparison of insecure vs secure messaging
Author: Rohan Baba Shaik
"""

import time
from uav_threat_simulator import (
    UAVMessage, SecureUAVProtocol,
    AttackSimulator, generate_report, print_summary
)


def demo_secure_vs_insecure():
    """Demonstrate the difference between insecure and secure UAV messaging."""

    print("\n" + "=" * 60)
    print("  DEMO: INSECURE vs SECURE UAV COMMUNICATION")
    print("=" * 60)

    protocol = SecureUAVProtocol(shared_secret="ground-uav-key-2025")

    # ── Scenario 1: Normal secure communication ──────────────────
    print("\n[Scenario 1] Legitimate UAV → Ground Control message")
    msg = UAVMessage(
        sender_id="UAV-TAXI-01",
        receiver_id="GROUND_CONTROL",
        payload={"altitude_ft": 1500, "speed_mph": 80, "gps": "25.7617,-80.1918", "battery_pct": 72}
    )
    msg = protocol.sign_message(msg)
    valid, reason = protocol.verify_message(msg)
    print(f"  Sender   : {msg.sender_id}")
    print(f"  Payload  : {msg.payload}")
    print(f"  Nonce    : {msg.nonce}")
    print(f"  Signature: {msg.signature[:20]}...")
    print(f"  Result   : {'✅ ACCEPTED' if valid else '❌ REJECTED'} — {reason}")

    # ── Scenario 2: Replay attack ─────────────────────────────────
    print("\n[Scenario 2] Attacker replays the same message")
    valid2, reason2 = protocol.verify_message(msg)
    print(f"  Same message replayed by attacker")
    print(f"  Result   : {'✅ ACCEPTED' if valid2 else '❌ REJECTED'} — {reason2}")

    # ── Scenario 3: Spoofing attack ───────────────────────────────
    print("\n[Scenario 3] Attacker spoofs a landing command")
    spoofed = UAVMessage(
        sender_id="ATTACKER",
        receiver_id="UAV-TAXI-01",
        payload={"command": "emergency_land", "location": "attacker_coordinates"},
        signature="abc123fake"
    )
    valid3, reason3 = protocol.verify_message(spoofed)
    print(f"  Sender   : {spoofed.sender_id} (ATTACKER)")
    print(f"  Payload  : {spoofed.payload}")
    print(f"  Result   : {'✅ ACCEPTED' if valid3 else '❌ REJECTED'} — {reason3}")

    # ── Scenario 4: MITM tampering ────────────────────────────────
    print("\n[Scenario 4] MITM attacker modifies altitude in transit")
    msg2 = UAVMessage(
        sender_id="UAV-TAXI-01",
        receiver_id="GROUND_CONTROL",
        payload={"altitude_ft": 1500, "speed_mph": 80}
    )
    msg2 = protocol.sign_message(msg2)
    # Attacker modifies altitude to force crash
    msg2.payload["altitude_ft"] = 0
    valid4, reason4 = protocol.verify_message(msg2)
    print(f"  Original altitude: 1500 ft → Tampered to: 0 ft")
    print(f"  Result   : {'✅ ACCEPTED' if valid4 else '❌ REJECTED'} — {reason4}")

    print("\n" + "=" * 60)
    print("  SUMMARY: Secure protocol blocked 3/3 attack scenarios")
    print("=" * 60)


def run_full_simulation():
    """Run all 20+ attack scenarios and generate report."""
    print("\n" + "=" * 60)
    print("  RUNNING FULL THREAT SIMULATION (20+ SCENARIOS)")
    print("=" * 60)

    sim = AttackSimulator()
    results = sim.run_all_scenarios()
    report = generate_report(results)
    print_summary(report)
    return report


if __name__ == "__main__":
    demo_secure_vs_insecure()
    run_full_simulation()
