#!/usr/bin/env python3
"""
Event log simulator.

Generates a raw stream of auth/API log events -- mostly normal traffic, with
some anomalous patterns mixed in at random (brute-force login spikes, and
single users authenticating from many different IPs in a short window, i.e.
bot / credential-stuffing style behavior).

Each simulated user is assigned one or two persistent "home" public IP(s) at
startup, and normal logins mostly come from those IPs -- like real users
logging in from the same device/network most of the time. Admin panel
traffic (/api/admin) comes from the internal VPN range instead, simulating
staff on the corporate network. Anomalies deliberately use IPs that are NOT
a user's home IP, since that's the actual signal a detector should learn to
pick up on.

IMPORTANT: events carry no ground-truth label. Every event has the exact same
shape (timestamp, user_id, ip, endpoint, status), whether it's normal or part
of an injected anomaly. Telling normal from suspicious apart is the detector's
job downstream -- this generator only controls how often anomalies happen and
what raw shape they take.

Requires: pip install kafka-python

Usage:
    # Just print to console (no Kafka)
    python event_simulator.py --config config.json --duration 30

    # Print AND stream to Kafka
    python event_simulator.py --config config.json --duration 60 \
        --kafka-servers localhost:9092 --topic security-events

    # Print, stream to Kafka, and also save a copy to disk
    python event_simulator.py --config config.json --duration 60 \
        --kafka-servers localhost:9092 --topic security-events --out events.jsonl
"""

import argparse
import ipaddress
import json
import random
import sys
import time
from datetime import datetime, timezone


def load_config(path):
    with open(path, "r") as f:
        return json.load(f)


def random_ip_from_cidr(cidr):
    network = ipaddress.ip_network(cidr, strict=False)
    hosts = list(network.hosts())
    return str(random.choice(hosts))


def random_public_ip():
    """A plausible-looking external IP, for events that should look like they
    come from outside the internal network (e.g. different 'locations')."""
    while True:
        ip = ipaddress.IPv4Address(random.randint(0, 2**32 - 1))
        if ip.is_global:
            return str(ip)


def make_users(count):
    return [f"user{i}" for i in range(1, count + 1)]


def build_user_profiles(users):
    """Assign each user 1-2 persistent 'home' public IPs, generated once up
    front and reused for the whole run. Real users log in from the same
    handful of IPs most of the time -- this gives the detector an actual
    per-user baseline to compare against, instead of every event being drawn
    from one flat random pool."""
    profiles = {}
    for user_id in users:
        num_home_ips = 1 if random.random() < 0.85 else 2
        profiles[user_id] = [random_public_ip() for _ in range(num_home_ips)]
    return profiles


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def make_event(user_id, ip, endpoint, status):
    return {
        "timestamp": now_iso(),
        "user_id": user_id,
        "ip": ip,
        "endpoint": endpoint,
        "status": status,
    }


ENDPOINT_STATUSES = {
    "/login": ["LOGIN_SUCCESS", "LOGIN_FAILED", "LOGIN_FAILED", "PASSWORD_RESET"],
    "/logout": ["LOGOUT"],
    "/api/users": ["API_REQUEST"],
    "/api/bookings": ["API_REQUEST"],
    "/api/admin": ["API_REQUEST"],
}


def gen_normal_event(cfg, users, profiles):
    endpoint = random.choice(cfg["endpoints"])
    possible_statuses = ENDPOINT_STATUSES.get(endpoint, cfg["events"])
    status = random.choice(possible_statuses)
    user_id = random.choice(users)

    if endpoint == "/api/admin":
        # Staff traffic to the admin panel comes over the internal VPN range.
        ip = random_ip_from_cidr(cfg["ip"]["private_network"])
    else:
        # Regular users log in from their own home IP(s) most of the time,
        # occasionally from something new (new device, coffee shop wifi, etc).
        ip = random.choice(profiles[user_id]) if random.random() < 0.95 else random_public_ip()

    return make_event(user_id, ip, endpoint, status)


def gen_brute_force_events(cfg, users, profiles):
    """A burst of failed logins against one account from one source IP that
    is NOT that account's home IP, occasionally ending in a success."""
    bf_cfg = cfg["attacks"]["brute_force"]
    attempts = random.randint(bf_cfg["min_attempts"], bf_cfg["max_attempts"])
    target_user = random.choice(users)
    source_ip = _foreign_ip(profiles[target_user])

    events = [make_event(target_user, source_ip, "/login", "LOGIN_FAILED")
              for _ in range(attempts)]

    if random.random() < 0.3:
        events.append(make_event(target_user, source_ip, "/login", "LOGIN_SUCCESS"))

    return events


def gen_impossible_travel_events(cfg, users, profiles):
    """One account authenticating from several distinct IPs, none of them
    its usual home IP(s), in a short span -- typical of credential stuffing
    / bots testing stolen credentials, or session hijacking."""
    it_cfg = cfg["attacks"]["impossible_travel"]
    hops = random.randint(it_cfg["min_locations"], it_cfg["max_locations"])
    target_user = random.choice(users)
    home_ips = profiles[target_user]

    events = []
    for _ in range(hops):
        ip = _foreign_ip(home_ips)
        status = random.choices(["LOGIN_SUCCESS", "LOGIN_FAILED"], weights=[0.4, 0.6])[0]
        events.append(make_event(target_user, ip, "/login", status))

    return events


def _foreign_ip(home_ips, max_tries=10):
    """A public IP guaranteed to be different from the given home IP(s)."""
    for _ in range(max_tries):
        ip = random_public_ip()
        if ip not in home_ips:
            return ip
    return ip  # extremely unlikely fallback


def pick_event_batch(cfg, users, profiles):
    """Decide whether this tick is normal traffic or one of the anomaly
    patterns, based on configured percentages. No label is attached to the
    output either way."""
    attack_pct = cfg["simulation"]["attack_traffic_percentage"] / 100.0

    if random.random() < attack_pct:
        attacks_cfg = cfg["attacks"]
        candidates = []
        if attacks_cfg.get("brute_force", {}).get("enabled"):
            candidates.append(gen_brute_force_events)
        if attacks_cfg.get("impossible_travel", {}).get("enabled"):
            candidates.append(gen_impossible_travel_events)

        if candidates:
            generator = random.choice(candidates)
            return generator(cfg, users, profiles)

    return [gen_normal_event(cfg, users, profiles)]


def make_kafka_producer(bootstrap_servers):
    """Create a Kafka producer, or exit with a clear error if Kafka isn't reachable."""
    try:
        from kafka import KafkaProducer
    except ImportError:
        print("kafka-python is not installed. Run: pip install kafka-python", file=sys.stderr)
        sys.exit(1)

    try:
        producer = KafkaProducer(
            bootstrap_servers=bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            key_serializer=lambda k: k.encode("utf-8") if k else None,
            linger_ms=10,  # small batching window for throughput, still near-real-time
        )
        return producer
    except Exception as e:
        print(f"Could not connect to Kafka at {bootstrap_servers}: {e}\n"
              f"Is the kafka container running and reachable?", file=sys.stderr)
        sys.exit(1)


def emit(event, out_file=None, producer=None, topic=None):
    """Print an event immediately, optionally write it to a file, and/or send to Kafka."""
    line = json.dumps(event)
    print(line, flush=True)

    if out_file is not None:
        out_file.write(line + "\n")
        out_file.flush()

    if producer is not None:
        # Key by user_id: all events for the same account land on the same
        # partition, which preserves per-account ordering -- useful for a
        # detector doing per-user windowed aggregation.
        producer.send(topic, key=event.get("user_id"), value=event)


def run_simulation(cfg, duration_seconds, out_path=None, producer=None, topic=None):
    users = make_users(cfg["users"]["count"])
    profiles = build_user_profiles(users)
    eps = cfg["simulation"]["events_per_second"]
    delay = 1.0 / eps  # spacing between individual events, so they trickle in

    end_time = time.time() + duration_seconds
    total_events = 0
    out_file = open(out_path, "w") if out_path else None

    try:
        while time.time() < end_time:
            events = pick_event_batch(cfg, users, profiles)

            for event in events:
                emit(event, out_file, producer, topic)
                total_events += 1
                time.sleep(delay)
    finally:
        if out_file is not None:
            out_file.close()
        if producer is not None:
            producer.flush()
            producer.close()

    return total_events


def main():
    parser = argparse.ArgumentParser(description="Stream simulated auth/API log events.")
    parser.add_argument("--config", default="config.json", help="Path to config.json")
    parser.add_argument("--duration", type=int, default=300, help="Duration in seconds")
    parser.add_argument("--out", default=None, help="Optional: also write events to this JSONL file")
    parser.add_argument("--kafka-servers", default="localhost:9092  ",
                         help="Kafka bootstrap servers, e.g. localhost:9092. "
                              "If omitted, events are not sent to Kafka.")
    parser.add_argument("--topic", default="Security_logs", help="Kafka topic to publish to")
    args = parser.parse_args()

    cfg = load_config(args.config)

    producer = None
    if args.kafka_servers:
        producer = make_kafka_producer(args.kafka_servers)
        print(f"--- Connected to Kafka at {args.kafka_servers}, topic '{args.topic}' ---")

    total = run_simulation(cfg, args.duration, args.out, producer, args.topic)
    print(f"--- Generated {total} events over {args.duration}s ---")


if __name__ == "__main__":
    main()




"""python event_simulator.py --config config.json --duration 30 --out events.jsonl"""