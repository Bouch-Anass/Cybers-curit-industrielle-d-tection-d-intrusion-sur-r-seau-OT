"""Offline flow records for a fictional filling line. This module uses no network."""
from datetime import datetime, timedelta, timezone

import numpy as np


DEMO_SEED = 7183
HOLDOUT_SEED = 19067
DEVELOPMENT_SEED = 21817
ROBUST_HOLDOUT_SEED = 69031
ASSET_CRITICALITY = {"PLC-01": 3, "PLC-02": 3, "SIS-01": 4}
CONDUITS = {
    ("SCADA-01", "PLC-01"): {"read", "write"},
    ("SCADA-01", "PLC-02"): {"read", "write"},
    ("IHM-01", "PLC-01"): {"read", "write"},
    ("IHM-01", "PLC-02"): {"read", "write"},
    ("SCADA-01", "SIS-01"): {"read"},
}


def conduit_violation(context):
    allowed = CONDUITS.get((context["source_asset"], context["destination_asset"]), set())
    return context["operation"] not in allowed


def simulate(seed, sessions, *, profile="transfer"):
    """Generate repeatable, labeled records with independently observed context."""
    rng = np.random.default_rng(seed)
    for session in range(sessions):
        site = f"cellule-{seed}-{session + 1:02}"
        start = datetime(2026, 11, 1, tzinfo=timezone.utc) + timedelta(hours=session)
        observed = []
        for i in range(140):
            if i < 100:
                scenario = "normal"
            elif i < 110:
                scenario = "S1"
            elif i < 120:
                scenario = "S2"
            elif i < 130:
                scenario = "S3"
            else:
                scenario = "S7"
            source, destination = list(CONDUITS)[int(rng.integers(len(CONDUITS)))]
            operation = "read" if destination == "SIS-01" or rng.random() < 0.85 else "write"
            packets = int(rng.integers(4, 21))
            replies = max(1, packets + int(rng.integers(-2, 3)))
            duration = float(rng.uniform(0.03, 2.0))
            state = "SF"
            request_size, reply_size = int(rng.integers(55, 95)), int(rng.integers(60, 170))
            if profile == "development":
                packets = int(rng.integers(3, 36))
                replies = max(1, packets + int(rng.integers(-2, 5)))
                duration *= 1.4
            elif profile == "holdout":
                # Different polling cadence, variable aggregation and occasional incomplete observations.
                packets = int(rng.integers(2, 46))
                replies = max(1, packets + int(rng.integers(-6, 9)))
                duration *= 1.7
                if i % 91 == 0:
                    state, packets, replies = "S0", 1, 0
            if scenario == "S1":
                source, state, packets, replies = "DIAG-01", "S0", 1, 0
            elif scenario == "S2":
                destination = "PLC-02"
                packets, replies, duration = int(rng.integers(220, 440)), int(rng.integers(0, 40)), float(rng.uniform(0.5, 3.0))
                if profile == "development":
                    packets = int(rng.integers(130, 360))
                elif profile == "holdout":
                    packets = int(rng.integers(90, 300))
            elif scenario == "S3":
                source, destination, operation = "DIAG-01", "PLC-01", "read"
            elif scenario == "S7":
                source, destination, operation = "SCADA-01", "SIS-01", "write"
            flow = {
                "duration": duration, "src_bytes": packets * request_size, "dst_bytes": replies * reply_size,
                "missed_bytes": 0, "src_pkts": packets, "src_ip_bytes": packets * (request_size + 40),
                "dst_pkts": replies, "dst_ip_bytes": replies * (reply_size + 40), "dst_port": 502,
                "proto": "tcp", "service": "-", "conn_state": state,
            }
            context = {"site": site, "source_asset": source, "destination_asset": destination, "operation": operation}
            observed.append((scenario, flow, context))
        for index, row in enumerate(rng.permutation(len(observed))):
            scenario, flow, context = observed[row]
            timestamp = start + timedelta(seconds=index * 2)
            yield {"observed_at": timestamp.isoformat(), "flow": flow, "context": context,
                   "label": int(scenario != "normal"), "scenario": scenario}
