import streamlit as st
import pandas as pd
import json, time, random, sqlite3, hashlib, re, math, os, tracemalloc
from datetime import datetime, timezone
from difflib import SequenceMatcher
from collections import Counter
from Crypto.Hash import keccak
from blake3 import blake3
from solcx import install_solc, set_solc_version, compile_source
from web3 import Web3, EthereumTesterProvider

try:
    import psutil
except ImportError:
    psutil = None

# ==============================================================================
# PAGE CONFIGURATION
# ==============================================================================
st.set_page_config(
    page_title="Blockchain Log Integrity Verification System",
    page_icon="🛡️",
    layout="wide",
)

# ==============================================================================
# CONSTANTS & REGISTRIES
# ==============================================================================
GENESIS = "00" * 32
SALT_BYTES = 16

STEP_LABELS = [
    "1️⃣ Ingestion & All 3 Hashes (SHA-256 / Keccak / BLAKE3)",
    "2️⃣ EVM Smart Contract Anchoring",
    "3️⃣ Attack Simulation & Audit",
    "4️⃣ Dual O(log N) Inclusion Proof",
    "5️⃣ Evaluation & Comparison",
]

def keccak256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()

def blake3_256(data: bytes) -> bytes:
    return blake3(data).digest()

def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

HASH_FUNCS = {"SHA-256": sha256_bytes, "Keccak-256": keccak256, "BLAKE3": blake3_256}
ANCHORED = {"Keccak-256": "keccak", "BLAKE3": "blake3"}
IDEAL_AVALANCHE_PCT = 50.0

HASH_PROFILES = {
    "SHA-256": {
        "Construction": "Merkle-Damgard",
        "Length-extension attack": "Vulnerable",
        "Standardization": "NIST FIPS 180-4",
        "Cryptanalysis maturity": "Very long (2001)",
        "Security margin": "Large",
        "Native EVM verification": "Precompile",
    },
    "Keccak-256": {
        "Construction": "Sponge",
        "Length-extension attack": "Immune",
        "Standardization": "Ethereum variant (FIPS 202)",
        "Cryptanalysis maturity": "Long (SHA-3 winner)",
        "Security margin": "Very large",
        "Native EVM verification": "Native opcode",
    },
    "BLAKE3": {
        "Construction": "Merkle tree + ChaCha compression",
        "Length-extension attack": "Immune",
        "Standardization": "Not NIST-standardized",
        "Cryptanalysis maturity": "Short (2020)",
        "Security margin": "Smaller (built for speed)",
        "Native EVM verification": "None (off-chain only)",
    },
}

STORED_RECORD_FIELDS = {
    "Merkle root hash (bytes32)": 32,
    "Log/batch identifier (uint256)": 32,
    "Record count (uint256)": 32,
    "Timestamp (uint256)": 32,
    "Submitter (address)": 20,
}

# ==============================================================================
# MODULE 1: LOG INGESTION
# ==============================================================================
def detect_target_column(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    for preferred in ("Content", "content", "Message", "message", "Msg", "msg", "Log", "log"):
        if preferred in cols:
            return preferred
    lower_map = {c.lower(): c for c in cols}
    for preferred in ("content", "message", "msg", "log", "description", "details"):
        if preferred in lower_map:
            return lower_map[preferred]
    return max(cols, key=lambda c: df[c].astype(str).str.len().mean())

def ingest_dataframe(df: pd.DataFrame, seed: int = 42):
    df = df.astype(str).fillna("")
    csv_cols = list(df.columns)
    sql_cols = [f"c{i}" for i in range(len(csv_cols))]
    target_col = detect_target_column(df)
    rng = random.Random(seed)
    records = []
    for idx, row in df.iterrows():
        rec = {col: row[col] for col in csv_cols}
        rec["record_index"] = int(idx)
        rec["salt_hex"] = rng.randbytes(SALT_BYTES).hex()
        records.append(rec)
    return df, records, csv_cols, sql_cols, target_col

def generate_sample_logs(num_rows: int = 25, seed: int = 42) -> pd.DataFrame:
    rng = random.Random(seed)
    levels = ["INFO", "WARN", "ERROR", "AUDIT"]
    services = ["auth-service", "payment-gateway", "api-edge", "kernel-audit", "db-replica"]
    actions = [
        "User login verified via MFA token",
        "Transaction batch settled with clearing node",
        "Privilege escalation attempt blocked by policy",
        "Configuration checksum validated on startup",
        "Session token rotated for service account",
        "Firewall rule table reloaded without error",
    ]
    base_ts = int(datetime(2026, 1, 15, 8, 0, 0, tzinfo=timezone.utc).timestamp())
    rows = []
    for i in range(num_rows):
        ts_str = datetime.fromtimestamp(base_ts + i * 17, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        rows.append({
            "Timestamp": ts_str,
            "Level": rng.choice(levels),
            "Service": rng.choice(services),
            "Content": f"[EVT-{1000 + i}] {rng.choice(actions)} (node={rng.randint(1, 8)})",
        })
    return pd.DataFrame(rows)

# ==============================================================================
# MODULE 2: CENTRALIZED BASELINE (SHA-256 HASH CHAIN + LOCAL MERKLE)
# ==============================================================================
def sha256_canonical_payload(fields, csv_cols) -> bytes:
    return json.dumps(dict(zip(csv_cols, fields)), ensure_ascii=False, separators=(",", ":")).encode("utf-8")

def sha256_entry_hash_hex(fields, csv_cols) -> str:
    return hashlib.sha256(sha256_canonical_payload(fields, csv_cols)).hexdigest()

def sha256_chain_next(prev_hex: str, entry_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hex) + bytes.fromhex(entry_hex)).hexdigest()

def sha256_merkle_root(leaves) -> bytes:
    if not leaves:
        return b""
