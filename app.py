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
    layout="wide"
)

# ==============================================================================
# CORE CRYPTOGRAPHIC & PIPELINE FUNCTIONS (MODULES 1–5)
# ==============================================================================
GENESIS = "00" * 32
SALT_BYTES = 16
TRUNCATE_K = 5

STEP_LABELS = [
    "1️⃣ Ingestion & All 3 Hashes (SHA-256 / Keccak / BLAKE3)",
    "2️⃣ EVM Smart Contract Anchoring",
    "3️⃣ Attack Simulation & Audit",
    "4️⃣ Dual O(log N) Inclusion Proof",
    "5️⃣ Evaluation & Comparison"
]

def keccak256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()

def blake3_256(data: bytes) -> bytes:
    return blake3(data).digest()

# --- Module 1: Ingestion ---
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
            "Content": f"[EVT-{1000 + i}] {rng.choice(actions)} (node={rng.randint(1, 8)})"
        })
    return pd.DataFrame(rows)

# --- Module 2: Centralized Baseline (SHA-256) ---
def sha256_canonical_payload(fields, csv_cols) -> bytes:
    return json.dumps(dict(zip(csv_cols, fields)), ensure_ascii=False, separators=(",", ":")).encode("utf-8")

def sha256_entry_hash_hex(fields, csv_cols) -> str:
    return hashlib.sha256(sha256_canonical_payload(fields, csv_cols)).hexdigest()

def sha256_chain_next(prev_hex: str, entry_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hex) + bytes.fromhex(entry_hex)).hexdigest()

def sha256_merkle_root(leaves) -> bytes:
    if not leaves:
        return b""
    level = list(leaves)
    while len(level) > 1:
        nxt = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level) - 1, 2)]
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
    return level[0]

def setup_central_baseline(records, csv_cols, sql_cols):
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    col_defs = ", ".join(f"{sc} TEXT" for sc in sql_cols)
    conn.executescript(f"""
        CREATE TABLE logs (idx INTEGER PRIMARY KEY, {col_defs}, entry_hash TEXT, prev_hash TEXT, chain_hash TEXT);
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
    """)
    insert_sql = f"INSERT INTO logs VALUES ({','.join(['?'] * (len(sql_cols) + 4))})"
    prev = GENESIS
    entry_hashes = []
    entry_hex_list = []
    chain_hex_list = []
    for pos, rec in enumerate(records):
        fields = tuple(rec[c] for c in csv_cols)
        e = sha256_entry_hash_hex(fields, csv_cols)
        c = sha256_chain_next(prev, e)
        conn.execute(insert_sql, (pos, *fields, e, prev, c))
        entry_hashes.append(bytes.fromhex(e))
        entry_hex_list.append(e)
        chain_hex_list.append(c)
        prev = c

    root_hex = sha256_merkle_root(entry_hashes).hex()
    meta = {"count": str(len(records)), "head_hash": prev, "merkle_root": root_hex}
    conn.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", list(meta.items()))
    conn.commit()

    anchor = {
        "algorithm": "SHA-256 (Centralized Chain)",
        "count": len(records),
        "head_hash": prev,
        "merkle_root": root_hex,
        "sealed_at_unix": int(time.time())
    }
    return conn, anchor, entry_hex_list, chain_hex_list

def verify_central(conn, anchor, csv_cols, sql_cols, mode="anchored"):
    t0 = time.perf_counter()
    row_sql = f"SELECT idx, {', '.join(sql_cols)}, entry_hash, prev_hash, chain_hash FROM logs ORDER BY idx"
    rows = conn.execute(row_sql).fetchall()
    flagged, reasons = set(), Counter()
    prev, entry_hashes = GENESIS, []
    n_fields = len(csv_cols)

    for pos, r in enumerate(rows):
        idx = r[0]
        fields = r[1:1 + n_fields]
        s_entry, s_prev, s_chain = r[1 + n_fields], r[2 + n_fields], r[3 + n_fields]
        e = sha256_entry_hash_hex(fields, csv_cols)
        c = sha256_chain_next(prev, e)
        if idx != pos:     flagged.add(pos); reasons["index_gap"] += 1
        if s_entry != e:   flagged.add(pos); reasons["entry_hash_mismatch"] += 1
        if s_prev != prev: flagged.add(pos); reasons["prev_link_broken"] += 1
        if s_chain != c:   flagged.add(pos); reasons["chain_hash_mismatch"] += 1
        entry_hashes.append(bytes.fromhex(e))
        prev = c

    count, head, root = len(rows), prev, sha256_merkle_root(entry_hashes).hex()
    tampered = bool(flagged)

    if mode in ("chain_merkle_local", "anchored"):
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        if str(count) != meta.get("count"): tampered = True; reasons["local_count_mismatch"] += 1
        if head != meta.get("head_hash"):   tampered = True; reasons["local_head_mismatch"] += 1
        if root != meta.get("merkle_root"): tampered = True; reasons["local_merkle_root_mismatch"] += 1

    if mode == "anchored":
        if count != anchor["count"]:             tampered = True; reasons["anchor_count_mismatch"] += 1
        if head != anchor["head_hash"]:          tampered = True; reasons["anchor_head_mismatch"] += 1
        if root != anchor["merkle_root"]:        tampered = True; reasons["anchor_merkle_root_mismatch"] += 1

    return {
        "tampered": tampered,
        "reasons": dict(reasons),
        "t_ms": (time.perf_counter() - t0) * 1000
    }

# --- Module 3: Dual-Hash Salted Merkle Tree (Keccak-256 & BLAKE3) ---
def canonical_record_payload(record: dict, csv_cols) -> bytes:
    fields = [str(record[c]) for c in csv_cols] + [str(record["salt_hex"])]
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

def hash_record(record: dict, csv_cols, hash_fn) -> bytes:
    return hash_fn(canonical_record_payload(record, csv_cols))

def build_merkle_tree(leaf_hashes, hash_fn):
    levels = [list(leaf_hashes)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        next_level = []
        for i in range(0, len(current), 2):
            left = current[i]
            right = current[i + 1] if i + 1 < len(current) else current[i]
            next_level.append(hash_fn(left + right))
        levels.append(next_level)
    return levels

def generate_merkle_proof(tree, leaf_index):
    proof = []
    index = leaf_index
    for level in tree[:-1]:
        if index % 2 == 0:
            sibling_index = index + 1 if index + 1 < len(level) else index
            proof.append(("right", level[sibling_index].hex()))
        else:
            sibling_index = index - 1
            proof.append(("left", level[sibling_index].hex()))
        index //= 2
    return proof

def verify_merkle_proof(leaf_hash, proof, trusted_root: bytes, hash_fn) -> bool:
    current = leaf_hash
    for side, sibling_hex in proof:
        sibling = bytes.fromhex(sibling_hex)
        current = hash_fn(sibling + current) if side == "left" else hash_fn(current + sibling)
    return current == trusted_root

# --- Helper: Similarity & Multi-Vector Combination Attack Analyzer for Tab 3 ---
def compute_string_similarity(a: str, b: str) -> float:
    if not a and not b:
        return 100.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio() * 100.0

def is_hex_digest(val: str) -> bool:
    clean = val.strip().removeprefix("0x").removeprefix("0X")
    return bool(re.fullmatch(r"[0-9a-fA-F]{64}", clean))

def get_record_field_value(ing: dict, idx: int, data_type: str) -> str:
    n_records = len(ing["records"])
    if idx < 0 or idx >= n_records:
        return ""
    if data_type == "Plaintext":
        return str(ing["records"][idx][ing["target_col"]])
    elif data_type == "SHA-256 Hash":
        return ing["sha_entry_hexes"][idx]
    elif data_type == "Keccak-256 Hash":
        return ing["k_leaves"][idx].hex()
    else:
        return ing["b_leaves"][idx].hex()

def find_closest_record(query_str: str, ing: dict, mode: str):
    best_idx = 0
    best_score = -1.0
    best_ref = ""
    target_col = ing["target_col"]
    clean_q = query_str.strip().removeprefix("0x").removeprefix("0X")

    for idx, r in enumerate(ing["records"]):
        if mode == "Plaintext":
            ref_val = str(r[target_col])
            score = compute_string_similarity(query_str, ref_val)
        elif mode == "SHA-256 Hash":
            ref_val = ing["sha_entry_hexes"][idx]
            score = compute_string_similarity(clean_q.lower(), ref_val.lower())
        elif mode == "Keccak-256 Hash":
            ref_val = ing["k_leaves"][idx].hex()
            score = compute_string_similarity(clean_q.lower(), ref_val.lower())
        else:
            ref_val = ing["b_leaves"][idx].hex()
            score = compute_string_similarity(clean_q.lower(), ref_val.lower())

        if score > best_score:
            best_score = score
            best_idx = idx
            best_ref = ref_val

    return best_idx, best_score, best_ref

def extract_char_edit_vectors(reference: str, tampered: str) -> list[str]:
    matcher = SequenceMatcher(None, reference, tampered)
    inserted = 0
    deleted = 0
    modified = 0

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "insert":
            inserted += (j2 - j1)
        elif tag == "delete":
            deleted += (i2 - i1)
        elif tag == "replace":
            orig_span = i2 - i1
            new_span = j2 - j1
            overlap = min(orig_span, new_span)
            modified += overlap
            if new_span > orig_span:
                inserted += (new_span - orig_span)
            elif orig_span > new_span:
                deleted += (orig_span - new_span)

    vectors = []
    if modified > 0:
        vectors.append(f"Modification ({modified} char{'s' if modified > 1 else ''})")
    if inserted > 0:
        vectors.append(f"Insertion (+{inserted} char{'s' if inserted > 1 else ''})")
    if deleted > 0:
        vectors.append(f"Deletion (-{deleted} char{'s' if deleted > 1 else ''})")
    return vectors

def classify_attack_comprehensive(
    original_val: str,
    user_payload: str,
    target_idx: int,
    closest_idx: int,
    sim_pct: float,
    closest_ref: str,
    is_hash_mode: bool,
    hash_algo_label: str
):
    if user_payload == original_val:
        return False, False, "Authentic (No Tampering)"

    prefix = "Hash " if is_hash_mode else ""
    algo_tag = f" [{hash_algo_label}]" if is_hash_mode else ""

    if user_payload == "" and len(original_val) > 0:
        return True, False, f"{prefix}Full Deletion Attack{algo_tag} (All {len(original_val)} chars wiped on Record #{target_idx})"

    sim_to_own = compute_string_similarity(user_payload, original_val)
    is_cross_record_reordering = (
        closest_idx != target_idx
        and (sim_pct == 100.0 or (sim_pct >= 75.0 and sim_pct > sim_to_own + 15.0))
    )

    if is_cross_record_reordering:
        if sim_pct == 100.0:
            return (
                True,
                True,
                f"{prefix}Reordering Attack{algo_tag} (Record #{closest_idx} swapped into #{target_idx})"
            )
        vectors = [f"Reordering (from Record #{closest_idx})"] + extract_char_edit_vectors(closest_ref, user_payload)
        return (
            True,
            True,
            f"{prefix}Combination Attack{algo_tag}: {' + '.join(vectors)} on Record #{target_idx}"
        )

    vectors = extract_char_edit_vectors(original_val, user_payload)
    if len(vectors) > 1:
        return (
            True,
            False,
            f"{prefix}Combination Attack{algo_tag}: {' + '.join(vectors)} on Record #{target_idx}"
        )
    elif len(vectors) == 1:
        return (
            True,
            False,
            f"{prefix}{vectors[0]} Attack{algo_tag} on Record #{target_idx}"
        )

    return True, False, f"{prefix}Tampering Attack{algo_tag} on Record #{target_idx}"

def parse_forged_digest_bytes(hex_str: str, fallback_hash_fn) -> bytes:
    clean = hex_str.strip().removeprefix("0x").removeprefix("0X")
    if not clean:
        return b"\x00" * 32
    try:
        raw = bytes.fromhex(clean)
        return raw if len(raw) == 32 else fallback_hash_fn(clean.encode("utf-8"))
    except ValueError:
        return fallback_hash_fn(clean.encode("utf-8"))

# --- Helper: Build Downloadable Export Payloads (JSON & CSV, Combined & Separate) ---
def build_export_bundles(ing: dict):
    records = ing["records"]
    csv_cols = ing["csv_cols"]

    combined_records_json = []
    sha_records_json = []
    keccak_records_json = []
    blake3_records_json = []

    combined_rows_csv = []
    sha_rows_csv = []
    keccak_rows_csv = []
    blake3_rows_csv = []

    sha_meta = ing["central_anchor"]
    k_meta = ing["k_meta"]
    b_meta = ing["b_meta"]

    for idx, r in enumerate(records):
        plaintext_obj = {col: r[col] for col in csv_cols}
        sha_entry = ing["sha_entry_hexes"][idx]
        sha_chain = ing["sha_chain_hexes"][idx]
        k_hex = ing["k_leaves"][idx].hex()
        b_hex = ing["b_leaves"][idx].hex()

        combined_records_json.append({
            "record_index": r["record_index"],
            "original_plaintext": plaintext_obj,
            "salt_hex": r["salt_hex"],
            "hashed_outputs": {
                "sha256_entry_hash": sha_entry,
                "sha256_chain_hash": sha_chain,
                "keccak256_leaf_hash": k_hex,
                "blake3_leaf_hash": b_hex
            }
        })

        sha_records_json.append({
            "record_index": r["record_index"],
            "original_plaintext": plaintext_obj,
            "hashed_output": {
                "sha256_entry_hash": sha_entry,
                "sha256_chain_hash": sha_chain
            }
        })

        keccak_records_json.append({
            "record_index": r["record_index"],
            "original_plaintext": plaintext_obj,
            "salt_hex": r["salt_hex"],
            "hashed_output": {
                "keccak256_leaf_hash": k_hex
            }
        })

        blake3_records_json.append({
            "record_index": r["record_index"],
            "original_plaintext": plaintext_obj,
            "salt_hex": r["salt_hex"],
            "hashed_output": {
                "blake3_leaf_hash": b_hex
            }
        })

        combined_rows_csv.append({
            "record_index": r["record_index"],
            **plaintext_obj,
            "salt_hex": r["salt_hex"],
            "sha256_entry_hash": sha_entry,
            "sha256_chain_hash": sha_chain,
            "keccak256_leaf_hash": k_hex,
            "blake3_leaf_hash": b_hex,
            "meta_batch_count": sha_meta["count"],
            "meta_sha256_head_hash": sha_meta["head_hash"],
            "meta_sha256_merkle_root": sha_meta["merkle_root"],
            "meta_keccak256_merkle_root": k_meta["merkle_root"],
            "meta_blake3_merkle_root": b_meta["merkle_root"],
            "meta_tree_height": k_meta["tree_height"],
            "meta_sealed_at_unix": sha_meta["sealed_at_unix"]
        })

        sha_rows_csv.append({
            "record_index": r["record_index"],
            **plaintext_obj,
            "sha256_entry_hash": sha_entry,
            "sha256_chain_hash": sha_chain,
            "meta_algorithm": sha_meta["algorithm"],
            "meta_batch_count": sha_meta["count"],
            "meta_head_hash": sha_meta["head_hash"],
            "meta_merkle_root": sha_meta["merkle_root"],
            "meta_sealed_at_unix": sha_meta["sealed_at_unix"]
        })

        keccak_rows_csv.append({
            "record_index": r["record_index"],
            **plaintext_obj,
            "salt_hex": r["salt_hex"],
            "keccak256_leaf_hash": k_hex,
            "meta_algorithm": k_meta["algorithm"],
            "meta_batch_count": k_meta["count"],
            "meta_merkle_root": k_meta["merkle_root"],
            "meta_tree_height": k_meta["tree_height"],
            "meta_computed_at_unix": k_meta["computed_at_unix"]
        })

        blake3_rows_csv.append({
            "record_index": r["record_index"],
            **plaintext_obj,
            "salt_hex": r["salt_hex"],
            "blake3_leaf_hash": b_hex,
            "meta_algorithm": b_meta["algorithm"],
            "meta_batch_count": b_meta["count"],
            "meta_merkle_root": b_meta["merkle_root"],
            "meta_tree_height": b_meta["tree_height"],
            "meta_computed_at_unix": b_meta["computed_at_unix"]
        })

    return {
        "JSON": {
            "combined": json.dumps({
                "metadata": {
                    "centralized_sha256": sha_meta,
                    "keccak256": k_meta,
                    "blake3": b_meta
                },
                "records": combined_records_json
            }, indent=2, ensure_ascii=False),
            "sha256": json.dumps({"metadata": sha_meta, "records": sha_records_json}, indent=2, ensure_ascii=False),
            "keccak256": json.dumps({"metadata": k_meta, "records": keccak_records_json}, indent=2, ensure_ascii=False),
            "blake3": json.dumps({"metadata": b_meta, "records": blake3_records_json}, indent=2, ensure_ascii=False),
            "ext": "json",
            "mime": "application/json"
        },
        "CSV": {
            "combined": pd.DataFrame(combined_rows_csv).to_csv(index=False),
            "sha256": pd.DataFrame(sha_rows_csv).to_csv(index=False),
            "keccak256": pd.DataFrame(keccak_rows_csv).to_csv(index=False),
            "blake3": pd.DataFrame(blake3_rows_csv).to_csv(index=False),
            "ext": "csv",
            "mime": "text/csv"
        }
    }

# --- Module 4: Local EVM Smart Contract ---
SOLIDITY_SOURCE = r'''
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract LogRegistry {
    struct LogBatch {
        bytes32 merkleRoot;
        uint256 recordCount;
        uint256 timestamp;
        address submitter;
    }

    address public immutable owner;
    uint256 public totalBatches;
    mapping(uint256 => LogBatch) private batches;
    mapping(uint256 => bool) public batchExists;

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner");
        _;
    }

    constructor() {
        owner = msg.sender;
        totalBatches = 0;
    }

    function anchorRoot(uint256 batchId, bytes32 merkleRoot, uint256 recordCount) external onlyOwner {
        require(batchId > 0, "Invalid batch ID");
        require(!batchExists[batchId], "Batch already exists");
        require(merkleRoot != bytes32(0), "Empty root");
        require(recordCount > 0, "Empty batch");

        batches[batchId] = LogBatch(merkleRoot, recordCount, block.timestamp, msg.sender);
        batchExists[batchId] = true;
        totalBatches += 1;
    }

    function getBatch(uint256 batchId) external view returns (bytes32, uint256, uint256, address) {
        require(batchExists[batchId], "Batch not found");
        LogBatch memory batch = batches[batchId];
        return (batch.merkleRoot, batch.recordCount, batch.timestamp, batch.submitter);
    }
}
'''

@st.cache_resource
def init_evm():
    solc_version = "0.8.20"
    install_solc(solc_version)
    set_solc_version(solc_version)
    compiled = compile_source(SOLIDITY_SOURCE, output_values=["abi", "bin"])
    _, contract_interface = compiled.popitem()

    w3 = Web3(EthereumTesterProvider())
    owner = w3.eth.accounts[0]
    attacker = w3.eth.accounts[1]

    Contract = w3.eth.contract(abi=contract_interface["abi"], bytecode=contract_interface["bin"])
    tx_hash = Contract.constructor().transact({"from": owner})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    contract = w3.eth.contract(address=receipt.contractAddress, abi=contract_interface["abi"])
    return w3, contract, owner, attacker, receipt.gasUsed

def get_next_available_batch_id(contract) -> int:
    candidate = contract.functions.totalBatches().call() + 1
    while contract.functions.batchExists(candidate).call():
        candidate += 1
    return candidate

def format_byte_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes:,} B"
    elif num_bytes < 1024 ** 2:
        return f"{num_bytes / 1024:.2f} KB ({num_bytes:,} B)"
    return f"{num_bytes / (1024 ** 2):.2f} MB ({num_bytes:,} B)"

# --- Step 5 helpers (FYP Section 4.10 & 4.11) ---
STORED_RECORD_FIELDS = {
    "Merkle root hash (bytes32)": 32,
    "Log/batch identifier (uint256)": 32,
    "Record count (uint256)": 32,
    "Timestamp (uint256)": 32,
    "Submitter (address)": 20,
}
VECTORS = ["Edit", "Delete", "Insert", "Multiple / Combination", "Reordering"]
SYSTEMS = [
    ("SHA-256", "baseline_sha256_status", ("Plaintext", "SHA-256 Hash"), "sha_false_positive", "sha_flag", None),
    ("Keccak-256", "blockchain1_keccak256_status", ("Plaintext", "Keccak-256 Hash"), "keccak_false_positive", "k_flag", "k_valid"),
    ("BLAKE3", "blockchain2_blake3_status", ("Plaintext", "BLAKE3 Hash"), "blake3_false_positive", "b_flag", "b_valid"),
]

def vector_of(label: str) -> str:
    if "Combination" in label: return "Multiple / Combination"
    if "Reordering" in label:  return "Reordering"
    if "Insertion" in label:   return "Insert"
    if "Deletion" in label:    return "Delete"
    return "Edit"

def sha_candidate_state(recs, csv_cols):
    prev, leaves = GENESIS, []
    for r in recs:
        e = sha256_entry_hash_hex(tuple(r[c] for c in csv_cols), csv_cols)
        prev = sha256_chain_next(prev, e)
        leaves.append(bytes.fromhex(e))
    return prev, sha256_merkle_root(leaves).hex(), len(recs)

def mutate_records(records, target_col, scenario, rng):
    recs = [dict(r) for r in records]
    n = len(recs)
    if scenario == "Edit":
        i = rng.randrange(n)
        orig = str(recs[i][target_col])
        pos = rng.randrange(len(orig)) if orig else 0
        recs[i][target_col] = (orig[:pos] + chr((ord(orig[pos]) + 1) % 126 or 33) + orig[pos + 1:]) if orig else "1"
    elif scenario == "Delete":
        if n < 2:
            return None
        recs.pop(rng.randrange(n))
    elif scenario == "Insert":
        pos = rng.randrange(n)
        new = dict(recs[pos])
        new[target_col] = f"{recs[pos][target_col]}-{rng.randrange(10**6)}"
        new["salt_hex"] = rng.randbytes(SALT_BYTES).hex()
        recs.insert(pos, new)
    elif scenario == "Reordering":
        if n < 2:
            return None
        i, j = rng.sample(range(n), 2)
        recs[i], recs[j] = recs[j], recs[i]
    elif scenario == "Multiple / Combination":
        for i in rng.sample(range(n), min(3, n)):
            orig = str(recs[i][target_col])
            recs[i][target_col] = f"{orig}#{rng.randrange(1000)}"
    return recs

def run_tamper_suite(ing, contract, sealed, trials, seed=7):
    rng = random.Random(seed)
    records, csv_cols, target_col = ing["records"], ing["csv_cols"], ing["target_col"]
    on_b = contract.functions.getBatch(sealed["blake3"]["batch_id"]).call()
    on_k = contract.functions.getBatch(sealed["keccak"]["batch_id"]).call()
    anchor = ing["central_anchor"]
    rows = []
    for sc in ["Edit", "Delete", "Insert", "Reordering", "Multiple / Combination", "Authentic (Control)"]:
        for _ in range(trials):
            recs = records if sc.startswith("Authentic") else mutate_records(records, target_col, sc, rng)
            if recs is None:
                continue
            b_root = build_merkle_tree([hash_record(r, csv_cols, blake3_256) for r in recs], blake3_256)[-1][0]
            k_root = build_merkle_tree([hash_record(r, csv_cols, keccak256) for r in recs], keccak256)[-1][0]
            head, root, cnt = sha_candidate_state(recs, csv_cols)
            rows.append({
                "scenario": sc,
                "truth": not sc.startswith("Authentic"),
                "b_flag": b_root != bytes(on_b[0]) or len(recs) != on_b[1],
                "k_flag": k_root != bytes(on_k[0]) or len(recs) != on_k[1],
                "sha_flag": head != anchor["head_hash"] or root != anchor["merkle_root"] or cnt != anchor["count"],
            })
    return rows

def cpu_percent_of(fn, reps=3):
    if psutil is None:
        return None
    p = psutil.Process(os.getpid())
    c0 = p.cpu_times()
    t0 = time.perf_counter()
    for _ in range(reps):
        fn()
    wall = time.perf_counter() - t0
    c1 = p.cpu_times()
    return ((c1.user - c0.user) + (c1.system - c0.system)) / max(wall, 1e-9) * 100

def peak_mem_mb(fn):
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak / 1024 ** 2

def run_scaling_benchmark(ing, contract, sealed, repeats=3, points=5):
    recs_all, csv_cols = ing["records"], ing["csv_cols"]
    n = len(recs_all)
    sizes = sorted({max(1, round(n * i / points)) for i in range(1, points + 1)})
    batch_b, batch_k = sealed["blake3"]["batch_id"], sealed["keccak"]["batch_id"]
    out = []
    for m in sizes:
        sub = recs_all[:m]
        raw = ing["df"].iloc[:m].to_csv(index=False).encode("utf-8")

        def b_hash():
            return build_merkle_tree([hash_record(r, csv_cols, blake3_256) for r in sub], blake3_256)[-1][0]

        def k_hash():
            return build_merkle_tree([hash_record(r, csv_cols, keccak256) for r in sub], keccak256)[-1][0]

        def b_verify():
            root = b_hash()
            oc = contract.functions.getBatch(batch_b).call()
            return root == bytes(oc[0])

        def k_verify():
            root = k_hash()
            oc = contract.functions.getBatch(batch_k).call()
            return root == bytes(oc[0])

        def avg_ms(fn):
            ts = []
            for _ in range(repeats):
                t = time.perf_counter()
                fn()
                ts.append((time.perf_counter() - t) * 1000)
            return sum(ts) / len(ts)

        parts = []
        for _ in range(repeats):
            t0 = time.perf_counter(); root = b_hash()
            t1 = time.perf_counter(); oc = contract.functions.getBatch(batch_b).call()
            t2 = time.perf_counter(); _ = root == bytes(oc[0])
            t3 = time.perf_counter()
            parts.append(((t1 - t0) * 1000, (t2 - t1) * 1000, (t3 - t2) * 1000))
        h, q, c = [sum(p[i] for p in parts) / len(parts) for i in range(3)]

        out.append({
            "N": m,
            "raw_bytes": len(raw),
            "b_hash_ms": avg_ms(b_hash),
            "k_hash_ms": avg_ms(k_hash),
            "file_b_ms": avg_ms(lambda: blake3_256(raw)),
            "v_hash_ms": h,
            "v_query_ms": q,
            "v_cmp_ms": c,
            "b_verify_ms": h + q + c,
            "k_verify_ms": avg_ms(k_verify),
            "cpu_hash": cpu_percent_of(b_hash, repeats),
            "cpu_verify": cpu_percent_of(b_verify, repeats),
            "mem_hash_mb": peak_mem_mb(b_hash),
            "mem_verify_mb": peak_mem_mb(b_verify),
        })
    return out

# --- Security comparison helpers (Step 5, section 4.11) ---
def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

HASH_FUNCS = {"SHA-256": sha256_bytes, "Keccak-256": keccak256, "BLAKE3": blake3_256}
ANCHORED = {"Keccak-256": "keccak", "BLAKE3": "blake3"}
CENTRAL = "SHA-256"
IDEAL_AVALANCHE_PCT = 50.0

HASH_PROFILES = {
    "SHA-256": {
        "Construction": "Merkle–Damgård",
        "Length-extension attack": "Vulnerable",
        "Standardization": "NIST FIPS 180-4",
        "Cryptanalysis maturity": "Very long (2001)",
        "Security margin": "Large",
        "Native EVM verification": "Precompile"
    },
    "Keccak-256": {
        "Construction": "Sponge",
        "Length-extension attack": "Immune",
        "Standardization": "Ethereum variant (SHA-3 uses different padding, FIPS 202)",
        "Cryptanalysis maturity": "Long (SHA-3 competition winner)",
        "Security margin": "Very large",
        "Native EVM verification": "Native opcode"
    },
    "BLAKE3": {
        "Construction": "Merkle tree + ChaCha-based compression",
        "Length-extension attack": "Immune",
        "Standardization": "Not NIST-standardized",
        "Cryptanalysis maturity": "Short (2020)",
        "Security margin": "Smaller (fewer rounds, built for speed)",
        "Native EVM verification": "None (off-chain only)"
    },
}

def digest_bits(fn) -> int:
    return len(fn(b"")) * 8

def bit_diff(a: bytes, b: bytes) -> int:
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")

def merkle_root_for(recs, csv_cols, fn) -> bytes:
    return build_merkle_tree([hash_record(r, csv_cols, fn) for r in recs], fn)[-1][0]

def fetch_onchain(contract, sealed):
    out = {}
    for name, key in ANCHORED.items():
        if key in sealed:
            oc = contract.functions.getBatch(sealed[key]["batch_id"]).call()
            out[name] = (bytes(oc[0]), oc[1])
    return out

def detect_against_chain(recs, csv_cols, onchain):
    return {
        name: merkle_root_for(recs, csv_cols, HASH_FUNCS[name]) != root or len(recs) != cnt
        for name, (root, cnt) in onchain.items()
    }

def run_avalanche_test(ing, trials, seed=11):
    """Flip one random input bit; record % of output bits that change."""
    rng = random.Random(seed)
    payloads = [canonical_record_payload(r, ing["csv_cols"]) for r in ing["records"]]
    bits = {nm: digest_bits(fn) for nm, fn in HASH_FUNCS.items()}
    out = {nm: [] for nm in HASH_FUNCS}
    for _ in range(trials):
        raw = bytearray(rng.choice(payloads))
        if not raw:
            continue
        byte_idx = rng.randrange(len(raw))
        bit_mask = 1 << rng.randrange(8)
        flipped = bytearray(raw)
        flipped[byte_idx] ^= bit_mask
        for nm, fn in HASH_FUNCS.items():
            d1 = fn(bytes(raw))
            d2 = fn(bytes(flipped))
            out[nm].append(bit_diff(d1, d2) / bits[nm] * 100.0)
    return out

# --- 4.10.6 Blockchain Immutability Automated Tests (Data-Driven) ---
def _build_realistic_forged_root(ing: dict, hash_fn) -> bytes:
    """Derive a realistic forged Merkle root by mutating the current dataset's first record."""
    records = ing["records"]
    csv_cols = ing["csv_cols"]
    target_col = ing["target_col"]
    forged_recs = [dict(r) for r in records]
    orig_val = str(forged_recs[0][target_col])
    if orig_val:
        flipped = chr((ord(orig_val[0]) + 1) % 126 or 33) + orig_val[1:]
    else:
        flipped = "1"
    forged_recs[0][target_col] = flipped
    return merkle_root_for(forged_recs, csv_cols, hash_fn)

def run_immutability_tests(contract, owner, attacker, sealed, ing):
    """
    Dynamically tests on-chain immutability guarantees using current dataset & anchored batches:
    1. Access control (onlyOwner rejects non-owner writes)
    2. Write-once protection (batchExists rejects duplicate batch IDs)
    3. State immutability (no update/delete mutators in ABI; stored on-chain tuples unchanged)
    """
    results = []
    n_records = len(ing["records"])

    before_snapshots = {
        algo_name: contract.functions.getBatch(sealed[key]["batch_id"]).call()
        for algo_name, key in ANCHORED.items()
        if key in sealed
    }

    first_algo = next(iter(ANCHORED.keys()))
    forged_root = _build_realistic_forged_root(ing, HASH_FUNCS[first_algo])

    # Test 1: Non-owner write rejected
    fresh_id = get_next_available_batch_id(contract)
    t1_pass = False
    t1_detail = ""
    try:
        contract.functions.anchorRoot(fresh_id, forged_root, n_records).transact({"from": attacker})
        t1_detail = f"Non-owner ({attacker[:10]}...) unexpectedly anchored Batch #{fresh_id}"
    except Exception as exc:
        err = str(exc)
        t1_pass = "Only owner" in err or "revert" in err.lower()
        t1_detail = f"Rejected tx from {attacker[:10]}... ({err.splitlines()[0][:70]})"

    results.append({
        "Security Property": "Access Control (onlyOwner)",
        "Test Scenario": f"Non-owner ({attacker[:8]}...) calls anchorRoot() for Batch #{fresh_id} ({n_records} records)",
        "Observed Result": t1_detail,
        "Status": "PASS" if t1_pass else "FAIL"
    })

    # Test 2: Duplicate batch ID rejected (write-once)
    dup_failures = []
    dup_checked = []
    for algo_name, key in ANCHORED.items():
        if key not in sealed:
            continue
        bid = sealed[key]["batch_id"]
        cand_forged = _build_realistic_forged_root(ing, HASH_FUNCS[algo_name])
        try:
            contract.functions.anchorRoot(bid, cand_forged, n_records).transact({"from": owner})
            dup_failures.append(f"{algo_name} Batch #{bid} was overwritten")
        except Exception as exc:
            err = str(exc)
            if "Batch already exists" in err or "revert" in err.lower():
                dup_checked.append(f"{algo_name} Batch #{bid}")
            else:
                dup_failures.append(f"{algo_name} Batch #{bid}: {err.splitlines()[0][:50]}")

    t2_pass = len(dup_checked) > 0 and len(dup_failures) == 0
    t2_detail = (
        f"Overwrite blocked on {', '.join(dup_checked)}"
        if t2_pass else "; ".join(dup_failures)
    )

    results.append({
        "Security Property": "Write-Once Enforcement (batchExists)",
        "Test Scenario": f"Owner ({owner[:8]}...) re-submits existing batch IDs with forged root",
        "Observed Result": t2_detail,
        "Status": "PASS" if t2_pass else "FAIL"
    })

    # Test 3: Append-only state immutability (ABI check + byte-level tuple comparison)
    mutator_fns = [
        fn["name"] for fn in contract.abi
        if fn.get("type") == "function"
        and fn.get("stateMutability") not in ("view", "pure")
        and fn["name"] != "anchorRoot"
    ]
    after_snapshots = {
        algo_name: contract.functions.getBatch(sealed[key]["batch_id"]).call()
        for algo_name, key in ANCHORED.items()
        if key in sealed
    }
    state_intact = (before_snapshots == after_snapshots)
    t3_pass = (len(mutator_fns) == 0) and state_intact
    t3_detail = (
        f"0 mutator methods in ABI; {len(after_snapshots)} anchored batch tuples byte-identical"
        if t3_pass else f"Mutators={mutator_fns}, state_intact={state_intact}"
    )

    results.append({
        "Security Property": "Append-Only State Immutability",
        "Test Scenario": "Contract ABI mutator audit & post-attack on-chain tuple comparison",
        "Observed Result": t3_detail,
        "Status": "PASS" if t3_pass else "FAIL"
    })

    return results

# --- 4.10.7 Forensic Evidence Reliability Evaluation (Data-Driven) ---
def run_forensic_reliability_eval(ing, contract, sealed, trials=None, seed=21):
    """
    Quantifies 4 forensic evidence reliability metrics dynamically from the current dataset:
    1. Tampering localization accuracy (per-record O(log N) Merkle inclusion proof pinpoint rate)
    2. Independent DB-free verification rate (verified solely via on-chain root + proof)
    3. Temporal & submitter attribution completeness (block.timestamp + msg.sender on-chain)
    4. Exportable chain-of-custody package readiness
    """
    rng = random.Random(seed)
    records = ing["records"]
    csv_cols = ing["csv_cols"]
    target_col = ing["target_col"]
    n = len(records)

    if trials is None:
        total_trials = min(n, max(1, math.ceil(n * 0.2)))
    else:
        total_trials = min(n, max(1, int(trials)))

    onchain_data = {}
    trees = {}
    for algo_name, key in ANCHORED.items():
        if key not in sealed:
            continue
        fn = HASH_FUNCS[algo_name]
        bid = sealed[key]["batch_id"]
        oc_root, oc_cnt, oc_ts, oc_submitter = contract.functions.getBatch(bid).call()
        leaves = [hash_record(r, csv_cols, fn) for r in records]
        trees[algo_name] = build_merkle_tree(leaves, fn)
        onchain_data[algo_name] = {
            "batch_id": bid,
            "root_bytes": bytes(oc_root),
            "root_hex": bytes(oc_root).hex(),
            "count": oc_cnt,
            "timestamp": oc_ts,
            "timestamp_iso": datetime.fromtimestamp(oc_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "submitter": oc_submitter,
            "gas_used": sealed[key].get("gas_used"),
        }

    # Metric 1: Per-record tampering localization accuracy
    sample_indices = rng.sample(range(n), total_trials) if n > 0 else []
    exact_pinpoints = 0

    for tampered_idx in sample_indices:
        mutated_records = [dict(r) for r in records]
        orig_text = str(mutated_records[tampered_idx][target_col])
        if orig_text:
            pos = rng.randrange(len(orig_text))
            mutated_char = chr((ord(orig_text[pos]) + 1) % 126 or 33)
            mutated_records[tampered_idx][target_col] = orig_text[:pos] + mutated_char + orig_text[pos + 1:]
        else:
            mutated_records[tampered_idx][target_col] = "1"

        all_algos_exact = True
        for algo_name, info in onchain_data.items():
            fn = HASH_FUNCS[algo_name]
            tree = trees[algo_name]
            flagged = []
            for idx in range(n):
                proof = generate_merkle_proof(tree, idx)
                cand_leaf = hash_record(mutated_records[idx], csv_cols, fn)
                if not verify_merkle_proof(cand_leaf, proof, info["root_bytes"], fn):
                    flagged.append(idx)
            if flagged != [tampered_idx]:
                all_algos_exact = False
                break

        if all_algos_exact:
            exact_pinpoints += 1

    localization_acc = (exact_pinpoints / total_trials * 100.0) if total_trials > 0 else 0.0

    # Metric 2: Independent DB-free verification rate
    standalone_verified = 0
    for idx in range(n):
        all_ok = True
        for algo_name, info in onchain_data.items():
            fn = HASH_FUNCS[algo_name]
            proof = generate_merkle_proof(trees[algo_name], idx)
            leaf = hash_record(records[idx], csv_cols, fn)
            if not verify_merkle_proof(leaf, proof, info["root_bytes"], fn):
                all_ok = False
                break
        if all_ok:
            standalone_verified += 1
    standalone_rate = (standalone_verified / n * 100.0) if n > 0 else 0.0

    # Metric 3: On-chain temporal & submitter attribution completeness
    valid_anchors = sum(
        1 for info in onchain_data.values()
        if info["timestamp"] > 0
        and Web3.is_address(info["submitter"])
        and info["submitter"] != "0x0000000000000000000000000000000000000000"
    )
    attribution_score = (valid_anchors / len(onchain_data) * 100.0) if onchain_data else 0.0

    sample_tree = next(iter(trees.values()), [])
    proof_depth = len(generate_merkle_proof(sample_tree, 0)) if n > 0 and sample_tree else 0

    return {
        "localization_acc": localization_acc,
        "exact_pinpoints": exact_pinpoints,
        "total_trials": total_trials,
        "standalone_rate": standalone_rate,
        "standalone_verified": standalone_verified,
        "total_records": n,
        "attribution_score": attribution_score,
        "proof_depth": proof_depth,
        "onchain_data": onchain_data,
    }

def build_forensic_evidence_report(ing, immutability_rows, forensic_metrics, attack_history):
    """Packages dataset metadata, on-chain anchors, immutability checks, and audit logs into JSON."""
    clean_anchors = {
        algo: {k: v for k, v in info.items() if k != "root_bytes"}
        for algo, info in forensic_metrics["onchain_data"].items()
    }
    report = {
        "report_type": "Forensic Log Integrity & Blockchain Verification Report",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "dataset_summary": {
            "total_records": len(ing["records"]),
            "target_column": ing["target_col"],
            "columns": ing["csv_cols"],
        },
        "onchain_anchors": clean_anchors,
        "blockchain_immutability_verification": immutability_rows,
        "forensic_reliability_metrics": {
            "tampering_localization_accuracy_pct": forensic_metrics["localization_acc"],
            "exact_pinpoints": f"{forensic_metrics['exact_pinpoints']}/{forensic_metrics['total_trials']}",
            "independent_db_free_verification_pct": forensic_metrics["standalone_rate"],
            "standalone_verified_records": f"{forensic_metrics['standalone_verified']}/{forensic_metrics['total_records']}",
            "temporal_and_submitter_attribution_pct": forensic_metrics["attribution_score"],
            "merkle_proof_steps_log2_n": forensic_metrics["proof_depth"],
        },
        "audit_and_attack_history": attack_history,
    }
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)

# ==============================================================================
# STREAMLIT APPLICATION UI
# ==============================================================================
st.title("🛡️ Blockchain Log Integrity Verification System")
st.caption("Comparative Integrity Pipeline: Centralized SHA-256 Chain vs. EVM-Anchored Salted Merkle Trees (Keccak-256 & BLAKE3)")

w3, contract, owner, attacker, deploy_gas = init_evm()

with st.sidebar:
    st.header("⚙️ Environment & Contract")
    st.code(f"Contract: {contract.address}\nOwner:    {owner}\nAttacker: {attacker}\nDeploy Gas: {deploy_gas:,}", language="text")
    if "ing" in st.session_state:
        st.success(f"Dataset loaded: {len(st.session_state['ing']['records'])} records")
    if "sealed" in st.session_state:
        st.success(f"On-chain batches: {len(st.session_state['sealed'])} anchored")
    if "attack_history" in st.session_state:
        st.info(f"Audit events logged: {len(st.session_state['attack_history'])}")

tabs = st.tabs(STEP_LABELS)

# ==============================================================================
# STEP 1: INGESTION & HASHING
# ==============================================================================
with tabs[0]:
    st.subheader("Step 1: Log Ingestion & Multi-Algorithm Cryptographic Hashing")
    src_mode = st.radio(
        "Select Log Source",
        ["Generate Sample Security Logs", "Upload CSV File"],
        horizontal=True
    )

    raw_df = None
    if src_mode == "Upload CSV File":
        uploaded = st.file_uploader("Upload CSV log dataset", type=["csv"])
        if uploaded is not None:
            raw_df = pd.read_csv(uploaded)
    else:
        sample_n = st.slider("Number of sample log records", min_value=8, max_value=200, value=25, step=1)
        raw_df = generate_sample_logs(sample_n)

    if raw_df is not None and not raw_df.empty:
        seed_val = st.number_input("Deterministic Salt RNG Seed", min_value=1, max_value=99999, value=42)
        if st.button("🚀 Ingest & Compute All 3 Cryptographic Structures", type="primary"):
            t0 = time.perf_counter()
            df_clean, records, csv_cols, sql_cols, target_col = ingest_dataframe(raw_df, seed=int(seed_val))
            t_ingest = (time.perf_counter() - t0) * 1000

            t_sha0 = time.perf_counter()
            conn, central_anchor, sha_entry_hexes, sha_chain_hexes = setup_central_baseline(records, csv_cols, sql_cols)
            t_sha = (time.perf_counter() - t_sha0) * 1000

            t_k0 = time.perf_counter()
            k_leaves = [hash_record(r, csv_cols, keccak256) for r in records]
            k_tree = build_merkle_tree(k_leaves, keccak256)
            t_k = (time.perf_counter() - t_k0) * 1000

            t_b0 = time.perf_counter()
            b_leaves = [hash_record(r, csv_cols, blake3_256) for r in records]
            b_tree = build_merkle_tree(b_leaves, blake3_256)
            t_b = (time.perf_counter() - t_b0) * 1000

            now_unix = int(time.time())
            ing_bundle = {
                "df": df_clean,
                "records": records,
                "csv_cols": csv_cols,
                "sql_cols": sql_cols,
                "target_col": target_col,
                "conn": conn,
                "central_anchor": central_anchor,
                "sha_entry_hexes": sha_entry_hexes,
                "sha_chain_hexes": sha_chain_hexes,
                "k_leaves": k_leaves,
                "k_tree": k_tree,
                "k_meta": {
                    "algorithm": "Keccak-256 Salted Merkle Tree",
                    "count": len(records),
                    "merkle_root": k_tree[-1][0].hex(),
                    "tree_height": len(k_tree),
                    "computed_at_unix": now_unix,
                },
                "b_leaves": b_leaves,
                "b_tree": b_tree,
                "b_meta": {
                    "algorithm": "BLAKE3 Salted Merkle Tree",
                    "count": len(records),
                    "merkle_root": b_tree[-1][0].hex(),
                    "tree_height": len(b_tree),
                    "computed_at_unix": now_unix,
                },
                "timings_ms": {
                    "ingest": t_ingest,
                    "sha256": t_sha,
                    "keccak256": t_k,
                    "blake3": t_b,
                }
            }
            st.session_state["ing"] = ing_bundle
            st.session_state.pop("sealed", None)
            st.session_state["attack_history"] = []
            st.success(f"Ingested {len(records)} records (Target column: `{target_col}`). Proceed to Step 2 to anchor roots on-chain.")

    if "ing" in st.session_state:
        ing = st.session_state["ing"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Records", len(ing["records"]))
        c2.metric("SHA-256 Chain Time", f"{ing['timings_ms']['sha256']:.2f} ms")
        c3.metric("Keccak-256 Tree Time", f"{ing['timings_ms']['keccak256']:.2f} ms")
        c4.metric("BLAKE3 Tree Time", f"{ing['timings_ms']['blake3']:.2f} ms")

        st.markdown("**Computed Roots & Chain Heads**")
        roots_df = pd.DataFrame([
            {"System": "Centralized SHA-256", "Root / Head Digest": ing["central_anchor"]["merkle_root"], "Leaves / Depth": f"{len(ing['records'])} records"},
            {"System": "Keccak-256 Merkle", "Root / Head Digest": ing["k_meta"]["merkle_root"], "Leaves / Depth": f"Height {ing['k_meta']['tree_height']}"},
            {"System": "BLAKE3 Merkle", "Root / Head Digest": ing["b_meta"]["merkle_root"], "Leaves / Depth": f"Height {ing['b_meta']['tree_height']}"},
        ])
        st.dataframe(roots_df, use_container_width=True, hide_index=True)

        with st.expander("Preview Ingested Records & Export Digests"):
            st.dataframe(ing["df"].head(20), use_container_width=True)
            bundles = build_export_bundles(ing)
            st.download_button(
                "📥 Download Combined Hashed Dataset (JSON)",
                data=bundles["JSON"]["combined"],
                file_name="hashed_logs_combined.json",
                mime="application/json"
            )

# ==============================================================================
# STEP 2: EVM SMART CONTRACT ANCHORING
# ==============================================================================
with tabs[1]:
    st.subheader("Step 2: Anchor Merkle Roots to Ethereum Smart Contract (`LogRegistry`)")
    if "ing" not in st.session_state:
        st.warning("Complete Step 1 first to ingest logs and compute Merkle roots.")
    else:
        ing = st.session_state["ing"]
        if st.button("⛓️ Anchor Keccak-256 & BLAKE3 Merkle Roots On-Chain", type="primary"):
            sealed = {}
            n_recs = len(ing["records"])
            tree_map = {"keccak": ("Keccak-256", ing["k_tree"][-1][0]), "blake3": ("BLAKE3", ing["b_tree"][-1][0])}

            for key, (label, root_bytes) in tree_map.items():
                batch_id = get_next_available_batch_id(contract)
                t0 = time.perf_counter()
                tx_hash = contract.functions.anchorRoot(batch_id, root_bytes, n_recs).transact({"from": owner})
                receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
                anchor_ms = (time.perf_counter() - t0) * 1000
                oc_root, oc_cnt, oc_ts, oc_sub = contract.functions.getBatch(batch_id).call()
                sealed[key] = {
                    "algorithm": label,
                    "batch_id": batch_id,
                    "merkle_root": bytes(oc_root).hex(),
                    "record_count": oc_cnt,
                    "timestamp": oc_ts,
                    "submitter": oc_sub,
                    "tx_hash": tx_hash.hex(),
                    "gas_used": receipt.gasUsed,
                    "anchor_ms": anchor_ms,
                }
            st.session_state["sealed"] = sealed
            st.success("Both Merkle roots anchored to `LogRegistry` with immutable timestamp and submitter binding.")

        if "sealed" in st.session_state:
            sealed = st.session_state["sealed"]
            cols = st.columns(len(sealed))
            for col, (key, info) in zip(cols, sealed.items()):
                col.metric(
                    f"{info['algorithm']} (Batch #{info['batch_id']})",
                    f"{info['gas_used']:,} gas",
                    f"{info['anchor_ms']:.2f} ms"
                )
            st.dataframe(pd.DataFrame(list(sealed.values())), use_container_width=True, hide_index=True)

# ==============================================================================
# STEP 3: ATTACK SIMULATION & AUDIT
# ==============================================================================
with tabs[2]:
    st.subheader("Step 3: Multi-Vector Tampering Simulation & Detection Audit")
    if "ing" not in st.session_state or "sealed" not in st.session_state:
        st.warning("Complete Steps 1 and 2 first.")
    else:
        ing = st.session_state["ing"]
        sealed = st.session_state["sealed"]
        n_recs = len(ing["records"])
        target_col = ing["target_col"]

        col_a, col_b = st.columns(2)
        with col_a:
            target_idx = st.number_input("Target Record Index", min_value=0, max_value=n_recs - 1, value=0, step=1)
        with col_b:
            attack_mode = st.selectbox(
                "Target Layer",
                ["Plaintext", "SHA-256 Hash", "Keccak-256 Hash", "BLAKE3 Hash"]
            )

        orig_val = get_record_field_value(ing, int(target_idx), attack_mode)
        st.text_input("Original Authentic Value", value=orig_val, disabled=True)
        forged_payload = st.text_area("Simulated Payload (edit, delete, insert, or paste another record)", value=orig_val)

        if st.button("🧪 Execute Verification Audit", type="primary"):
            closest_idx, sim_pct, closest_ref = find_closest_record(forged_payload, ing, attack_mode)
            is_hash_mode = attack_mode != "Plaintext"
            is_tampered, is_reordered, attack_label = classify_attack_comprehensive(
                orig_val, forged_payload, int(target_idx), closest_idx, sim_pct, closest_ref, is_hash_mode, attack_mode
            )

            # Evaluate against Centralized SHA-256
            test_conn = sqlite3.connect(":memory:")
            ing["conn"].backup(test_conn)
            if attack_mode == "Plaintext":
                col_pos = ing["csv_cols"].index(target_col)
                sql_col = ing["sql_cols"][col_pos]
                test_conn.execute(f"UPDATE logs SET {sql_col} = ? WHERE idx = ?", (forged_payload, int(target_idx)))
            elif attack_mode == "SHA-256 Hash":
                test_conn.execute("UPDATE logs SET entry_hash = ? WHERE idx = ?", (forged_payload, int(target_idx)))
            sha_res = verify_central(test_conn, ing["central_anchor"], ing["csv_cols"], ing["sql_cols"], mode="anchored")
            test_conn.close()

            # Evaluate against On-Chain Keccak-256 & BLAKE3
            k_cand_leaves = list(ing["k_leaves"])
            b_cand_leaves = list(ing["b_leaves"])
            if attack_mode == "Plaintext":
                mut_rec = dict(ing["records"][int(target_idx)])
                mut_rec[target_col] = forged_payload
                k_cand_leaves[int(target_idx)] = hash_record(mut_rec, ing["csv_cols"], keccak256)
                b_cand_leaves[int(target_idx)] = hash_record(mut_rec, ing["csv_cols"], blake3_256)
            elif attack_mode == "Keccak-256 Hash":
                k_cand_leaves[int(target_idx)] = parse_forged_digest_bytes(forged_payload, keccak256)
            elif attack_mode == "BLAKE3 Hash":
                b_cand_leaves[int(target_idx)] = parse_forged_digest_bytes(forged_payload, blake3_256)

            k_root_cand = build_merkle_tree(k_cand_leaves, keccak256)[-1][0]
            b_root_cand = build_merkle_tree(b_cand_leaves, blake3_256)[-1][0]
            oc_k_root = bytes(contract.functions.getBatch(sealed["keccak"]["batch_id"]).call()[0])
            oc_b_root = bytes(contract.functions.getBatch(sealed["blake3"]["batch_id"]).call()[0])

            k_tampered = (k_root_cand != oc_k_root)
            b_tampered = (b_root_cand != oc_b_root)

            event = {
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "target_index": int(target_idx),
                "mode": attack_mode,
                "ground_truth_tampered": is_tampered,
                "attack_classification": attack_label,
                "vector": vector_of(attack_label) if is_tampered else "Authentic",
                "baseline_sha256_status": "TAMPERED" if sha_res["tampered"] else "VALID",
                "blockchain1_keccak256_status": "TAMPERED" if k_tampered else "VALID",
                "blockchain2_blake3_status": "TAMPERED" if b_tampered else "VALID",
                "sha_false_positive": (not is_tampered) and sha_res["tampered"],
                "keccak_false_positive": (not is_tampered) and k_tampered,
                "blake3_false_positive": (not is_tampered) and b_tampered,
            }
            st.session_state.setdefault("attack_history", []).append(event)

            if is_tampered:
                st.error(f"🚨 {attack_label}")
            else:
                st.success("✅ Authentic Payload — All Integrity Checks Passed")

            r1, r2, r3 = st.columns(3)
            r1.metric("Centralized SHA-256", event["baseline_sha256_status"])
            r2.metric("On-Chain Keccak-256", event["blockchain1_keccak256_status"])
            r3.metric("On-Chain BLAKE3", event["blockchain2_blake3_status"])

        if st.session_state.get("attack_history"):
            st.markdown("**Audit Trail History**")
            st.dataframe(pd.DataFrame(st.session_state["attack_history"]), use_container_width=True, hide_index=True)

# ==============================================================================
# STEP 4: DUAL O(log N) INCLUSION PROOF
# ==============================================================================
with tabs[3]:
    st.subheader("Step 4: Independent O(log N) Merkle Inclusion Proof Verification")
    if "ing" not in st.session_state or "sealed" not in st.session_state:
        st.warning("Complete Steps 1 and 2 first.")
    else:
        ing = st.session_state["ing"]
        sealed = st.session_state["sealed"]
        n_recs = len(ing["records"])
        proof_idx = st.number_input("Select Record Index to Prove", min_value=0, max_value=n_recs - 1, value=0, step=1)
        tamper_test = st.checkbox("Simulate single-character tampering on this record during proof check", value=False)

        rec = dict(ing["records"][int(proof_idx)])
        if tamper_test:
            orig_s = str(rec[ing["target_col"]])
            rec[ing["target_col"]] = (chr((ord(orig_s[0]) + 1) % 126 or 33) + orig_s[1:]) if orig_s else "1"

        k_proof = generate_merkle_proof(ing["k_tree"], int(proof_idx))
        b_proof = generate_merkle_proof(ing["b_tree"], int(proof_idx))

        oc_k_root = bytes(contract.functions.getBatch(sealed["keccak"]["batch_id"]).call()[0])
        oc_b_root = bytes(contract.functions.getBatch(sealed["blake3"]["batch_id"]).call()[0])

        k_ok = verify_merkle_proof(hash_record(rec, ing["csv_cols"], keccak256), k_proof, oc_k_root, keccak256)
        b_ok = verify_merkle_proof(hash_record(rec, ing["csv_cols"], blake3_256), b_proof, oc_b_root, blake3_256)

        p1, p2, p3 = st.columns(3)
        p1.metric("Proof Path Length", f"{len(b_proof)} hashes", f"N = {n_recs} records (O(log N))")
        p2.metric("Keccak-256 On-Chain Proof", "VERIFIED" if k_ok else "FAILED (TAMPERED)")
        p3.metric("BLAKE3 On-Chain Proof", "VERIFIED" if b_ok else "FAILED (TAMPERED)")

        with st.expander("View Cryptographic Proof Sibling Path (BLAKE3 & Keccak-256)"):
            st.json({
                "record_index": int(proof_idx),
                "record_payload": rec,
                "blake3_onchain_root": oc_b_root.hex(),
                "blake3_proof": [{"direction": d, "sibling_hash": h} for d, h in b_proof],
                "keccak256_onchain_root": oc_k_root.hex(),
                "keccak256_proof": [{"direction": d, "sibling_hash": h} for d, h in k_proof],
            })

# ==============================================================================
# STEP 5: EVALUATION & COMPARISON (SECTIONS 4.10.1–4.10.7 & 4.11)
# ==============================================================================
with tabs[4]:
    st.subheader("Step 5: Comprehensive System Evaluation & Security Comparison")
    if "ing" not in st.session_state or "sealed" not in st.session_state:
        st.warning("Complete Steps 1 and 2 first to run automated evaluation suites.")
    else:
        ing = st.session_state["ing"]
        sealed = st.session_state["sealed"]
        n_recs = len(ing["records"])

        # --- 4.10.1 & 4.10.2: Detection Accuracy ---
        st.markdown("### 4.10.1 & 4.10.2 Tampering Detection Accuracy (TP / TN / FP / FN)")
        suite_trials = st.slider("Automated trials per attack vector", min_value=2, max_value=30, value=5, key="suite_trials")
        suite_rows = run_tamper_suite(ing, contract, sealed, trials=suite_trials)
        suite_df = pd.DataFrame(suite_rows)

        acc_summary = []
        for sys_name, _, _, _, flag_col, _ in SYSTEMS:
            tp = int(((suite_df["truth"]) & (suite_df[flag_col])).sum())
            tn = int(((~suite_df["truth"]) & (~suite_df[flag_col])).sum())
            fp = int(((~suite_df["truth"]) & (suite_df[flag_col])).sum())
            fn = int(((suite_df["truth"]) & (~suite_df[flag_col])).sum())
            total = tp + tn + fp + fn
            acc = (tp + tn) / total * 100.0 if total else 0.0
            tpr = tp / (tp + fn) * 100.0 if (tp + fn) else 0.0
            fpr = fp / (fp + tn) * 100.0 if (fp + tn) else 0.0
            acc_summary.append({
                "System": sys_name,
                "TP": tp, "TN": tn, "FP": fp, "FN": fn,
                "Detection Rate (TPR %)": f"{tpr:.1f}%",
                "False Positive Rate (%)": f"{fpr:.1f}%",
                "Overall Accuracy (%)": f"{acc:.1f}%",
            })
        st.dataframe(pd.DataFrame(acc_summary), use_container_width=True, hide_index=True)

        # Per-vector detection breakdown
        vec_rows = []
        for sc in [s for s in suite_df["scenario"].unique() if not s.startswith("Authentic")]:
            sub = suite_df[suite_df["scenario"] == sc]
            vec_rows.append({
                "Attack Vector": sc,
                "Trials": len(sub),
                "SHA-256 Detected": f"{sub['sha_flag'].mean() * 100:.1f}%",
                "Keccak-256 Detected": f"{sub['k_flag'].mean() * 100:.1f}%",
                "BLAKE3 Detected": f"{sub['b_flag'].mean() * 100:.1f}%",
            })
        st.dataframe(pd.DataFrame(vec_rows), use_container_width=True, hide_index=True)

        # --- 4.10.3 to 4.10.5: Processing Overhead & Gas ---
        st.divider()
        st.markdown("### 4.10.3 – 4.10.5 Processing Overhead, Resource Footprint & Gas Cost")
        bench_rows = run_scaling_benchmark(ing, contract, sealed, repeats=3, points=min(5, n_recs))
        bench_df = pd.DataFrame(bench_rows)
        latest = bench_rows[-1]

        o1, o2, o3, o4 = st.columns(4)
        o1.metric("BLAKE3 Tree Hash (Full N)", f"{latest['b_hash_ms']:.2f} ms", f"CPU: {latest['cpu_hash']:.1f}%" if latest["cpu_hash"] is not None else None)
        o2.metric("Keccak-256 Tree Hash (Full N)", f"{latest['k_hash_ms']:.2f} ms")
        o3.metric("End-to-End Verify (BLAKE3)", f"{latest['b_verify_ms']:.2f} ms", f"Mem: {latest['mem_verify_mb']:.2f} MB")
        o4.metric("On-Chain Tuple Size", f"{sum(STORED_RECORD_FIELDS.values())} Bytes", f"Constant O(1) per batch")

        st.dataframe(
            bench_df[["N", "b_hash_ms", "k_hash_ms", "b_verify_ms", "k_verify_ms", "mem_hash_mb", "mem_verify_mb"]].round(3),
            use_container_width=True,
            hide_index=True
        )

        gas_parts = [
            f"{info['algorithm']} (Batch #{info['batch_id']}): `{info['gas_used']:,}` gas"
            for info in sealed.values()
            if info.get("gas_used") is not None
        ]
        if gas_parts:
            st.caption(f"⛽ **Smart Contract Anchoring Gas Overhead:** {' | '.join(gas_parts)}")

        # --- 4.10.6: Blockchain Immutability Verification ---
        st.divider()
        st.markdown("### 4.10.6 Blockchain Immutability Verification (Automated On-Chain Tests)")
        imm_results = run_immutability_tests(contract, owner, attacker, sealed, ing)
        c1, c2, c3 = st.columns(3)
        for col, row in zip((c1, c2, c3), imm_results):
            col.metric(
                label=row["Security Property"],
                value=row["Status"],
                delta="Enforced on-chain" if row["Status"] == "PASS" else "Check failed"
            )
        st.dataframe(pd.DataFrame(imm_results), use_container_width=True, hide_index=True)

        # --- 4.10.7: Forensic Evidence Reliability ---
        st.divider()
        st.markdown("### 4.10.7 Forensic Evidence Reliability Metrics")
        default_loc_trials = min(n_recs, max(1, math.ceil(n_recs * 0.2)))
        loc_trials = st.slider(
            "Tampering localization audit trials (records sampled from current dataset)",
            min_value=1,
            max_value=max(1, n_recs),
            value=default_loc_trials,
            key="forensic_loc_trials"
        ) if n_recs > 1 else 1

        forensic = run_forensic_reliability_eval(ing, contract, sealed, trials=loc_trials)
        attack_history = st.session_state.get("attack_history", [])

        f1, f2, f3, f4 = st.columns(4)
        f1.metric(
            "Tampering Localization",
            f"{forensic['localization_acc']:.1f}%",
            f"{forensic['exact_pinpoints']}/{forensic['total_trials']} exact pinpoints"
        )
        f2.metric(
            "Independent Verification",
            f"{forensic['standalone_rate']:.1f}%",
            f"{forensic['standalone_verified']}/{forensic['total_records']} DB-free proofs"
        )
        f3.metric(
            "Temporal & Submitter Proof",
            f"{forensic['attribution_score']:.0f}%",
            f"O(log N) depth: {forensic['proof_depth']}"
        )
        f4.metric(
            "Logged Audit Events",
            f"{len(attack_history)}",
            "Ready for export"
        )

        anchor_lines = [
            f"{algo_name} (Batch #{info['batch_id']}): {info['timestamp_iso']} by {info['submitter'][:10]}...{info['submitter'][-6:]}"
            for algo_name, info in forensic["onchain_data"].items()
        ]

        evidence_table = pd.DataFrame([
            {
                "Forensic Dimension": "Tampering Localization Accuracy",
                "Measured Value": f"{forensic['localization_acc']:.1f}% ({forensic['exact_pinpoints']}/{forensic['total_trials']} sampled records)",
                "Verification Basis": f"Per-record {forensic['proof_depth']}-step Merkle proof checked against on-chain root"
            },
            {
                "Forensic Dimension": "Independent Verification (No DB)",
                "Measured Value": f"{forensic['standalone_rate']:.1f}% ({forensic['standalone_verified']}/{forensic['total_records']} records)",
                "Verification Basis": "Verified solely from record payload + salt + proof + contract getBatch()"
            },
            {
                "Forensic Dimension": "Temporal & Submitter Evidence",
                "Measured Value": " | ".join(anchor_lines),
                "Verification Basis": "On-chain block.timestamp & msg.sender bound to batchId"
            },
            {
                "Forensic Dimension": "Exportable Evidence Package",
                "Measured Value": f"{len(attack_history)} audit events + {len(forensic['onchain_data'])} on-chain roots",
                "Verification Basis": "Machine-readable JSON bundle with proofs, timestamps, and test logs"
            }
        ])
        st.dataframe(evidence_table, use_
