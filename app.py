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
    else:  # BLAKE3 Hash
        return ing["b_leaves"][idx].hex()

def find_closest_record(query_str: str, ing: dict, mode: str):
    """Find the most similar record in the ingested dataset by plaintext or hash."""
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
        else:  # BLAKE3 Hash
            ref_val = ing["b_leaves"][idx].hex()
            score = compute_string_similarity(clean_q.lower(), ref_val.lower())

        if score > best_score:
            best_score = score
            best_idx = idx
            best_ref = ref_val

    return best_idx, best_score, best_ref

def extract_char_edit_vectors(reference: str, tampered: str) -> list[str]:
    """
    Decompose exact character-level differences into primitive vectors:
    - Modification (in-place character replacement)
    - Insertion (+N characters added)
    - Deletion (-M characters removed)
    """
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
    """
    Automatically detect single or multi-vector combination attacks:
    - Pure Insertion / Deletion / Modification / Reordering
    - Combination of Modification + Deletion, Modification + Insertion, Insertion + Deletion,
      Modification + Insertion + Deletion
    - Reordering + Modification / Insertion / Deletion
    """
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
    """Convert a tampered hex digest string into 32 bytes for Merkle leaf replacement."""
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

# --- Step 5 helpers (FYP Section 4.10) ---
STORED_RECORD_FIELDS = {
    "BLAKE3 hash (bytes32)": 32,
    "Log/batch identifier (uint256)": 32,
    "Record count (uint256)": 32,
    "Timestamp (uint256)": 32,
    "Submitter (address)": 20,
}
VECTORS = ["Edit", "Delete", "Insert", "Multiple / Combination", "Reordering"]
SYSTEMS = [  # name, history status key, history modes, control FP key, suite flag key, t4 valid key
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
        i = rng.randrange(n); recs[i][target_col] += " x"
    elif scenario == "Delete":
        if n < 2: return None
        recs.pop(rng.randrange(n))
    elif scenario == "Insert":
        pos = rng.randrange(n); new = dict(recs[pos])
        new[target_col] = f"injected-{rng.randrange(10**6)}"
        new["salt_hex"] = rng.randbytes(SALT_BYTES).hex()
        recs.insert(pos, new)
    elif scenario == "Multiple / Combination":
        for i in rng.sample(range(n), min(3, n)):
            recs[i][target_col] += f" m{rng.randrange(100)}"
    return recs

def run_tamper_suite(ing, contract, sealed, trials, seed=7):
    rng = random.Random(seed)
    records, csv_cols, target_col = ing["records"], ing["csv_cols"], ing["target_col"]
    on_b = contract.functions.getBatch(sealed["blake3"]["batch_id"]).call()
    on_k = contract.functions.getBatch(sealed["keccak"]["batch_id"]).call()
    anchor = ing["central_anchor"]
    rows = []
    for sc in ["Edit", "Delete", "Insert", "Multiple / Combination", "Authentic (Control)"]:
        for _ in range(trials):
            recs = records if sc.startswith("Authentic") else mutate_records(records, target_col, sc, rng)
            if recs is None: continue
            b_root = build_merkle_tree([hash_record(r, csv_cols, blake3_256) for r in recs], blake3_256)[-1][0]
            k_root = build_merkle_tree([hash_record(r, csv_cols, keccak256) for r in recs], keccak256)[-1][0]
            head, root, cnt = sha_candidate_state(recs, csv_cols)
            rows.append({
                "scenario": sc, "truth": not sc.startswith("Authentic"),
                "b_flag": b_root != bytes(on_b[0]) or len(recs) != on_b[1],
                "k_flag": k_root != bytes(on_k[0]) or len(recs) != on_k[1],
                "sha_flag": head != anchor["head_hash"] or root != anchor["merkle_root"] or cnt != anchor["count"],
            })
    return rows

def cpu_percent_of(fn, reps=3):
    if psutil is None: return None
    p = psutil.Process(os.getpid()); c0 = p.cpu_times(); t0 = time.perf_counter()
    for _ in range(reps): fn()
    wall = time.perf_counter() - t0; c1 = p.cpu_times()
    return ((c1.user - c0.user) + (c1.system - c0.system)) / max(wall, 1e-9) * 100

def peak_mem_mb(fn):
    tracemalloc.start(); fn()
    _, peak = tracemalloc.get_traced_memory(); tracemalloc.stop()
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

        def b_hash(): return build_merkle_tree([hash_record(r, csv_cols, blake3_256) for r in sub], blake3_256)[-1][0]
        def k_hash(): return build_merkle_tree([hash_record(r, csv_cols, keccak256) for r in sub], keccak256)[-1][0]
        def b_verify():
            root = b_hash(); oc = contract.functions.getBatch(batch_b).call(); return root == bytes(oc[0])
        def k_verify():
            root = k_hash(); oc = contract.functions.getBatch(batch_k).call(); return root == bytes(oc[0])

        def avg_ms(fn):
            ts = []
            for _ in range(repeats):
                t = time.perf_counter(); fn(); ts.append((time.perf_counter() - t) * 1000)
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
            "N": m, "raw_bytes": len(raw),
            "b_hash_ms": avg_ms(b_hash), "k_hash_ms": avg_ms(k_hash),
            "file_b_ms": avg_ms(lambda: blake3_256(raw)),
            "v_hash_ms": h, "v_query_ms": q, "v_cmp_ms": c, "b_verify_ms": h + q + c,
            "k_verify_ms": avg_ms(k_verify),
            "cpu_hash": cpu_percent_of(b_hash, repeats), "cpu_verify": cpu_percent_of(b_verify, repeats),
            "mem_hash_mb": peak_mem_mb(b_hash), "mem_verify_mb": peak_mem_mb(b_verify),
        })
    return out

# --- Security comparison helpers (Step 5, section 4.11) ---
def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

# Registries: add an entry here and every security test, table and chart picks it up automatically.
HASH_FUNCS = {"SHA-256": sha256_bytes, "Keccak-256": keccak256, "BLAKE3": blake3_256}
ANCHORED = {"Keccak-256": "keccak", "BLAKE3": "blake3"}   # hash name -> key inside st.session_state["sealed"]
CENTRAL = "SHA-256"                                        # centralized baseline system
IDEAL_AVALANCHE_PCT = 50.0                                 # mathematical ideal, not a tuned value

# Literature-based properties (cannot be measured by code). Editable in the UI.
HASH_PROFILES = {
    "SHA-256": {"Construction": "Merkle–Damgård", "Length-extension attack": "Vulnerable",
                "Standardization": "NIST FIPS 180-4", "Cryptanalysis maturity": "Very long (2001)",
                "Security margin": "Large", "Native EVM verification": "Precompile"},
    "Keccak-256": {"Construction": "Sponge", "Length-extension attack": "Immune",
                   "Standardization": "Ethereum variant (SHA-3 uses different padding, FIPS 202)",
                   "Cryptanalysis maturity": "Long (SHA-3 competition winner)",
                   "Security margin": "Very large", "Native EVM verification": "Native opcode"},
    "BLAKE3": {"Construction": "Merkle tree + ChaCha-based compression", "Length-extension attack": "Immune",
               "Standardization": "Not NIST-standardized", "Cryptanalysis maturity": "Short (2020)",
               "Security margin": "Smaller (fewer rounds, built for speed)", "Native EVM verification": "None (off-chain only)"},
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
        oc = contract.functions.getBatch(sealed[key]["batch_id"]).call()
        out[name] = (bytes(oc[0]), oc[1])
    return out

def detect_against_chain(recs, csv_cols, onchain):
    return {name: merkle_root_for(recs, csv_cols, HASH_FUNCS[name]) != root or len(recs) != cnt
            for name, (root, cnt) in onchain.items()}

def run_avalanche_test(ing, trials, seed=11):
    """Flip one random input bit; record % of output bits that change."""
    rng = random.Random(seed)
    payloads = [canonical_record_payload(r, ing["csv_cols"]) for r in ing["records"]]
    bits = {nm: digest_bits(fn) for nm, fn in HASH_FUNCS.items()}
    out = {nm: [] for nm in HASH_FUNCS}
    for _ in range(trials):
        p = bytearray(rng.choice(payloads))
        bit = rng.randrange(len(p) * 8)
        q = bytearray(p)
        q[bit // 8] ^= 1 << (bit % 8)
        for nm, fn in HASH_FUNCS.items():
            out[nm].append(bit_diff(fn(bytes(p)), fn(bytes(q))) / bits[nm] * 100)
    return out

def measure_hash_speed(ing, reps=3):
    payloads = [canonical_record_payload(r, ing["csv_cols"]) for r in ing["records"]]
    total_bytes = sum(len(p) for p in payloads)
    out = {}
    for nm, fn in HASH_FUNCS.items():
        best = float("inf")
        for _ in range(reps):
            t = time.perf_counter()
            for p in payloads:
                fn(p)
            best = min(best, time.perf_counter() - t)
        out[nm] = {"us_per_hash": best / len(payloads) * 1e6,
                   "mb_per_s": total_bytes / 1024 ** 2 / max(best, 1e-9)}
    return out

def run_insider_attack(ing, contract, sealed, trials, seed=21):
    """Insider edits a record AND recomputes every centralized hash, chain, Merkle root and stored anchor."""
    rng = random.Random(seed)
    records, csv_cols, sql_cols, target_col = ing["records"], ing["csv_cols"], ing["sql_cols"], ing["target_col"]
    onchain = fetch_onchain(contract, sealed)
    rows = []
    for _ in range(trials):
        recs = mutate_records(records, target_col, "Edit", rng)
        conn, forged_anchor, _, _ = setup_central_baseline(recs, csv_cols, sql_cols)
        res = verify_central(conn, forged_anchor, csv_cols, sql_cols, mode="anchored")
        conn.close()
        rows.append({CENTRAL: res["tampered"], **detect_against_chain(recs, csv_cols, onchain)})
    return rows

# Edge-case registry: add a function here and it appears in the UI. Return None if not applicable.
def _edge_whitespace(recs, col, rng):
    recs[rng.randrange(len(recs))][col] += " "; return recs

def _edge_newline(recs, col, rng):
    recs[rng.randrange(len(recs))][col] += "\n"; return recs

def _edge_unicode(recs, col, rng):
    i = rng.randrange(len(recs)); txt = recs[i][col]
    recs[i][col] = txt.replace("a", "\u0430", 1) if "a" in txt else txt + "\u200b"; return recs

def _edge_swap(recs, col, rng):
    if len(recs) < 2: return None
    i, j = rng.sample(range(len(recs)), 2); recs[i], recs[j] = recs[j], recs[i]; return recs

def _edge_truncate(recs, col, rng):
    return recs[:-1] if len(recs) >= 2 else None

EDGE_SCENARIOS = {
    "Whitespace added": _edge_whitespace,
    "Trailing newline": _edge_newline,
    "Unicode lookalike": _edge_unicode,
    "Swap two records": _edge_swap,
    "Truncate last record": _edge_truncate,
}

def run_edge_cases(ing, contract, sealed, scenarios, trials, seed=31):
    rng = random.Random(seed)
    records, csv_cols, target_col = ing["records"], ing["csv_cols"], ing["target_col"]
    onchain = fetch_onchain(contract, sealed)
    anchor = ing["central_anchor"]
    rows = []
    for sc in scenarios:
        for _ in range(trials):
            recs = EDGE_SCENARIOS[sc]([dict(r) for r in records], target_col, rng)
            if recs is None: continue
            head, root, cnt = sha_candidate_state(recs, csv_cols)
            central_flag = head != anchor["head_hash"] or root != anchor["merkle_root"] or cnt != anchor["count"]
            rows.append({"scenario": sc, CENTRAL: central_flag, **detect_against_chain(recs, csv_cols, onchain)})
    return rows

# --- Blockchain immutability & forensic evidence helpers (Step 5, sections 4.12 / 4.13) ---
def mutating_functions(contract):
    """State-changing functions actually exposed by the deployed contract (read from its ABI)."""
    return [f["name"] for f in contract.abi
            if f.get("type") == "function" and f.get("stateMutability") not in ("view", "pure")]

def _reverts(call_fn) -> bool:
    try:
        call_fn()
        return False
    except Exception:
        return True

def run_immutability_tests(contract, sealed, owner, attacker, n_records):
    """Try to overwrite / forge anchored data; every attempt should be rejected and the stored root unchanged."""
    rows = []
    fresh_id = get_next_available_batch_id(contract)
    for name, key in ANCHORED.items():
        root, bid = sealed[key]["root"], sealed[key]["batch_id"]
        attempts = [
            ("Non-owner writes a new batch",
             lambda: contract.functions.anchorRoot(fresh_id, root, n_records).call({"from": attacker})),
            ("Owner overwrites an existing batch ID",
             lambda: contract.functions.anchorRoot(bid, root, n_records).call({"from": owner})),
            ("Anchor an empty (zero) root",
             lambda: contract.functions.anchorRoot(fresh_id, b"\x00" * 32, n_records).call({"from": owner})),
            ("Anchor a batch with 0 records",
             lambda: contract.functions.anchorRoot(fresh_id, root, 0).call({"from": owner})),
        ]
        for label, call_fn in attempts:
            blocked = _reverts(call_fn)
            rows.append({"System": name, "Attack": label, "Expected": "Rejected",
                         "Actual": "Rejected" if blocked else "ACCEPTED", "Pass": blocked})
        intact = bytes(contract.functions.getBatch(bid).call()[0]) == root
        rows.append({"System": name, "Attack": "Stored root unchanged after all attempts", "Expected": "Unchanged",
                     "Actual": "Unchanged" if intact else "CHANGED", "Pass": intact})
    return rows

def run_localization_test(ing, sealed, contract, trials, edits_per_trial, seed=41):
    """Edit k random records, then use Merkle proofs against the on-chain root to find exactly which ones changed."""
    rng = random.Random(seed)
    records, csv_cols, target_col = ing["records"], ing["csv_cols"], ing["target_col"]
    n = len(records)
    k = max(1, min(edits_per_trial, n))
    out = {}
    for name, key in ANCHORED.items():
        fn = HASH_FUNCS[name]
        root = bytes(contract.functions.getBatch(sealed[key]["batch_id"]).call()[0])
        proofs = [generate_merkle_proof(sealed[key]["tree"], i) for i in range(n)]
        exact = missed = false_acc = 0
        for _ in range(trials):
            edited = set(rng.sample(range(n), k))
            recs = [dict(r) for r in records]
            for i in edited:
                recs[i][target_col] += " tampered"
            flagged = {i for i in range(n)
                       if not verify_merkle_proof(hash_record(recs[i], csv_cols, fn), proofs[i], root, fn)}
            exact += int(flagged == edited)
            missed += len(edited - flagged)
            false_acc += len(flagged - edited)
        out[name] = {"trials": trials, "k": k, "exact": exact, "missed": missed, "false_acc": false_acc}
    return out

def run_proof_reliability(ing, sealed, contract, samples, seed=51):
    """Authentic records must verify, tampered ones must be rejected, using only record + proof + on-chain root."""
    rng = random.Random(seed)
    records, csv_cols, target_col = ing["records"], ing["csv_cols"], ing["target_col"]
    n = len(records)
    out = {}
    for name, key in ANCHORED.items():
        fn = HASH_FUNCS[name]
        root = bytes(contract.functions.getBatch(sealed[key]["batch_id"]).call()[0])
        auth_ok = tamp_rej = steps = 0
        for _ in range(samples):
            i = rng.randrange(n)
            proof = generate_merkle_proof(sealed[key]["tree"], i)
            steps += len(proof)
            auth_ok += int(verify_merkle_proof(hash_record(records[i], csv_cols, fn), proof, root, fn))
            forged = dict(records[i]); forged[target_col] += " tampered"
            tamp_rej += int(not verify_merkle_proof(hash_record(forged, csv_cols, fn), proof, root, fn))
        avg_steps = steps / samples
        out[name] = {"samples": samples, "auth_ok": auth_ok, "tamp_rej": tamp_rej,
                     "steps": round(avg_steps, 2), "bytes": round(avg_steps * 32, 1)}
    return out

def verify_evidence_package(pkg) -> bool:
    """Verify a package using only its own contents: record + salt -> leaf -> proof -> on-chain root."""
    fn = HASH_FUNCS[pkg["algorithm"]]
    rec = dict(pkg["record"]); rec["salt_hex"] = pkg["salt_hex"]
    leaf = hash_record(rec, pkg["columns"], fn)
    proof = [(p["side"], p["hash"]) for p in pkg["merkle_proof"]]
    root = bytes.fromhex(pkg["onchain"]["merkle_root"].removeprefix("0x"))
    return verify_merkle_proof(leaf, proof, root, fn)

def build_evidence_package(ing, sealed, contract, hash_name, idx):
    key, fn = ANCHORED[hash_name], HASH_FUNCS[hash_name]
    batch = sealed[key]
    rec, csv_cols = ing["records"][idx], ing["csv_cols"]
    proof = generate_merkle_proof(batch["tree"], idx)
    root, cnt, ts_chain, submitter = contract.functions.getBatch(batch["batch_id"]).call()
    pkg = {
        "algorithm": hash_name,
        "record_index": idx,
        "columns": csv_cols,
        "record": {c: rec[c] for c in csv_cols},
        "salt_hex": rec["salt_hex"],
        "leaf_hash": "0x" + hash_record(rec, csv_cols, fn).hex(),
        "merkle_proof": [{"side": side, "hash": h} for side, h in proof],
        "onchain": {
            "batch_id": batch["batch_id"],
            "merkle_root": "0x" + bytes(root).hex(),
            "record_count": cnt,
            "anchored_at_utc": datetime.fromtimestamp(ts_chain, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "submitter": submitter,
            "tx_hash": batch["tx_hash"],
            "contract_address": contract.address,
        },
    }
    pkg["self_check_passed"] = verify_evidence_package(pkg)
    return pkg

# ==============================================================================
# NAVIGATION & SESSION STATE INITIALIZATION
# ==============================================================================
if "active_step_idx" not in st.session_state:
    st.session_state["active_step_idx"] = 0

if "attack_history" not in st.session_state:
    st.session_state["attack_history"] = []

if "t3_control_runs" not in st.session_state:
    st.session_state["t3_control_runs"] = []

if "t4_proof_runs" not in st.session_state:
    st.session_state["t4_proof_runs"] = []

def go_to_step(step_index: int):
    st.session_state["active_step_idx"] = step_index

def render_browser_tabs():
    """Render a browser-tab-style navigation bar without radio-button point form."""
    st.markdown(
        """
        <style>
        div[data-testid="stHorizontalBlock"].browser-tab-row {
            gap: 4px;
            border-bottom: 1px solid rgba(128, 128, 128, 0.35);
            padding-bottom: 0px;
            margin-bottom: 1rem;
        }
        /* Active tab styled like a raised browser tab */
        div[data-testid="stButton"] > button[kind="primary"].browser-tab-btn,
        div[data-testid="stHorizontalBlock"] div[data-testid="stButton"] > button[kind="primary"] {
            border-radius: 10px 10px 0px 0px;
            border: 1px solid rgba(128, 128, 128, 0.35);
            border-bottom: 2px solid transparent;
            border-top: 3px solid #2b7de9;
            background-color: var(--background-color, #ffffff);
            color: var(--text-color, #111827);
            font-weight: 600;
            padding: 0.55rem 0.65rem;
            box-shadow: 0 -1px 4px rgba(0, 0, 0, 0.06);
        }
        /* Inactive tab styled like a background browser tab */
        div[data-testid="stHorizontalBlock"] div[data-testid="stButton"] > button[kind="secondary"] {
            border-radius: 10px 10px 0px 0px;
            border: 1px solid rgba(128, 128, 128, 0.22);
            border-bottom: 1px solid rgba(128, 128, 128, 0.35);
            background-color: rgba(128, 128, 128, 0.10);
            color: var(--text-color, #4b5563);
            font-weight: 400;
            padding: 0.55rem 0.65rem;
        }
        div[data-testid="stHorizontalBlock"] div[data-testid="stButton"] > button[kind="secondary"]:hover {
            background-color: rgba(128, 128, 128, 0.18);
            border-color: rgba(128, 128, 128, 0.4);
        }
        </style>
        """,
        unsafe_allow_html=True
    )

    tab_titles = [
        "1️⃣ Ingestion & 3 Hashes",
        "2️⃣ EVM Anchoring",
        "3️⃣ Attack & Audit",
        "4️⃣ Inclusion Proof",
        "5️⃣ Evaluation & Report"
    ]
    active_idx = st.session_state["active_step_idx"]
    cols = st.columns(len(tab_titles), gap="small")
    for idx, (col, title) in enumerate(zip(cols, tab_titles)):
        with col:
            st.button(
                title,
                key=f"top_browser_tab_{idx}",
                type="primary" if idx == active_idx else "secondary",
                use_container_width=True,
                on_click=go_to_step,
                args=(idx,)
            )
    st.markdown("<hr style='margin-top: -12px; margin-bottom: 18px; border: none; border-top: 1px solid rgba(128,128,128,0.35);'/>", unsafe_allow_html=True)

# ==============================================================================
# STREAMLIT UI & INTERACTIVE WORKFLOW
# ==============================================================================
st.title("🛡️ Blockchain-Based Log Integrity Verification System")
st.markdown("End-to-end cryptographic pipeline comparing a **Centralized SHA-256 Baseline** against **Keccak-256** and **BLAKE3** Merkle trees anchored on an Ethereum smart contract.")

with st.spinner("Booting In-Memory Ethereum Virtual Machine (EVM) & Compiling Solidity Contract..."):
    w3, contract, owner, attacker_account, deploy_gas = init_evm()

with st.sidebar:
    st.header("⛓️ Local EVM & Crypto Engine")
    st.success("Connected (`eth-tester`)")
    st.code(f"Contract: {contract.address}\nOwner:    {owner[:10]}...\nAttacker: {attacker_account[:10]}...\nDeploy Gas: {deploy_gas:,}", language="text")
    st.divider()
    st.markdown("### Pipeline Progress")
    if "dataset_name" in st.session_state:
        st.write(f"📄 File: `{st.session_state['dataset_name']}`")
    st.write("✅ Step 1: Ingested" if "ingested" in st.session_state else "⬜ Step 1: Pending Ingestion")
    st.write("✅ Step 2: Anchored On-Chain" if "sealed" in st.session_state else "⬜ Step 2: Pending Anchor")
    st.write(f"📜 Session Attacks: **{len(st.session_state['attack_history'])}**")
    st.write(f"🌲 Step 4 Proof Runs: **{len(st.session_state['t4_proof_runs'])}**")
    st.divider()
    st.markdown("### Active Hash Pipelines")
    st.markdown("- **SHA-256:** Centralized SQLite baseline chain\n- **Keccak-256:** 256-bit EVM-native sponge hash\n- **BLAKE3:** 256-bit parallel Merkle-tree hash")

render_browser_tabs()
selected_step = STEP_LABELS[st.session_state["active_step_idx"]]

# ------------------------------------------------------------------------------
# STEP 1: MODULE 1, 2 & 3 — INGESTION, BASELINE, ALL 3 HASHES & DOWNLOADS
# ------------------------------------------------------------------------------
if selected_step == STEP_LABELS[0]:
    st.subheader("Step 1: Ingest Logs, Compute All 3 Hash Pipelines & Export Results")
    col1, col2 = st.columns([2, 1])
    with col1:
        uploaded_file = st.file_uploader("Upload Structured Log CSV", type=["csv"])
    with col2:
        st.write("")
        st.write("")
        use_sample = st.button("Load Built-in Sample Logs (300 rows)", use_container_width=True)

    if uploaded_file is not None:
        file_sig = f"upload:{uploaded_file.name}:{uploaded_file.size}"
        if st.session_state.get("dataset_sig") != file_sig:
            st.session_state["raw_df"] = pd.read_csv(uploaded_file)
            st.session_state["dataset_sig"] = file_sig
            st.session_state["dataset_name"] = uploaded_file.name
            default_n = min(300, len(st.session_state["raw_df"]))
            st.session_state["batch_slider"] = default_n
            st.session_state["batch_text"] = str(default_n)
    elif use_sample:
        sample_data = [
            {"LineId": str(i+1), "Date": "Dec", "Day": "10", "Time": f"06:55:{i%60:02d}",
             "Component": "sshd", "Pid": str(24200 + i),
             "Content": f"Failed password for invalid user admin from 192.168.1.{i%255} port {4000+i} ssh2"}
            for i in range(300)
        ]
        st.session_state["raw_df"] = pd.DataFrame(sample_data)
        st.session_state["dataset_sig"] = "sample:300"
        st.session_state["dataset_name"] = "Built-in Sample Logs (300 rows)"
        st.session_state["batch_slider"] = 300
        st.session_state["batch_text"] = "300"

    if "raw_df" in st.session_state:
        raw_df = st.session_state["raw_df"]
        total_rows = len(raw_df)
        active_name = st.session_state.get("dataset_name", "Uploaded Dataset")

        if total_rows == 0:
            st.error("❌ The uploaded dataset is empty (0 rows). Please upload a valid CSV with at least 1 row.")
        else:
            st.info(f"📄 **Active Dataset in Memory:** `{active_name}` — **{total_rows:,}** total rows (valid ingestion range: **1** to **{total_rows:,}**).")

            def on_slider_change():
                st.session_state["batch_text"] = str(st.session_state["batch_slider"])

            def on_text_change():
                raw_txt = st.session_state["batch_text"].strip()
                try:
                    val = int(raw_txt)
                    if 1 <= val <= total_rows:
                        st.session_state["batch_slider"] = val
                except ValueError:
                    pass

            if "batch_slider" not in st.session_state:
                init_val = min(300, total_rows)
                st.session_state["batch_slider"] = init_val
                st.session_state["batch_text"] = str(init_val)
            else:
                st.session_state["batch_slider"] = max(1, min(int(st.session_state["batch_slider"]), total_rows))

            ctrl_col1, ctrl_col2 = st.columns([3, 1])
            with ctrl_col1:
                if total_rows > 1:
                    st.slider(
                        f"Select Batch Size ($N$) via Slider (1 – {total_rows:,})",
                        min_value=1,
                        max_value=total_rows,
                        key="batch_slider",
                        on_change=on_slider_change
                    )
                else:
                    st.info("Dataset has 1 row (`N = 1`).")
                    st.session_state["batch_slider"] = 1
                    st.session_state["batch_text"] = "1"

            with ctrl_col2:
                typed_input = st.text_input(
                    f"Or Type Exact Rows (1 – {total_rows:,})",
                    key="batch_text",
                    on_change=on_text_change
                )

            valid_batch_size = None
            validation_error = None
            try:
                parsed_n = int(typed_input.strip())
                if parsed_n < 1:
                    validation_error = f"❌ Invalid batch size (`{parsed_n}`): Number of rows must be **at least 1**."
                elif parsed_n > total_rows:
                    validation_error = f"❌ Invalid batch size (`{parsed_n:,}`): Exceeds maximum dataset size of **{total_rows:,}** rows."
                else:
                    valid_batch_size = parsed_n
            except ValueError:
                validation_error = f"❌ Invalid input (`{typed_input}`): Please enter a valid whole number between **1** and **{total_rows:,}**."

            if validation_error:
                st.error(validation_error)

            if st.button(
                "Ingest & Compute SHA-256, Keccak-256, and BLAKE3 Hashes",
                type="primary",
                disabled=(valid_batch_size is None)
            ):
                subset_df = raw_df.iloc[:valid_batch_size].copy()
                sealed_ts = int(time.time())

                df, records, csv_cols, sql_cols, target_col = ingest_dataframe(subset_df, seed=42)
                raw_csv_bytes = len(subset_df.to_csv(index=False).encode("utf-8"))
                raw_canonical_bytes = sum(
                    len(sha256_canonical_payload(tuple(r[c] for c in csv_cols), csv_cols))
                    for r in records
                )

                t_sha = time.perf_counter()
                central_conn, central_anchor, sha_entry_hexes, sha_chain_hexes = setup_central_baseline(records, csv_cols, sql_cols)
                sha_ms = (time.perf_counter() - t_sha) * 1000

                t_k = time.perf_counter()
                k_leaves = [hash_record(r, csv_cols, keccak256) for r in records]
                k_tree = build_merkle_tree(k_leaves, keccak256)
                k_root = k_tree[-1][0]
                k_ms = (time.perf_counter() - t_k) * 1000

                t_b = time.perf_counter()
                b_leaves = [hash_record(r, csv_cols, blake3_256) for r in records]
                b_tree = build_merkle_tree(b_leaves, blake3_256)
                b_root = b_tree[-1][0]
                b_ms = (time.perf_counter() - t_b) * 1000

                k_meta = {
                    "algorithm": "Keccak-256",
                    "count": len(records),
                    "merkle_root": k_root.hex(),
                    "tree_height": len(k_tree) - 1,
                    "salt_bytes": SALT_BYTES,
                    "computed_at_unix": sealed_ts
                }

                b_meta = {
                    "algorithm": "BLAKE3",
                    "count": len(records),
                    "merkle_root": b_root.hex(),
                    "tree_height": len(b_tree) - 1,
                    "salt_bytes": SALT_BYTES,
                    "computed_at_unix": sealed_ts
                }

                ing_payload = {
                    "df": df,
                    "records": records,
                    "csv_cols": csv_cols,
                    "sql_cols": sql_cols,
                    "target_col": target_col,
                    "batch_size": valid_batch_size,
                    "raw_csv_bytes": raw_csv_bytes,
                    "raw_canonical_bytes": raw_canonical_bytes,
                    "central_conn": central_conn,
                    "central_anchor": central_anchor,
                    "sha_entry_hexes": sha_entry_hexes,
                    "sha_chain_hexes": sha_chain_hexes,
                    "k_leaves": k_leaves,
                    "k_tree": k_tree,
                    "k_root": k_root,
                    "k_meta": k_meta,
                    "b_leaves": b_leaves,
                    "b_tree": b_tree,
                    "b_root": b_root,
                    "b_meta": b_meta,
                    "timings": {"sha_ms": sha_ms, "k_ms": k_ms, "b_ms": b_ms}
                }
                ing_payload["exports"] = build_export_bundles(ing_payload)
                st.session_state["ingested"] = ing_payload
                st.session_state.pop("sealed", None)
                st.session_state.pop("t3_audit_result", None)
                st.session_state.pop("t3_input_box", None)
                st.session_state.pop("t5_suite", None)
                st.session_state.pop("t5_bench", None)
                st.session_state.pop("t5_sec", None)
                st.session_state.pop("t5_forensic", None)
                st.session_state["t3_control_runs"] = []
                st.session_state["t4_proof_runs"] = []
                st.success(f"Ingested **{len(records):,}** of **{total_rows:,}** records and computed all 3 cryptographic digests & Merkle roots! Target column: **`{target_col}`**")

    if "ingested" in st.session_state:
        ing = st.session_state["ingested"]
        t = ing["timings"]
        exports = ing["exports"]

        c1, c2, c3 = st.columns(3)
        c1.metric("Centralized SHA-256 DB Seal", f"{t['sha_ms']:.2f} ms")
        c2.metric("Keccak-256 Leaves + Tree", f"{t['k_ms']:.2f} ms")
        c3.metric("BLAKE3 Leaves + Tree", f"{t['b_ms']:.2f} ms", delta=f"{t['k_ms']/max(t['b_ms'], 1e-6):.1f}x faster vs Keccak")

        preview_rows = []
        for idx, r in enumerate(ing["records"][:10]):
            preview_rows.append({
                "Index": r["record_index"],
                ing["target_col"]: r[ing["target_col"]],
                "Salt (128-bit)": r["salt_hex"][:12] + "...",
                "SHA-256 (Central)": "0x" + ing["sha_entry_hexes"][idx][:16] + "...",
                "Keccak-256 (Leaf)": "0x" + ing["k_leaves"][idx].hex()[:16] + "...",
                "BLAKE3 (Leaf)": "0x" + ing["b_leaves"][idx].hex()[:16] + "..."
            })
        st.dataframe(pd.DataFrame(preview_rows), use_container_width=True)

        with st.expander("View Batch Metadata Comparison (SHA-256 vs. Keccak-256 vs. BLAKE3)", expanded=True):
            m_col1, m_col2, m_col3 = st.columns(3)
            with m_col1:
                st.markdown("**🏢 Centralized SQLite (SHA-256)**")
                st.json(ing["central_anchor"])
            with m_col2:
                st.markdown("**⛓️ Keccak-256 Merkle Metadata**")
                st.json(ing["k_meta"])
            with m_col3:
                st.markdown("**⚡ BLAKE3 Merkle Metadata**")
                st.json(ing["b_meta"])

        st.markdown("### 📥 Export Cryptographic Output (Metadata + Plaintext + Hashed Digests)")
        fmt_choice = st.radio(
            "Select Preferred Export File Format:",
            options=["JSON", "CSV"],
            horizontal=True,
            help="JSON preserves nested metadata + record objects; CSV outputs a flat spreadsheet table with original field names and metadata columns."
        )
        selected_bundle = exports[fmt_choice]
        ext = selected_bundle["ext"]
        mime = selected_bundle["mime"]

        dl_col1, dl_col2, dl_col3, dl_col4 = st.columns(4)
        with dl_col1:
            st.download_button(
                label=f"📦 Combined All 3 (.{ext})",
                data=selected_bundle["combined"],
                file_name=f"combined_hashes_N{ing['batch_size']}.{ext}",
                mime=mime,
                use_container_width=True
            )
        with dl_col2:
            st.download_button(
                label=f"🏢 SHA-256 Only (.{ext})",
                data=selected_bundle["sha256"],
                file_name=f"sha256_baseline_N{ing['batch_size']}.{ext}",
                mime=mime,
                use_container_width=True
            )
        with dl_col3:
            st.download_button(
                label=f"⛓️ Keccak-256 Only (.{ext})",
                data=selected_bundle["keccak256"],
                file_name=f"keccak256_output_N{ing['batch_size']}.{ext}",
                mime=mime,
                use_container_width=True
            )
        with dl_col4:
            st.download_button(
                label=f"⚡ BLAKE3 Only (.{ext})",
                data=selected_bundle["blake3"],
                file_name=f"blake3_output_N{ing['batch_size']}.{ext}",
                mime=mime,
                use_container_width=True
            )

        st.divider()
        _, nav_col2 = st.columns([4, 1])
        with nav_col2:
            st.button("Next: Step 2 ➡️", type="primary", use_container_width=True, on_click=go_to_step, args=(1,))

# ------------------------------------------------------------------------------
# STEP 2: MODULE 4 — EVM SMART CONTRACT ANCHORING
# ------------------------------------------------------------------------------
elif selected_step == STEP_LABELS[1]:
    st.subheader("Step 2: Anchor Keccak-256 & BLAKE3 Merkle Roots onto Ethereum Smart Contract")
    if "ingested" not in st.session_state:
        st.warning("⬅️ Please complete **Step 1 (Ingestion & Hashing)** first before anchoring on-chain.")
    else:
        ing = st.session_state["ingested"]
        if st.button("Anchor Both Merkle Roots to Blockchain (LogRegistry)", type="primary"):
            records = ing["records"]
            k_root = ing["k_root"]
            b_root = ing["b_root"]

            if not records or k_root == b"\x00" * 32 or b_root == b"\x00" * 32:
                st.error("❌ Cannot anchor an empty batch or zero Merkle root.")
            else:
                try:
                    k_batch_id = get_next_available_batch_id(contract)
                    t3 = time.perf_counter()
                    tx_k = contract.functions.anchorRoot(k_batch_id, k_root, len(records)).transact({"from": owner})
                    rec_k = w3.eth.wait_for_transaction_receipt(tx_k)
                    k_anchor_ms = (time.perf_counter() - t3) * 1000

                    b_batch_id = get_next_available_batch_id(contract)
                    t4 = time.perf_counter()
                    tx_b = contract.functions.anchorRoot(b_batch_id, b_root, len(records)).transact({"from": owner})
                    rec_b = w3.eth.wait_for_transaction_receipt(tx_b)
                    b_anchor_ms = (time.perf_counter() - t4) * 1000

                    st.session_state["sealed"] = {
                        "keccak": {
                            "batch_id": k_batch_id,
                            "tree": ing["k_tree"],
                            "root": k_root,
                            "tx_hash": "0x" + rec_k.transactionHash.hex().removeprefix("0x"),
                            "gas_used": rec_k.gasUsed,
                            "anchor_ms": k_anchor_ms
                        },
                        "blake3": {
                            "batch_id": b_batch_id,
                            "tree": ing["b_tree"],
                            "root": b_root,
                            "tx_hash": "0x" + rec_b.transactionHash.hex().removeprefix("0x"),
                            "gas_used": rec_b.gasUsed,
                            "anchor_ms": b_anchor_ms
                        }
                    }
                    st.success(f"Anchored **Keccak-256 (Batch #{k_batch_id})** and **BLAKE3 (Batch #{b_batch_id})** on-chain!")
                except Exception as e:
                    st.error(f"❌ Smart Contract Transaction Reverted: `{e}`")

        if "sealed" in st.session_state:
            s = st.session_state["sealed"]
            k = s["keccak"]
            b = s["blake3"]

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Keccak-256 Tx Latency", f"{k['anchor_ms']:.2f} ms")
            m2.metric("BLAKE3 Tx Latency", f"{b['anchor_ms']:.2f} ms")
            m3.metric("Keccak-256 Anchor Gas", f"{k['gas_used']:,}")
            m4.metric("BLAKE3 Anchor Gas", f"{b['gas_used']:,}")

            col_k, col_b = st.columns(2)
            with col_k:
                st.info(f"**⛓️ On-Chain Keccak-256 Anchor (Batch #{k['batch_id']})**")
                onchain_k = contract.functions.getBatch(k["batch_id"]).call()
                st.json({
                    "algorithm": "Keccak-256",
                    "batchId": k["batch_id"],
                    "merkleRoot": "0x" + bytes(onchain_k[0]).hex(),
                    "recordCount": onchain_k[1],
                    "onChainTimestamp": onchain_k[2],
                    "submitter": onchain_k[3],
                    "gasUsed": k["gas_used"],
                    "txHash": k["tx_hash"]
                })
            with col_b:
                st.success(f"**⛓️ On-Chain BLAKE3 Anchor (Batch #{b['batch_id']})**")
                onchain_b = contract.functions.getBatch(b["batch_id"]).call()
                st.json({
                    "algorithm": "BLAKE3",
                    "batchId": b["batch_id"],
                    "merkleRoot": "0x" + bytes(onchain_b[0]).hex(),
                    "recordCount": onchain_b[1],
                    "onChainTimestamp": onchain_b[2],
                    "submitter": onchain_b[3],
                    "gasUsed": b["gas_used"],
                    "txHash": b["tx_hash"]
                })

    st.divider()
    nav_col1, _, nav_col2 = st.columns([1, 3, 1])
    with nav_col1:
        st.button("⬅️ Back: Step 1", use_container_width=True, on_click=go_to_step, args=(0,))
    with nav_col2:
        st.button(
            "Next: Step 3 ➡️",
            type="primary",
            use_container_width=True,
            disabled=("sealed" not in st.session_state),
            on_click=go_to_step,
            args=(2,)
        )

# ------------------------------------------------------------------------------
# STEP 3: INTERACTIVE TAMPERING SANDBOX, 3-SYSTEM AUDIT & HISTORY LOG
# ------------------------------------------------------------------------------
elif selected_step == STEP_LABELS[2]:
    st.subheader("Step 3: Interactive Attack Simulation, Similarity & Integrity Audit")
    if "sealed" not in st.session_state:
        st.warning("⬅️ Please complete **Step 2 (EVM Anchoring)** first before running attack simulations.")
    else:
        ing = st.session_state["ingested"]
        s = st.session_state["sealed"]
        records = ing["records"]
        csv_cols = ing["csv_cols"]
        sql_cols = ing["sql_cols"]
        target_col = ing["target_col"]
        target_sql = sql_cols[csv_cols.index(target_col)]
        n_records = len(records)

        def sync_payload_from_controls():
            idx = int(st.session_state["t3_target_idx"])
            dtype = st.session_state["t3_sample_type"]
            st.session_state["t3_input_box"] = get_record_field_value(ing, idx, dtype)

        def pick_random_sample():
            rand_idx = random.randint(0, n_records - 1)
            st.session_state["t3_target_idx"] = rand_idx
            dtype = st.session_state["t3_sample_type"]
            st.session_state["t3_input_box"] = get_record_field_value(ing, rand_idx, dtype)

        if "t3_target_idx" not in st.session_state or st.session_state["t3_target_idx"] >= n_records:
            st.session_state["t3_target_idx"] = 0
        if "t3_sample_type" not in st.session_state:
            st.session_state["t3_sample_type"] = "Plaintext"
        if "t3_input_box" not in st.session_state:
            st.session_state["t3_input_box"] = get_record_field_value(ing, st.session_state["t3_target_idx"], st.session_state["t3_sample_type"])

        st.markdown("#### 1️⃣ Inspect & Edit Record Payload (Targeted & Cross-System Attack Simulation)")
        st.caption(
            f"Select any row (`0` to `{n_records - 1}`) or click **Get Random Sample**. Editing **Plaintext** compromises all 3 systems; "
            "editing a specific hash (**SHA-256**, **Keccak-256**, or **BLAKE3**) isolates the attack strictly to that target system while leaving the other two intact."
        )

        ctrl_c1, ctrl_c2, ctrl_c3 = st.columns([1.5, 2, 1.5])
        with ctrl_c1:
            target_idx = st.number_input(
                f"Target Record Index (0–{n_records - 1})",
                min_value=0,
                max_value=n_records - 1,
                key="t3_target_idx",
                on_change=sync_payload_from_controls
            )
        with ctrl_c2:
            sample_source_type = st.selectbox(
                "Sample Data Type",
                ["Plaintext", "SHA-256 Hash", "Keccak-256 Hash", "BLAKE3 Hash"],
                key="t3_sample_type",
                on_change=sync_payload_from_controls
            )
        with ctrl_c3:
            st.write("")
            st.write("")
            st.button("🎲 Get Random Sample", use_container_width=True, on_click=pick_random_sample)

        user_payload = st.text_area(
            f"Input Text / Hash Payload (Target Field: `{target_col}` — Mode: `{sample_source_type}` — Row #{target_idx})",
            key="t3_input_box",
            height=100
        )

        if st.button("🚀 Submit Changes & Run 3-System Detection Audit", type="primary"):
            original_val = get_record_field_value(ing, target_idx, sample_source_type)
            closest_idx, sim_pct, closest_ref = find_closest_record(user_payload, ing, sample_source_type)

            is_hash_mode = (sample_source_type != "Plaintext")
            hash_algo_label = sample_source_type.replace(" Hash", "") if is_hash_mode else "Plaintext"

            is_attack, is_reordering, auto_attack_type = classify_attack_comprehensive(
                original_val=original_val,
                user_payload=user_payload,
                target_idx=target_idx,
                closest_idx=closest_idx,
                sim_pct=sim_pct,
                closest_ref=closest_ref,
                is_hash_mode=is_hash_mode,
                hash_algo_label=hash_algo_label
            )

            attack_targets_keccak = is_attack and (sample_source_type in ("Plaintext", "Keccak-256 Hash"))
            attack_targets_blake3 = is_attack and (sample_source_type in ("Plaintext", "BLAKE3 Hash"))

            records_copy = [dict(r) for r in records]
            sim_conn = sqlite3.connect(":memory:")
            ing["central_conn"].backup(sim_conn)
            sim_anchor = dict(ing["central_anchor"])

            if is_attack:
                if sample_source_type == "Plaintext":
                    if is_reordering:
                        records_copy[target_idx], records_copy[closest_idx] = records_copy[closest_idx], records_copy[target_idx]
                        if sim_pct < 100.0:
                            records_copy[target_idx][target_col] = user_payload
                        sim_conn.close()
                        sim_conn, _, _, _ = setup_central_baseline(records_copy, csv_cols, sql_cols)
                    else:
                        records_copy[target_idx][target_col] = user_payload
                        sim_conn.execute(f"UPDATE logs SET {target_sql}=? WHERE idx=?", (user_payload, target_idx))
                        sim_conn.commit()
                elif sample_source_type == "SHA-256 Hash":
                    clean_forged = user_payload.strip().removeprefix("0x").removeprefix("0X")
                    sim_conn.execute("UPDATE logs SET entry_hash=? WHERE idx=?", (clean_forged, target_idx))
                    sim_conn.commit()

            high_similarity_alert = is_attack and (sim_pct >= 90.0)

            # Measure actual full-batch hash generation separately for this Step 3 run.
            # The intervals include each algorithm's hash construction (and Merkle
            # construction where applicable), but exclude blockchain reads/root comparison.
            # SHA-256 uses its chained-entry + Merkle construction; Keccak-256 and
            # BLAKE3 use the same salted-record Merkle-tree pipeline.
            t_sha_hash = time.perf_counter()
            sha_candidate_state(records_copy, csv_cols)
            sha_hash_ms = (time.perf_counter() - t_sha_hash) * 1000

            # Audit System 1: Centralized Baseline (SHA-256)
            res_sha = verify_central(sim_conn, sim_anchor, csv_cols, sql_cols, mode="anchored")
            sim_conn.close()

            # Audit System 2: Blockchain-1 (Keccak-256)
            t_k = time.perf_counter()
            onchain_k_root, onchain_k_count, _, _ = contract.functions.getBatch(s["keccak"]["batch_id"]).call()
            t_k_hash = time.perf_counter()
            cand_k_leaves = [hash_record(r, csv_cols, keccak256) for r in records_copy]
            if attack_targets_keccak and sample_source_type == "Keccak-256 Hash" and target_idx < len(cand_k_leaves):
                cand_k_leaves[target_idx] = parse_forged_digest_bytes(user_payload, keccak256)
            cand_k_root = build_merkle_tree(cand_k_leaves, keccak256)[-1][0]
            k_hash_ms = (time.perf_counter() - t_k_hash) * 1000
            k_tampered = (cand_k_root != bytes(onchain_k_root)) or (len(records_copy) != onchain_k_count)
            k_audit_ms = (time.perf_counter() - t_k) * 1000

            # Audit System 3: Blockchain-2 (BLAKE3)
            # Measure actual Step 3 attack-audit timings (not a separate benchmark).
            t_b_total = time.perf_counter()
            onchain_b_root, onchain_b_count, _, _ = contract.functions.getBatch(s["blake3"]["batch_id"]).call()
            t_b_hash = time.perf_counter()
            cand_b_leaves = [hash_record(r, csv_cols, blake3_256) for r in records_copy]
            if attack_targets_blake3 and sample_source_type == "BLAKE3 Hash" and target_idx < len(cand_b_leaves):
                cand_b_leaves[target_idx] = parse_forged_digest_bytes(user_payload, blake3_256)
            cand_b_root = build_merkle_tree(cand_b_leaves, blake3_256)[-1][0]
            b_hash_ms = (time.perf_counter() - t_b_hash) * 1000
            b_tampered = (cand_b_root != bytes(onchain_b_root)) or (len(records_copy) != onchain_b_count)
            b_audit_ms = (time.perf_counter() - t_b_total) * 1000

            audit_record = {
                "is_attack": is_attack,
                "attack_type": auto_attack_type,
                "target_idx": target_idx,
                "sample_type": sample_source_type,
                "closest_idx": closest_idx,
                "sim_pct": sim_pct,
                "closest_ref": closest_ref,
                "high_sim_alert": high_similarity_alert,
                "hash_generation_ms": {
                    "sha256": round(sha_hash_ms, 4),
                    "keccak256": round(k_hash_ms, 4),
                    "blake3": round(b_hash_ms, 4),
                },
                "sha": {
                    "tampered": res_sha["tampered"],
                    "reasons": res_sha["reasons"],
                    "t_ms": res_sha["t_ms"],
                    "orig_ref": ing["sha_entry_hexes"][target_idx]
                },
                "keccak": {
                    "tampered": k_tampered,
                    "onchain_root": "0x" + bytes(onchain_k_root).hex(),
                    "cand_root": "0x" + cand_k_root.hex(),
                    "t_ms": k_audit_ms
                },
                "blake3": {
                    "tampered": b_tampered,
                    "onchain_root": "0x" + bytes(onchain_b_root).hex(),
                    "cand_root": "0x" + cand_b_root.hex(),
                    "t_ms": b_audit_ms
                }
            }
            st.session_state["t3_audit_result"] = audit_record

            if is_attack:
                existing = st.session_state["attack_history"]
                next_id = max((item.get("attack_id", 0) for item in existing), default=0) + 1
                existing.append({
                    "attack_id": next_id,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "dataset": st.session_state.get("dataset_name", "Dataset"),
                    "batch_size": n_records,
                    "target_record_idx": target_idx,
                    "data_mode": sample_source_type,
                    "attack_type_detected": auto_attack_type,
                    "closest_record_idx": closest_idx,
                    "similarity_pct": round(sim_pct, 2),
                    "high_sim_alert": high_similarity_alert,
                    "baseline_sha256_status": "TAMPERED" if res_sha["tampered"] else "AUTHENTIC",
                    "blockchain1_keccak256_status": "TAMPERED" if k_tampered else "AUTHENTIC",
                    "blockchain2_blake3_status": "TAMPERED" if b_tampered else "AUTHENTIC",
                    "sha256_latency_ms": round(res_sha["t_ms"], 2),
                    "sha256_hash_ms": round(sha_hash_ms, 4),
                    "keccak256_latency_ms": round(k_audit_ms, 2),
                    "keccak256_hash_ms": round(k_hash_ms, 4),
                    "blake3_hash_ms": round(b_hash_ms, 4),
                    "blake3_latency_ms": round(b_audit_ms, 4),
                    "original_payload": original_val,
                    "tampered_payload": user_payload
                })
            else:
                st.session_state["t3_control_runs"].append({
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "target_record_idx": target_idx,
                    "data_mode": sample_source_type,
                    "sha_false_positive": res_sha["tampered"],
                    "keccak_false_positive": k_tampered,
                    "blake3_false_positive": b_tampered,
                    "sha256_latency_ms": round(res_sha["t_ms"], 2),
                    "keccak256_latency_ms": round(k_audit_ms, 2),
                    "blake3_latency_ms": round(b_audit_ms, 2)
                })

        # ----------------------------------------------------------------------
        # MIDDLE SECTION: THREE SEPARATE DETECTION REGIONS
        # ----------------------------------------------------------------------
        if "t3_audit_result" in st.session_state:
            res = st.session_state["t3_audit_result"]
            st.divider()
            st.markdown("### 2️⃣ Detection & Similarity Audit Results (3 Independent Systems)")

            reg1, reg2, reg3 = st.columns(3)

            # --- REGION 1: BASELINE (SHA-256) ---
            with reg1:
                with st.container(border=True):
                    st.markdown("#### 🏢 Baseline (SHA-256)")
                    if res["sha"]["tampered"]:
                        st.error("🚨 **INTEGRITY VIOLATION DETECTED**")
                        if res["high_sim_alert"]:
                            st.error(f"⚠️ **ALERT: High Similarity Detected ({res['sim_pct']:.2f}% ≥ 90%)!** Tampered input closely mimics Record **#{res['closest_idx']}** ({res['sample_type']}).")
                        else:
                            st.info(f"ℹ️ Closest Match: Record **#{res['closest_idx']}** (**{res['sim_pct']:.2f}%** similarity)")
                        st.markdown(f"- **Attack Type Detected:** `{res['attack_type']}`")
                        st.markdown(f"- **Similar Record Index:** `#{res['closest_idx']}` (`{res['sim_pct']:.2f}%`)")
                    else:
                        st.success("✅ **AUTHENTIC (No Tampering)**")
                        st.markdown("- **Attack Type Detected:** `Authentic (No Tampering)`")
                        st.markdown(f"- **Similar Record Index:** `#{res['target_idx']}` (`100.00%`)")

                    st.markdown(f"- **Hash Generation Time:** `{res['hash_generation_ms']['sha256']:.4f} ms`")
                    st.markdown(f"- **Audit Latency:** `{res['sha']['t_ms']:.2f} ms`")
                    if res["sha"]["reasons"]:
                        st.caption(f"SQL/Chain Flags: `{res['sha']['reasons']}`")
                    st.text_input(
                        "Matched Reference Sample",
                        value=res["closest_ref"] if res["sha"]["tampered"] else res["sha"]["orig_ref"],
                        disabled=True,
                        key="ref_sha"
                    )

            # --- REGION 2: BLOCKCHAIN-1 (KECCAK-256) ---
            with reg2:
                with st.container(border=True):
                    st.markdown("#### ⛓️ Blockchain-1 (Keccak-256)")
                    if res["keccak"]["tampered"]:
                        st.error("🚨 **ON-CHAIN ROOT MISMATCH**")
                        if res["high_sim_alert"]:
                            st.error(f"⚠️ **ALERT: High Similarity Detected ({res['sim_pct']:.2f}% ≥ 90%)!** Tampered input closely mimics Record **#{res['closest_idx']}** ({res['sample_type']}).")
                        else:
                            st.info(f"ℹ️ Closest Match: Record **#{res['closest_idx']}** (**{res['sim_pct']:.2f}%** similarity)")
                        st.markdown(f"- **Attack Type Detected:** `{res['attack_type']}`")
                        st.markdown(f"- **Similar Record Index:** `#{res['closest_idx']}` (`{res['sim_pct']:.2f}%`)")
                    else:
                        st.success("✅ **AUTHENTIC (Matches On-Chain Root)**")
                        st.markdown("- **Attack Type Detected:** `Authentic (No Tampering)`")
                        st.markdown(f"- **Similar Record Index:** `#{res['target_idx']}` (`100.00%`)")

                    st.markdown(f"- **Hash Generation Time:** `{res['hash_generation_ms']['keccak256']:.4f} ms`")
                    st.markdown(f"- **Audit Latency:** `{res['keccak']['t_ms']:.2f} ms`")
                    st.code(f"On-Chain:  {res['keccak']['onchain_root'][:22]}...\nCandidate: {res['keccak']['cand_root'][:22]}...", language="text")

            # --- REGION 3: BLOCKCHAIN-2 (BLAKE3) ---
            with reg3:
                with st.container(border=True):
                    st.markdown("#### ⚡ Blockchain-2 (BLAKE3)")
                    if res["blake3"]["tampered"]:
                        st.error("🚨 **ON-CHAIN ROOT MISMATCH**")
                        if res["high_sim_alert"]:
                            st.error(f"⚠️ **ALERT: High Similarity Detected ({res['sim_pct']:.2f}% ≥ 90%)!** Tampered input closely mimics Record **#{res['closest_idx']}** ({res['sample_type']}).")
                        else:
                            st.info(f"ℹ️ Closest Match: Record **#{res['closest_idx']}** (**{res['sim_pct']:.2f}%** similarity)")
                        st.markdown(f"- **Attack Type Detected:** `{res['attack_type']}`")
                        st.markdown(f"- **Similar Record Index:** `#{res['closest_idx']}` (`{res['sim_pct']:.2f}%`)")
                    else:
                        st.success("✅ **AUTHENTIC (Matches On-Chain Root)**")
                        st.markdown("- **Attack Type Detected:** `Authentic (No Tampering)`")
                        st.markdown(f"- **Similar Record Index:** `#{res['target_idx']}` (`100.00%`)")

                    st.markdown(f"- **Hash Generation Time:** `{res['hash_generation_ms']['blake3']:.4f} ms`")
                    st.markdown(f"- **Audit Latency:** `{res['blake3']['t_ms']:.2f} ms`")
                    st.code(f"On-Chain:  {res['blake3']['onchain_root'][:22]}...\nCandidate: {res['blake3']['cand_root'][:22]}...", language="text")

        # ----------------------------------------------------------------------
        # BOTTOM SECTION: SESSION ATTACK AUDIT HISTORY LOG + MANUAL DOWNLOAD
        # ----------------------------------------------------------------------
        st.divider()
        st.markdown("### 3️⃣ Attack Audit History Log (Forensic Reference)")
        history = st.session_state["attack_history"]

        if not history:
            st.info("No attacks recorded yet. Modify, insert, delete, or reorder a record above and submit to log an attack event here.")
        else:
            high_sim_count = sum(1 for item in history if item.get("high_sim_alert"))
            top_attack = Counter(item["attack_type_detected"].split(":")[0].split(" (")[0] for item in history).most_common(1)[0][0]

            h_m1, h_m2, h_m3 = st.columns(3)
            h_m1.metric("Total Recorded Attacks", f"{len(history)}")
            h_m2.metric("High Similarity Alerts (≥ 90%)", f"{high_sim_count}")
            h_m3.metric("Most Frequent Vector", top_attack)

            history_table_rows = []
            for item in reversed(history):
                history_table_rows.append({
                    "ID": f"#{item['attack_id']}",
                    "Timestamp": item["timestamp"],
                    "Dataset": item.get("dataset", "Dataset"),
                    "Row #": item["target_record_idx"],
                    "Mode": item["data_mode"],
                    "Detected Attack Type": item["attack_type_detected"],
                    "Closest Match": f"#{item['closest_record_idx']} ({item['similarity_pct']:.2f}%)",
                    "≥90% Alert": "🚨 YES" if item.get("high_sim_alert") else "—",
                    "SHA-256": f"🚨 {item['baseline_sha256_status']}" if item["baseline_sha256_status"] == "TAMPERED" else "✅ AUTHENTIC",
                    "Keccak-256": f"🚨 {item['blockchain1_keccak256_status']}" if item["blockchain1_keccak256_status"] == "TAMPERED" else "✅ AUTHENTIC",
                    "BLAKE3": f"🚨 {item['blockchain2_blake3_status']}" if item["blockchain2_blake3_status"] == "TAMPERED" else "✅ AUTHENTIC"
                })

            st.dataframe(pd.DataFrame(history_table_rows), use_container_width=True, hide_index=True)

            with st.expander("🔍 Inspect Historical Attack Payloads (Original vs. Tampered)", expanded=False):
                event_options = [
                    f"#{item['attack_id']} | {item['timestamp']} | Row #{item['target_record_idx']} | {item['attack_type_detected']}"
                    for item in reversed(history)
                ]
                selected_label = st.selectbox("Select Logged Attack Event to Inspect", event_options, key="t3_history_inspect")
                selected_id = int(selected_label.split("|")[0].strip().removeprefix("#"))
                selected_event = next(item for item in history if item["attack_id"] == selected_id)

                p_col1, p_col2 = st.columns(2)
                with p_col1:
                    st.markdown(f"**Original Authentic Payload (`{selected_event['data_mode']}` — Row #{selected_event['target_record_idx']})**")
                    st.code(selected_event["original_payload"], language="text")
                with p_col2:
                    st.markdown(f"**Tampered Submitted Payload (`{selected_event['similarity_pct']:.2f}%` similarity)**")
                    st.code(selected_event["tampered_payload"], language="text")

            hist_df = pd.DataFrame(history)
            exp_c1, exp_c2, exp_c3 = st.columns([1.5, 1.5, 1])
            with exp_c1:
                st.download_button(
                    label="📥 Download History to PC (.csv)",
                    data=hist_df.to_csv(index=False),
                    file_name=f"attack_audit_history_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    mime="text/csv",
                    use_container_width=True
                )
            with exp_c2:
                st.download_button(
                    label="📥 Download History to PC (.json)",
                    data=json.dumps(history, indent=2, ensure_ascii=False),
                    file_name=f"attack_audit_history_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json",
                    use_container_width=True
                )
            with exp_c3:
                if st.button("🗑️ Clear History", use_container_width=True):
                    st.session_state["attack_history"] = []
                    st.rerun()

        with st.expander("📤 Restore / Merge Saved Attack History File (.json)", expanded=False):
            uploaded_hist = st.file_uploader("Upload a previously downloaded `attack_audit_history_*.json` file", type=["json"], key="hist_restore_uploader")
            if uploaded_hist is not None:
                if st.button("Merge Imported History into Session Log"):
                    try:
                        imported_items = json.loads(uploaded_hist.read().decode("utf-8"))
                        if isinstance(imported_items, list):
                            current_hist = st.session_state["attack_history"]
                            next_id = max((item.get("attack_id", 0) for item in current_hist), default=0) + 1
                            for entry in imported_items:
                                if isinstance(entry, dict) and "attack_type_detected" in entry:
                                    entry_copy = dict(entry)
                                    entry_copy["attack_id"] = next_id
                                    current_hist.append(entry_copy)
                                    next_id += 1
                            st.success(f"Merged {len(imported_items)} historical record(s) into the active session log!")
                            st.rerun()
                        else:
                            st.error("❌ Invalid JSON structure: expected a list of attack records.")
                    except Exception as e:
                        st.error(f"❌ Failed to import JSON file: `{e}`")

    st.divider()
    nav_col1, _, nav_col2 = st.columns([1, 3, 1])
    with nav_col1:
        st.button("⬅️ Back: Step 2", use_container_width=True, on_click=go_to_step, args=(1,))
    with nav_col2:
        st.button(
            "Next: Step 4 ➡️",
            type="primary",
            use_container_width=True,
            disabled=("sealed" not in st.session_state),
            on_click=go_to_step,
            args=(3,)
        )

# ------------------------------------------------------------------------------
# STEP 4: DUAL O(log N) MERKLE INCLUSION PROOFS
# ------------------------------------------------------------------------------
elif selected_step == STEP_LABELS[3]:
    st.subheader("Step 4: Dual $O(\\log N)$ Single-Record Merkle Inclusion Proof")
    st.write("Verify a single log record simultaneously against both the **Keccak-256** and **BLAKE3** on-chain Merkle roots.")

    if "sealed" not in st.session_state:
        st.warning("⬅️ Please complete **Step 2 (EVM Anchoring)** first before running inclusion proofs.")
    else:
        ing = st.session_state["ingested"]
        s = st.session_state["sealed"]
        records = ing["records"]
        target_col = ing["target_col"]

        leaf_idx = st.number_input("Select Record Index to Audit", min_value=0, max_value=len(records)-1, value=0)
        record_to_check = dict(records[leaf_idx])
        is_modified_in_t4 = False

        edited_content = st.text_input(
            f"Record #{leaf_idx} (`{target_col}`) — Edit text below to test tamper rejection:",
            value=record_to_check[target_col]
        )
        if edited_content != record_to_check[target_col]:
            is_modified_in_t4 = True
        record_to_check[target_col] = edited_content

        if st.button("Verify Dual Merkle Inclusion Proofs (Keccak-256 & BLAKE3)", type="primary"):
            t_k = time.perf_counter()
            onchain_k_root, _, _, _ = contract.functions.getBatch(s["keccak"]["batch_id"]).call()
            k_leaf = hash_record(record_to_check, ing["csv_cols"], keccak256)
            k_proof = generate_merkle_proof(s["keccak"]["tree"], leaf_idx)
            k_valid = verify_merkle_proof(k_leaf, k_proof, bytes(onchain_k_root), keccak256)
            k_ms = (time.perf_counter() - t_k) * 1000

            t_b = time.perf_counter()
            onchain_b_root, _, _, _ = contract.functions.getBatch(s["blake3"]["batch_id"]).call()
            b_leaf = hash_record(record_to_check, ing["csv_cols"], blake3_256)
            b_proof = generate_merkle_proof(s["blake3"]["tree"], leaf_idx)
            b_valid = verify_merkle_proof(b_leaf, b_proof, bytes(onchain_b_root), blake3_256)
            b_ms = (time.perf_counter() - t_b) * 1000

            st.session_state["t4_proof_runs"].append({
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "leaf_idx": int(leaf_idx),
                "is_tampered": is_modified_in_t4,
                "k_steps": len(k_proof),
                "b_steps": len(b_proof),
                "k_ms": k_ms,
                "b_ms": b_ms,
                "k_valid": k_valid,
                "b_valid": b_valid
            })

            col1, col2 = st.columns(2)
            with col1:
                st.markdown("#### ⛓️ Keccak-256 Inclusion Proof")
                if k_valid:
                    st.success(f"✅ **AUTHENTIC** ({len(k_proof)} steps, {k_ms:.3f} ms)")
                else:
                    st.error("🚨 **TAMPERED** — Root mismatch!")
                with st.expander("View Keccak-256 Audit Path"):
                    st.json([{"step": i+1, "side": side, "hash": "0x" + h} for i, (side, h) in enumerate(k_proof)])

            with col2:
                st.markdown("#### ⚡ BLAKE3 Inclusion Proof")
                if b_valid:
                    st.success(f"✅ **AUTHENTIC** ({len(b_proof)} steps, {b_ms:.3f} ms)")
                else:
                    st.error("🚨 **TAMPERED** — Root mismatch!")
                with st.expander("View BLAKE3 Audit Path"):
                    st.json([{"step": i+1, "side": side, "hash": "0x" + h} for i, (side, h) in enumerate(b_proof)])

    st.divider()
    nav_col1, _, nav_col2 = st.columns([1, 3, 1])
    with nav_col1:
        st.button("⬅️ Back: Step 3", use_container_width=True, on_click=go_to_step, args=(2,))
    with nav_col2:
        st.button(
            "Next: Step 5 (Evaluation) ➡️",
            type="primary",
            use_container_width=True,
            disabled=("sealed" not in st.session_state),
            on_click=go_to_step,
            args=(4,)
        )

# ------------------------------------------------------------------------------
# STEP 5: EVALUATION (FYP SECTION 4.10) — FULLY DATA-DRIVEN
# ------------------------------------------------------------------------------
elif selected_step == STEP_LABELS[4]:
    st.subheader("Step 5: Evaluation (FYP Section 4.10)")
    if "ingested" not in st.session_state or "sealed" not in st.session_state:
        st.warning("⬅️ Complete **Step 1** and **Step 2** first.")
    else:
        ing = st.session_state["ingested"]
        s = st.session_state["sealed"]
        history = st.session_state["attack_history"]
        control_runs = st.session_state["t3_control_runs"]
        t4_runs = st.session_state["t4_proof_runs"]
        n_records = ing["batch_size"]
        sig = f"{s['blake3']['batch_id']}-{s['keccak']['batch_id']}"

        # ---------- Manual-test-only evaluation ----------
        # Step 5 must never launch attacks or benchmarks automatically.
        # It only reads test records created by the user's actions in Steps 3 and 4.
        st.caption("Evaluation updates automatically from your actual Step 3 and Step 4 test runs. No attacks or benchmarks are launched from this page. Results reset when you re-ingest and re-anchor.")
        suite_rows = []
        bench_rows = []

        # ---------- Collect events for 4.10.1 / 4.10.2 ----------
        # Keep each test source separate so users can see exactly where results came from.
        events = {name: [] for name, *_ in SYSTEMS}  # combined (truth_tampered, flagged) events
        source_counts = {name: {"Step 3 Attack": 0, "Step 3 Normal Control": 0,
                                "Step 4 Proof": 0}
                         for name, *_ in SYSTEMS}
        vec_stats = {}  # (vector, system) -> [caught, total]

        def add_vec(vec, system, caught):
            d = vec_stats.setdefault((vec, system), [0, 0])
            d[0] += int(caught)
            d[1] += 1

        for name, h_key, modes, fp_key, flag_key, t4_key in SYSTEMS:
            # Step 3: manually executed attack simulations only.
            for h in history:
                if h.get("data_mode") in modes:
                    caught = h.get(h_key) == "TAMPERED"
                    events[name].append((True, caught))
                    source_counts[name]["Step 3 Attack"] += 1
                    add_vec(vector_of(h.get("attack_type_detected", "Other")), name, caught)

            # Step 3: manually executed normal-control checks only.
            for c in control_runs:
                events[name].append((False, bool(c.get(fp_key, False))))
                source_counts[name]["Step 3 Normal Control"] += 1

            # Step 4: only count a proof after the user actually clicks Verify.
            if t4_key:
                for r in t4_runs:
                    flagged = not bool(r.get(t4_key, False))
                    events[name].append((bool(r.get("is_tampered", False)), flagged))
                    source_counts[name]["Step 4 Proof"] += 1
                    if r.get("is_tampered"):
                        add_vec("Edit", name, flagged)


        def confusion(evts):
            tp = sum(1 for t, f in evts if t and f);      fn = sum(1 for t, f in evts if t and not f)
            tn = sum(1 for t, f in evts if not t and not f); fp = sum(1 for t, f in evts if not t and f)
            tot = tp + tn + fp + fn
            return {"TP": tp, "TN": tn, "FP": fp, "FN": fn, "Total": tot,
                    "Accuracy %": (tp + tn) / tot * 100 if tot else None,
                    "Detection %": tp / (tp + fn) * 100 if (tp + fn) else None}
        conf = {name: confusion(ev) for name, ev in events.items()}
        # Detection accuracy remains pending until the user has performed at least
        # one real manual attack in Step 3. Normal-control/proof activity alone
        # must not make an untested attack detector appear evaluated.
        for system_name in conf:
            if source_counts[system_name]["Step 3 Attack"] == 0:
                conf[system_name]["Accuracy %"] = None
                conf[system_name]["Detection %"] = None
        # Timing metrics come from real manual Step 3 attack audits.
        # Hash Time measures BLAKE3 hashing + Merkle-root construction over the
        # full current batch; Verification Time measures the complete audit path
        # (on-chain root query + hashing + root comparison).
        attack_timing_rows = [h for h in history if h.get("data_mode") in ("Plaintext", "SHA-256 Hash", "Keccak-256 Hash", "BLAKE3 Hash")
                              and h.get("blake3_hash_ms") is not None
                              and h.get("blake3_latency_ms") is not None]
        attack_hash_times = [float(h["blake3_hash_ms"]) for h in attack_timing_rows]
        attack_sha_hash_times = [float(h["sha256_hash_ms"]) for h in attack_timing_rows if h.get("sha256_hash_ms") is not None]
        attack_keccak_hash_times = [float(h["keccak256_hash_ms"]) for h in attack_timing_rows if h.get("keccak256_hash_ms") is not None]
        attack_verify_times = [float(h["blake3_latency_ms"]) for h in attack_timing_rows]
        avg_attack_hash_ms = sum(attack_hash_times) / len(attack_hash_times) if attack_hash_times else None
        avg_attack_verify_ms = sum(attack_verify_times) / len(attack_verify_times) if attack_verify_times else None

        # ---------- Headline metrics ----------
        m1, m2, m3, m4, m5 = st.columns(5)
        b = conf["BLAKE3"]
        m1.metric(
            "BLAKE3 Accuracy",
            f"{b['Accuracy %']:.1f}%" if b["Accuracy %"] is not None else "Pending Test",
            f"{b['Total']} tests" if b["Total"] else "No evaluation runs yet"
        )
        m2.metric(
            "BLAKE3 Detection Rate",
            f"{b['Detection %']:.1f}%" if b["Detection %"] is not None else "Pending Test"
        )
        m3.metric("Hash Time (full N)", f"{avg_attack_hash_ms:.2f} ms" if avg_attack_hash_ms is not None else "—",
                  "Average of manual Step 3 attacks" if avg_attack_hash_ms is not None else "Run a Step 3 attack")
        m4.metric("Verification Time", f"{avg_attack_verify_ms:.2f} ms" if avg_attack_verify_ms is not None else "—",
                  "Average of manual Step 3 audits" if avg_attack_verify_ms is not None else "Run a Step 3 attack")
        stored_bytes = sum(STORED_RECORD_FIELDS.values())
        raw_bytes = ing["raw_csv_bytes"]
        srr = (raw_bytes - stored_bytes) / max(raw_bytes, 1) * 100
        m5.metric("SRR", f"{srr:.2f}%", f"{raw_bytes:,} B → {stored_bytes} B")

        # ---------- 4.10.1 ----------
        st.markdown("### 4.10.1 Integrity Verification Accuracy")
        acc_df = pd.DataFrame(conf).T[["TP", "TN", "FP", "FN", "Accuracy %", "Detection %"]]
        # Show an explicit pending state when a system has no evaluation events.
        # Do not display zero counts or imply 0%/100% performance before testing.
        acc_display = acc_df.copy().astype(object)
        for system_name in acc_display.index:
            if source_counts[system_name]["Step 3 Attack"] == 0:
                acc_display.loc[system_name, :] = "Pending Test"
            else:
                for metric in ("TP", "TN", "FP", "FN"):
                    acc_display.loc[system_name, metric] = int(acc_df.loc[system_name, metric])
                for metric in ("Accuracy %", "Detection %"):
                    value = acc_df.loc[system_name, metric]
                    acc_display.loc[system_name, metric] = f"{value:.2f}" if pd.notna(value) else "Pending Test"
        st.dataframe(acc_display, use_container_width=True)

        # Transparent source breakdown: a result is never presented without showing
        # whether it came from a manual Step 3 action, Step 4 proof, or Step 5 suite.
        st.markdown("#### Test Run Breakdown")
        source_df = pd.DataFrame(source_counts).T
        source_df.index.name = "Algorithm"
        st.dataframe(source_df, use_container_width=True)
        total_recorded_events = sum(v["Total"] for v in conf.values())
        if not any(v["Step 3 Attack"] > 0 for v in source_counts.values()):
            st.info("Pending Test — no manual attack has been performed in Step 3. Run an actual attack simulation there to evaluate detection accuracy.")
        else:
            st.caption("Only manually executed Step 3 attacks, Step 3 normal controls, and Step 4 proof checks are included. No dataset attacks or benchmarks are launched from Step 5.")

        chart_df = acc_df[acc_df["Accuracy %"].notna()]
        if not chart_df.empty:
            st.bar_chart(chart_df[["Accuracy %"]].astype(float), height=200)
        else:
            st.info("Pending Test — perform an actual manual test in Step 3 or verify a proof in Step 4 to generate evaluation results.")
        st.caption("Accuracy = (TP+TN)/(TP+TN+FP+FN). Only manually executed Step 3 and Step 4 tests are included; test sources are shown separately above.")

        # ---------- 4.10.2 ----------
        st.markdown("### 4.10.2 Tampering Detection Rate by Modification Vector")
        if vec_stats:
            rows, chart = [], {}
            for vec in VECTORS:
                if not any((vec, n) in vec_stats for n, *_ in SYSTEMS): continue
                row, crow = {"Vector": vec}, {}
                for name, *_ in SYSTEMS:
                    cs = vec_stats.get((vec, name))
                    row[name] = f"{cs[0]}/{cs[1]} ({cs[0] / cs[1] * 100:.0f}%)" if cs else "—"
                    crow[name] = cs[0] / cs[1] * 100 if cs else float("nan")
                rows.append(row); chart[vec] = crow
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            st.bar_chart(pd.DataFrame(chart).T, height=240)
        else:
            st.info("Pending Test — perform an actual attack simulation in Step 3 to evaluate tampering detection.")

        # ---------- 4.10.3 / 4.10.4: manual Step 3 timing ----------
        # Show BLAKE3 timing from the actual attack audit; do not require a dataset benchmark.
        st.markdown("### 4.10.3 Hash Generation Time (SHA-256, Keccak-256 & BLAKE3)")
        if attack_hash_times:
            run_count = len(attack_hash_times)
            timing_data = {
                "SHA-256 hashing + Merkle-root construction (ms)": attack_sha_hash_times,
                "Keccak-256 hashing + Merkle-root construction (ms)": attack_keccak_hash_times,
                "BLAKE3 hashing + Merkle-root construction (ms)": attack_hash_times,
            }
            # Keep rows aligned by attack run; older session records without the new
            # per-algorithm timing fields are omitted from the comparison chart.
            comparable_rows = [h for h in attack_timing_rows
                               if h.get("sha256_hash_ms") is not None
                               and h.get("keccak256_hash_ms") is not None]
            if comparable_rows:
                timing_df = pd.DataFrame({
                    "Attack Run": [f"Run {i + 1}" for i in range(len(comparable_rows))],
                    "SHA-256 (ms)": [float(h["sha256_hash_ms"]) for h in comparable_rows],
                    "Keccak-256 (ms)": [float(h["keccak256_hash_ms"]) for h in comparable_rows],
                    "BLAKE3 (ms)": [float(h["blake3_hash_ms"]) for h in comparable_rows],
                }).set_index("Attack Run")
                st.line_chart(timing_df, height=240)
                avg_sha = timing_df["SHA-256 (ms)"].mean()
                avg_keccak = timing_df["Keccak-256 (ms)"].mean()
                avg_blake3 = timing_df["BLAKE3 (ms)"].mean()
                st.caption(
                    f"Based on {len(comparable_rows)} manually executed Step 3 attack audit(s). "
                    f"Average hash-generation time: SHA-256 {avg_sha:.4f} ms; "
                    f"Keccak-256 {avg_keccak:.4f} ms; BLAKE3 {avg_blake3:.4f} ms. "
                    "Each measurement covers full-batch hash generation and Merkle-root construction."
                )
            else:
                st.caption("New Step 3 attack runs are required to populate all three algorithm timings.")
        else:
            st.caption("Pending Test — perform an actual Step 3 attack to record hash-generation times.")

        st.markdown("### 4.10.4 Integrity Verification Time")
        if attack_verify_times:
            verify_df = pd.DataFrame({
                "Attack Run": [f"Run {i + 1}" for i in range(len(attack_verify_times))],
                "BLAKE3 verification audit (ms)": attack_verify_times,
            }).set_index("Attack Run")
            st.line_chart(verify_df, height=220)
            st.caption(f"Based on {len(attack_verify_times)} manually executed Step 3 audit(s); average: {avg_attack_verify_ms:.4f} ms.")
        else:
            st.caption("Pending Test — perform an actual Step 3 attack to record verification time.")

        # CPU/memory are not measured by the manual attack handler. Keep this section
        # out of the way unless a benchmark has explicitly populated the measurements.
        bdf = pd.DataFrame(bench_rows) if bench_rows else None
        if bdf is not None and not bdf.empty:
            st.markdown("### 4.10.5 CPU and Memory Consumption")
            cc1, cc2 = st.columns(2)
            with cc1:
                if psutil is not None and {"cpu_hash", "cpu_verify"}.issubset(bdf.columns):
                    st.markdown("**CPU % (hashing vs verification)**")
                    st.line_chart(bdf[["cpu_hash", "cpu_verify"]].rename(columns={"cpu_hash": "Hashing", "cpu_verify": "Verification"}), height=220)
            with cc2:
                if {"mem_hash_mb", "mem_verify_mb"}.issubset(bdf.columns):
                    st.markdown("**Peak memory MB (hashing vs verification)**")
                    st.line_chart(bdf[["mem_hash_mb", "mem_verify_mb"]].rename(columns={"mem_hash_mb": "Hashing", "mem_verify_mb": "Verification"}), height=220)
            st.caption("CPU is process-wide (includes Streamlit); memory is peak Python allocation via tracemalloc.")

        # ---------- 4.10.6 ----------
        st.markdown("### 4.10.6 Storage Footprint Reduction Ratio (SRR)")
        s1, s2 = st.columns([1, 1.2])
        with s1:
            st.dataframe(pd.DataFrame(
                [{"Stored on-chain": k, "Bytes": v} for k, v in STORED_RECORD_FIELDS.items()]
                + [{"Stored on-chain": "TOTAL", "Bytes": stored_bytes}]), use_container_width=True, hide_index=True)
            st.caption("SRR = (Original − Stored) / Original × 100%")
        with s2:
            if bdf is not None:
                srr_df = pd.DataFrame({"SRR %": ((bdf["raw_bytes"] - stored_bytes) / bdf["raw_bytes"] * 100).round(4)})
                st.bar_chart(srr_df, height=220)
            else:
                st.metric("SRR at current N", f"{srr:.4f}%")

        # ---------- 4.11 Security comparison ----------
        st.markdown("### 4.11 Security Comparison")
        hash_names = list(HASH_FUNCS.keys())
        systems = [CENTRAL] + list(ANCHORED.keys())
        bits_map = {nm: digest_bits(fn) for nm, fn in HASH_FUNCS.items()}

        # A. Design properties: derived rows are computed, literature rows are editable
        st.markdown("**A. Design properties**")
        st.dataframe(pd.DataFrame([
            {"Property": "Digest size (measured)", **{nm: f"{bits_map[nm]}-bit" for nm in hash_names}},
            {"Property": "Generic collision bound (digest / 2)", **{nm: f"~{bits_map[nm] // 2}-bit" for nm in hash_names}},
            {"Property": "Generic preimage bound (digest size)", **{nm: f"~{bits_map[nm]}-bit" for nm in hash_names}},
        ]), use_container_width=True, hide_index=True)

        prop_order = []
        for prof in HASH_PROFILES.values():
            for p in prof:
                if p not in prop_order:
                    prop_order.append(p)
        lit_df = pd.DataFrame([
            {"Property": p, **{nm: HASH_PROFILES.get(nm, {}).get(p, "") for nm in hash_names}} for p in prop_order
        ])
        lit_df = st.data_editor(lit_df, use_container_width=True, hide_index=True, num_rows="dynamic", key="t5_profile_editor")
        st.caption("The three rows above are computed from the hash functions. The table below them is literature-based "
                   "(NIST FIPS 180-4, FIPS 202, BLAKE3 spec) and editable: change a cell or add a row to match your report.")

        # Controls
        cA, cB, cC = st.columns(3)
        sec_trials = cA.slider("Avalanche trials", 20, 1000, 200, key="t5_sec_trials")
        insider_trials = cB.slider("Insider-attack trials", 3, 100, 20, key="t5_ins_trials")
        edge_trials = cC.slider("Trials per edge case", 1, 20, 5, key="t5_edge_trials")
        edge_pick = st.multiselect("Edge-case scenarios", list(EDGE_SCENARIOS.keys()),
                                   default=list(EDGE_SCENARIOS.keys()), key="t5_edge_pick")
        if st.button("🔐 Run Security Tests", type="primary", use_container_width=True, key="t5_run_sec"):
            with st.spinner("Running avalanche, insider-attack and edge-case tests..."):
                st.session_state["t5_sec"] = {
                    "sig": sig,
                    "avalanche": run_avalanche_test(ing, sec_trials),
                    "speed": measure_hash_speed(ing),
                    "insider": run_insider_attack(ing, contract, s, insider_trials),
                    "edge": run_edge_cases(ing, contract, s, edge_pick, edge_trials),
                }
        sec = st.session_state.get("t5_sec")
        sec = sec if sec and sec["sig"] == sig else None
        sec_report = None

        if sec is None:
            st.info("Click **Run Security Tests** to measure avalanche effect, insider-attack detection and edge-case tampering on your data.")
        else:
            # B. Avalanche
            st.markdown(f"**B. Avalanche effect** (1 flipped input bit → % of output bits changed; ideal ≈ {IDEAL_AVALANCHE_PCT:.0f}%)")
            av_rows = []
            for nm in hash_names:
                v = sec["avalanche"][nm]
                mean = sum(v) / len(v)
                std = (sum((x - mean) ** 2 for x in v) / len(v)) ** 0.5
                av_rows.append({"Hash": nm, "Mean %": mean, "Std Dev": std, "Min %": min(v), "Max %": max(v),
                                f"Deviation from {IDEAL_AVALANCHE_PCT:.0f}%": abs(mean - IDEAL_AVALANCHE_PCT)})
            av_df = pd.DataFrame(av_rows).set_index("Hash")
            a1, a2 = st.columns([1.3, 1])
            a1.dataframe(av_df.style.format("{:.2f}"), use_container_width=True)

            pooled = [x / 100 * bits_map[nm] for nm in hash_names for x in sec["avalanche"][nm]]
            width = max(1, round((max(pooled) - min(pooled)) / 15))   # bin width derived from the data
            hist = pd.DataFrame({
                nm: pd.Series([round(x / 100 * bits_map[nm] / width) * width for x in sec["avalanche"][nm]]).value_counts(normalize=True) * 100
                for nm in hash_names
            }).fillna(0).sort_index()
            hist.index.name = "Output bits changed"
            a2.line_chart(hist, height=200)
            st.caption(f"Right: share of trials (%) per number of flipped output bits (bin width = {width} bits, derived from your results). "
                       f"A good hash gives a bell curve centred at {IDEAL_AVALANCHE_PCT:.0f}% of the digest.")

            # C. Raw speed
            st.markdown("**C. Raw hashing cost** (same record payloads for all hashes)")
            sp_df = pd.DataFrame(sec["speed"]).T.rename(columns={"us_per_hash": "µs / hash", "mb_per_s": "MB/s"})
            s1c, s2c = st.columns([1.3, 1])
            s1c.dataframe(sp_df.style.format("{:.2f}"), use_container_width=True)
            s2c.bar_chart(sp_df[["MB/s"]], height=200)

            # D. Insider attack
            st.markdown("**D. Insider attack** (attacker edits a record and recomputes every centralized hash, chain, root and stored anchor)")
            ins = sec["insider"]
            ins_counts = {nm: sum(1 for r in ins if r[nm]) for nm in systems}
            ins_df = pd.DataFrame([{
                "System": nm,
                "Detected": f"{ins_counts[nm]}/{len(ins)}",
                "Detection %": ins_counts[nm] / len(ins) * 100 if ins else 0.0,
            } for nm in systems]).set_index("System")
            d1, d2 = st.columns([1.3, 1])
            d1.dataframe(ins_df.style.format({"Detection %": "{:.1f}"}), use_container_width=True)
            d2.bar_chart(ins_df[["Detection %"]], height=200)
            if ins:
                missed = [nm for nm in systems if ins_counts[nm] < len(ins)]
                caught_all = [nm for nm in systems if ins_counts[nm] == len(ins)]
                if missed and caught_all:
                    st.success(f"Missed some insider attacks: {', '.join(missed)}. Caught all: {', '.join(caught_all)}.")
                elif not missed:
                    st.info("Every system caught every insider attack in this run.")
                else:
                    st.warning("No system caught every insider attack in this run.")

            # E. Edge cases
            st.markdown("**E. Edge-case tampering** (honest anchors; subtle changes)")
            edge_df = pd.DataFrame(sec["edge"])
            edge_rows = []
            if not edge_df.empty:
                grp = edge_df.groupby("scenario", sort=False)[systems].agg(["sum", "count"])
                for sc_name in grp.index:
                    row = {"Scenario": sc_name}
                    for nm in systems:
                        row[nm] = f"{int(grp.loc[sc_name, (nm, 'sum')])}/{int(grp.loc[sc_name, (nm, 'count')])}"
                    edge_rows.append(row)
                st.dataframe(pd.DataFrame(edge_rows), use_container_width=True, hide_index=True)
            else:
                st.info("No edge-case results (pick at least one scenario, and use 2+ records for swap/truncate).")

            sec_report = {
                "properties_literature": lit_df.to_dict(orient="records"),
                "avalanche": {r["Hash"]: {k: round(v, 3) for k, v in r.items() if k != "Hash"} for r in av_rows},
                "speed": sec["speed"],
                "insider_detected": {nm: f"{ins_counts[nm]}/{len(ins)}" for nm in systems},
                "edge_cases": edge_rows,
            }

        # ---------- 4.12 Blockchain immutability / 4.13 Forensic evidence reliability ----------
        st.markdown("### 4.12 Blockchain Immutability")
        st.caption("Can anyone change, overwrite or forge what was anchored? Every attempt below is run live against the deployed LogRegistry contract.")

        fc1, fc2, fc3 = st.columns(3)
        loc_trials = fc1.slider("Localization trials", 3, 100, 10, key="t5_loc_trials")
        if n_records > 1:
            loc_edits = fc2.slider("Records edited per trial", 1, min(10, n_records), 1, key="t5_loc_edits")
        else:
            loc_edits = 1
            fc2.caption("Dataset has 1 record: 1 edit per trial.")
        proof_samples = fc3.slider("Proof samples", 5, 200, 30, key="t5_proof_samples")

        if st.button("🧾 Run Immutability & Forensic Tests", type="primary", use_container_width=True, key="t5_run_forensic"):
            with st.spinner("Attacking the contract and testing forensic proofs..."):
                st.session_state["t5_forensic"] = {
                    "sig": sig,
                    "immutability": run_immutability_tests(contract, s, owner, attacker_account, n_records),
                    "localization": run_localization_test(ing, s, contract, loc_trials, loc_edits),
                    "proofs": run_proof_reliability(ing, s, contract, proof_samples),
                }
        fx = st.session_state.get("t5_forensic")
        fx = fx if fx and fx["sig"] == sig else None
        imm_report = None
        forensic_report = None

        mut_fns = mutating_functions(contract)
        risky = [f for f in mut_fns if f.lower().startswith(("update", "delete", "remove", "set", "clear", "reset", "edit"))]
        st.markdown(f"**Contract write surface (read from the ABI):** state-changing functions = `{', '.join(mut_fns) or 'none'}`. "
                    + ("⚠️ Update/delete-style functions found: " + ", ".join(risky) if risky
                       else "No update or delete function exists, so anchored data cannot be edited or removed."))

        if fx is None:
            pass  # Keep the section quiet until the tests have been run.
        else:
            imm_df = pd.DataFrame(fx["immutability"])
            passed, total = int(imm_df["Pass"].sum()), len(imm_df)
            st.metric("Immutability tests passed", f"{passed}/{total}", delta="all attacks blocked" if passed == total else "some attacks succeeded", delta_color="normal" if passed == total else "inverse")
            imm_show = imm_df.copy()
            imm_show["Pass"] = imm_show["Pass"].map({True: "✅", False: "❌"})
            i1, i2 = st.columns([1.6, 1])
            i1.dataframe(imm_show, use_container_width=True, hide_index=True)
            i2.bar_chart((imm_df.groupby("System")["Pass"].mean() * 100).to_frame("Pass %"), height=200)
            imm_report = fx["immutability"]

        # ---------- 4.13 ----------
        st.markdown("### 4.13 Reliability of Digital Evidence for Forensic Investigation")
        st.caption("Can an investigator trust the evidence? Checks whether tampering can be pinpointed, verified independently, and tied to a time and a submitter.")

        loc_rows, pr_rows = [], []
        if fx is not None:
            st.markdown("**A. Tamper localization** (which exact records were changed, found using Merkle proofs against the on-chain root)")
            loc_rows = [{"System": nm, "Trials": r["trials"], "Records edited / trial": r["k"],
                         "Exact localization %": r["exact"] / r["trials"] * 100,
                         "Missed tampered records": r["missed"], "False accusations": r["false_acc"]}
                        for nm, r in fx["localization"].items()]
            loc_df = pd.DataFrame(loc_rows).set_index("System")
            l1, l2 = st.columns([1.6, 1])
            l1.dataframe(loc_df.style.format({"Exact localization %": "{:.1f}"}), use_container_width=True)
            l2.bar_chart(loc_df[["Exact localization %"]], height=200)

            st.markdown("**B. Independent proof verification** (record + proof + on-chain root only; no access to the local database)")
            pr_rows = [{"System": nm, "Authentic verified": f"{r['auth_ok']}/{r['samples']}",
                        "Tampered rejected": f"{r['tamp_rej']}/{r['samples']}",
                        "Avg proof steps": r["steps"], "Proof size (bytes)": r["bytes"],
                        "Authentic verified %": r["auth_ok"] / r["samples"] * 100,
                        "Tampered rejected %": r["tamp_rej"] / r["samples"] * 100}
                       for nm, r in fx["proofs"].items()]
            pr_df = pd.DataFrame(pr_rows).set_index("System")
            p1, p2 = st.columns([1.6, 1])
            p1.dataframe(pr_df[["Authentic verified", "Tampered rejected", "Avg proof steps", "Proof size (bytes)"]], use_container_width=True)
            p2.bar_chart(pr_df[["Authentic verified %", "Tampered rejected %"]], height=200)

        st.markdown("**C. Time and submitter evidence** (read live from the blockchain)")
        meta_rows = []
        for nm, key in ANCHORED.items():
            info = s[key]
            oc_root, oc_cnt, oc_ts, oc_sub = contract.functions.getBatch(info["batch_id"]).call()
            meta_rows.append({
                "System": nm, "Batch ID": info["batch_id"], "Merkle root": "0x" + bytes(oc_root).hex(),
                "Records": oc_cnt,
                "Anchored at (UTC)": datetime.fromtimestamp(oc_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "Submitter": oc_sub, "Submitter is contract owner": oc_sub == owner, "Tx hash": info["tx_hash"],
            })
        st.dataframe(pd.DataFrame(meta_rows), use_container_width=True, hide_index=True)

        st.markdown("**D. Exportable evidence package** (self-verifying: anyone can re-check it without your system)")
        ev1, ev2 = st.columns(2)
        ev_hash = ev1.selectbox("Hash function", list(ANCHORED.keys()), key="t5_ev_hash")
        ev_idx = int(ev2.number_input("Record index", 0, n_records - 1, 0, key="t5_ev_idx"))
        pkg = build_evidence_package(ing, s, contract, ev_hash, ev_idx)
        if pkg["self_check_passed"]:
            st.success(f"✅ Evidence for record #{ev_idx} verifies against the on-chain {ev_hash} root ({len(pkg['merkle_proof'])} proof steps).")
        else:
            st.error("🚨 Evidence package failed self-verification.")
        with st.expander("View evidence package"):
            st.json(pkg)
        st.download_button("📥 Download evidence package (.json)", json.dumps(pkg, indent=2, ensure_ascii=False),
                           f"evidence_{ev_hash}_record{ev_idx}.json", "application/json", use_container_width=True)

        if fx is not None:
            forensic_report = {"localization": loc_rows, "proof_reliability": pr_rows, "onchain_metadata": meta_rows}

        # ---------- Export ----------
        st.markdown("### 📥 Export")
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        report = {
            "generated_at": ts, "dataset": st.session_state.get("dataset_name"), "N": n_records,
            "accuracy": {k: {kk: (None if vv is None else round(vv, 3)) for kk, vv in v.items()} for k, v in conf.items()},
            "detection_by_vector": {f"{v}|{n}": f"{c}/{t}" for (v, n), (c, t) in vec_stats.items()},
            "benchmark": bench_rows,
            "srr": {"original_bytes": raw_bytes, "stored_bytes": stored_bytes, "srr_pct": round(srr, 4)},
            "security_comparison": sec_report,
            "blockchain_immutability": imm_report,
            "forensic_evidence_reliability": forensic_report,
        }
        e1, e2 = st.columns(2)
        e1.download_button("📦 Metrics (.json)", json.dumps(report, indent=2), f"evaluation_N{n_records}_{ts}.json", "application/json", use_container_width=True)
        e2.download_button("📊 Benchmark (.csv)", pd.DataFrame(bench_rows).to_csv(index=False) if bench_rows else "", f"benchmark_N{n_records}_{ts}.csv", "text/csv", use_container_width=True, disabled=not bench_rows)

    st.divider()
    nav_col1, _, nav_col2 = st.columns([1, 3, 1])
    with nav_col1:
        st.button("⬅️ Back: Step 4", use_container_width=True, on_click=go_to_step, args=(3,))
    with nav_col2:
        st.button("🔄 Back to Step 1", use_container_width=True, on_click=go_to_step, args=(0,))
