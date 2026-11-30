raw_bytes = ing["raw_csv_bytes"]
        srr = (raw_bytes - stored_bytes) / max(raw_bytes, 1) * 100
        m5.metric("SRR", f"{srr:.2f}%", f"{raw_bytes:,} B → {stored_bytes} B")

        # ---------- Objective 1: Detection Accuracy ----------
        st.markdown("## Objective 1 — Detection Accuracy")
        st.markdown("### Integrity Verification Accuracy")
        acc_df = pd.DataFrame(conf).T[["TP", "TN", "FP", "FN", "Accuracy %", "Detection %"]]
        st.dataframe(acc_df.style.format({"Accuracy %": "{:.2f}", "Detection %": "{:.2f}"}, na_rep="—"), use_container_width=True)
        if acc_df["Accuracy %"].notna().any():
            st.bar_chart(acc_df[["Accuracy %"]].dropna().astype(float), height=200)
        st.caption("Accuracy = (TP+TN)/(TP+TN+FP+FN). Includes Step 3, Step 4 and suite runs.")

        st.markdown("### Tampering Detection Rate by Modification Vector")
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
            st.info("Click **Run Evaluation Suite** or run attacks in Step 3.")

        # ---------- 4.12 Blockchain immutability / 4.13 Forensic evidence reliability ----------
        st.markdown("## Objective 2 — Blockchain Immutability")
        st.markdown("### Smart Contract Immutability Tests")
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
                    "immutability": run_immutability_tests(w3, contract, s, owner, attacker_account, n_records),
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
            st.info("Click **Run Immutability & Forensic Tests** to attack the contract and test forensic evidence on your data.")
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


        # ---------- Objective 3: Processing Overhead ----------
        st.markdown("## Objective 3 — Processing Overhead")
        if bench_rows:
            bdf = pd.DataFrame(bench_rows)
            bdf.index = [f"N={n}" for n in bdf["N"]]

            st.markdown("### BLAKE3 Hash Generation Time")
            st.line_chart(bdf[["b_hash_ms", "file_b_ms", "k_hash_ms"]].rename(columns={
                "b_hash_ms": "BLAKE3 (per-record + tree)", "file_b_ms": "BLAKE3 (whole file)", "k_hash_ms": "Keccak-256 (ref)"}), height=240)

            st.markdown("### Integrity Verification Time")
            st.bar_chart(bdf[["v_hash_ms", "v_query_ms", "v_cmp_ms"]].rename(columns={
                "v_hash_ms": "1. Compute BLAKE3", "v_query_ms": "2. Query contract", "v_cmp_ms": "3. Compare"}), height=240)
            st.caption("Stacked = total verification time per log size. Sizes below full N are timing-only (compared against the full-batch root).")

            st.markdown("### CPU and Memory Consumption")
            cc1, cc2 = st.columns(2)
            with cc1:
                if psutil is None:
                    st.info("Install `psutil` to show CPU usage.")
                else:
                    st.markdown("**CPU % (hashing vs verification)**")
                    st.line_chart(bdf[["cpu_hash", "cpu_verify"]].rename(columns={"cpu_hash": "Hashing", "cpu_verify": "Verification"}), height=220)
            with cc2:
                st.markdown("**Peak memory MB (hashing vs verification)**")
                st.line_chart(bdf[["mem_hash_mb", "mem_verify_mb"]].rename(columns={"mem_hash_mb": "Hashing", "mem_verify_mb": "Verification"}), height=220)
            st.caption("CPU is process-wide (includes Streamlit); memory is peak Python allocation via tracemalloc.")
        else:
            st.info("Click **Run Evaluation Suite** to generate hash time, verification time and CPU/memory results for Processing Overhead.")
            bdf = None

        st.markdown("### Storage Footprint Reduction Ratio (SRR)")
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
        st.markdown("### Additional Security Comparison (Supporting Analysis)")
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
