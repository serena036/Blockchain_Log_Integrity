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

        # ---------- 4.13 ----------
        st.markdown("## Objective 4 — Reliability of Digital Evidence for Forensic Investigations")
        st.caption("Can an investigator trust the evidence? Checks whether tampering can be pinpointed, verified independently, and tied to a time and a submitter.")

        loc_rows, pr_rows = [], []
        if fx is not None:
            st.markdown("**A. Tamper localization accuracy** (which exact records were changed, found using Merkle proofs against the on-chain root)")
            loc_rows = [{"System": nm, "Trials": r["trials"], "Records edited / trial": r["k"],
                         "Exact localization %": r["exact"] / r["trials"] * 100,
                         "Missed tampered records": r["missed"], "False accusations": r["false_acc"]}
