# SchedWitness codelab

Audit your QNX 8.0 kernel trace before trusting the diagnosis.

Allow about eight minutes. Start SchedWitness using the [host instructions](README.md). Every bundled example is synthetic.

1. Import `evidence/scenarios/normal.txt` as the baseline and `evidence/scenarios/degraded.txt` as the candidate. Set both origins to **Synthetic**. Enable sequential export IDs for these fixtures and confirm the workload and thread mapping. Run **Analyze trace** with a 925 µs scheduling budget and 200 µs p95 tolerance.
2. Compare the observed 320 waits in each capture. The p95 changes from 496 to 796 µs. Select **Show confirming events** on CPU 0 and read the READY and RUNNING records behind the confirming windows. Describe the change as scheduling wait elevation.
3. Run **Isolated waits** and open **Evidence 85–90**. Then run **Transient burst** and open **Evidence 131–148**. Identify the eight elevated waits and the following recovery pair.
4. Run **Compromised trace**. Inspect the quarantine and the withheld comparison. Open **Evidence 10–12** and find the explicit DROPPED event. Explain why the remaining valid observations can be retained even though the comparison abstains.
5. Export JSON. Inspect `candidate.trace_integrity`, `candidate.evidence_ledger` and `comparison`. Match the report's candidate hash against the original file for the manually imported demonstration.

```sh
shasum -a 256 evidence/scenarios/degraded.txt
python3 -B verify_demo.py
```

For a real capture, follow the QNX 8.0 export instructions in the [README](README.md), label its provenance and certify comparability only after checking workload, capture configuration and thread roles. Recapture an affected interval when the original trace cannot establish clock or buffer continuity.
