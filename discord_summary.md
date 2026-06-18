@goodalexander Reward Integrity onboarding Sybil scan is ready for review.

Dataset: `data/sample_onboarding_events.json`
Events analyzed: 24 onboarding events across wallet connections, context edits, and task acceptances.

Execution:
```powershell
python scripts/onboarding_sybil_cluster.py --input data/sample_onboarding_events.json --output outputs/flagged_clusters.json
```

Current sample findings:
- `cluster_001`: 3 accounts, high confidence. Shared `/24`, shared device fingerprint, cloned context payload, same task accepted in a tight window, and repeated onboarding sequence.
- `cluster_002`: 3 accounts, high confidence. Shared `/24`, shared device fingerprint, cloned context payload, and overlapping task acceptance behavior.

Output: `outputs/flagged_clusters.json`

Suggested action: hold rewards for flagged accounts until manual review confirms whether the shared device/network/context patterns are legitimate.
