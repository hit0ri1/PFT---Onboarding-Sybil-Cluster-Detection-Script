# PFT - Onboarding Sybil Cluster Detection Script

Executable onboarding-analysis tool for Reward Integrity and Sybil Defense.

The script reviews wallet-linking, context-edit, and task-acceptance events, then flags suspicious clusters using time-window and behavior-based signals:

- shared network or device fingerprints during wallet connection bursts
- cloned context edit payloads across accounts
- repeated onboarding event sequences
- coordinated task acceptance bursts

## Run

```powershell
python scripts/onboarding_sybil_cluster.py --input data/sample_onboarding_events.json --output outputs/flagged_clusters.json
```

## Files

- `data/sample_onboarding_events.json` - sample onboarding dataset with wallet connections, context edits, and task acceptances.
- `scripts/onboarding_sybil_cluster.py` - runnable detector.
- `outputs/flagged_clusters.json` - generated structured findings.
- `discord_summary.md` - Discord-ready execution summary for `@goodalexander`.

## Output Shape

The output JSON contains:

- `run_metadata` - dataset path, event counts, and detector settings.
- `flagged_clusters` - suspicious account groups with confidence, score, contributing signals, wallets, tasks, IP prefixes, and event time range.
