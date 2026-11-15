# Timestamp Validation A/B Experiment

## Objective
Compare original and patched SIEM ingestion behavior using identical JSONL input.

## Input
- File: input.jsonl
- Events: 4
- Content: one valid timezone-aware timestamp, one timezone-naive timestamp, one missing timestamp, and one malformed timestamp.
- File size: 337 bytes
- SHA-256: 1C12EC95B4483EADA5BA79F083C61A4516F0254FA2391AC45AE004E1A9A174ED

## Results

| Measure | Original | Patched v2 |
|---|---:|---:|
| Source events ingested | 4 | 4 |
| Invalid timestamp cases | 3 | 3 |
| Invalid timestamp markers | 0 | 3 |
| Ingestion errors | 0 | 3 |
| Total database rows | 4 | 7 |
| Checkpoint | 337 bytes | 337 bytes |
| Batch completed | Yes | Yes |

## Interpretation
The original implementation retained all four source events but did not report timestamp-related errors. The patched implementation retained all four source events and added one error.invalid_timestamp marker for each of the three problematic timestamps. Both implementations completed ingestion and advanced the checkpoint to the end of the input file.

## Experimental Environment
- Original source: HyShield-Development/python-siem
- Patched source: HyShield-Development-patched-v2/python-siem
- Original temporary database: hyshield_ab_original.db
- Patched temporary database: hyshield_ab_patched.db
- Both runs used the same input file.
- Existing project databases were not used for this comparison.

## Scope and Limitations
This is a controlled four-event functional test. It demonstrates timestamp anomaly reporting and continued ingestion for these test cases. It does not establish large-scale detection rates, performance improvements, or behavior on every possible malformed input.

The test input is synthetic and must not be represented as the original Cowrie research trace.