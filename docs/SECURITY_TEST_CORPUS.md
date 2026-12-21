# SID Security Test Corpus

The fixture corpus is a deterministic regression set for SID's static configuration checks. It contains paired, synthetic examples for GitHub Actions, Dockerfiles, Kubernetes manifests and Terraform.

## Layout

- `tests/fixtures/vulnerable/` contains deliberately unsafe configurations.
- `tests/fixtures/secure/` contains hardened counterparts for the same technology areas.
- `tests/fixtures/corpus.json` declares each case and the exact expected rule IDs.
- `tests/test_corpus.py` runs the real scanner against each fixture directory.

All hostnames, tokens and resource names in fixtures are fictional. Do not copy the vulnerable examples into a production environment.

## Run

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

The corpus test compares the expected finding IDs with the actual unique rule IDs for every case. An unexpected finding in a secure case is a false positive (FP); a missing expected finding in a vulnerable case is a false negative (FN). A matching expected finding is a true positive (TP).

The test prints aggregate precision and recall:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)

The committed corpus is a regression baseline, not a representative estimate of real-world production accuracy. Its results measure only the synthetic patterns in these fixtures. Expand it with reviewed, anonymised examples from real configurations before making broad accuracy claims.

## Adding a case

1. Add a new case directory under `tests/fixtures/vulnerable/` or `tests/fixtures/secure/`.
2. Add the minimal configuration file(s) needed to exercise the rule.
3. Add a manifest entry in `tests/fixtures/corpus.json` with the exact expected rule IDs.
4. Add a paired secure or vulnerable example where useful.
5. Run the full unit and corpus suite locally.
6. Review any changed detection behaviour for false positives before merging.

A fixture should be small, isolated, reproducible and accompanied by a clear expected result. Do not use real credentials, customer data, private hostnames or production infrastructure identifiers.
