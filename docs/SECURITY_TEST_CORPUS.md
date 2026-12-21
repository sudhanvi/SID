# SID Security Test Corpus

The fixture corpus is a deterministic regression set for SID's core secrets/configuration rules and its infrastructure bonus pack.

## Layout

- tests/fixtures/vulnerable/ contains deliberately unsafe synthetic configurations.
- tests/fixtures/secure/ contains hardened counterparts.
- tests/fixtures/corpus.json declares each case and its expected rule IDs.
- tests/test_corpus.py runs the real scanner and checks exact findings.

Coverage includes source-code secrets, a Git-committed .env file, non-Git and untracked .env negative cases, missing .gitignore protection, environment variables missing from both the example template and deployment YAML, default-pack Docker :latest detection, plus GitHub Actions, Dockerfiles, Kubernetes and Terraform.

All credentials and infrastructure identifiers are synthetic. No real secrets should ever be used in a fixture. The .env file in the vulnerable fixture contains only a harmless placeholder value.

## Run

~~~bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
~~~

The corpus compares expected and actual unique rule IDs. An unexpected finding in a secure case is a false positive (FP); a missing expected finding is a false negative (FN); a matching expected finding is a true positive (TP). It prints precision and recall.

The committed corpus is a regression baseline, not a representative estimate of real-world production accuracy. It measures only the synthetic patterns in these fixtures. Expand it with reviewed, anonymised examples before making broad accuracy claims.

## Adding a case

1. Add a small directory under tests/fixtures/vulnerable/ or tests/fixtures/secure/.
2. Add the minimal configuration or source file needed to exercise a rule.
3. Add a manifest entry with the exact expected rule IDs.
4. Pair vulnerable cases with a secure equivalent where useful.
5. Run the full unit and corpus suite.
6. Review changes for false positives before enabling new rules in blocking mode.

Do not use real credentials, customer data, private hostnames or production infrastructure identifiers.
