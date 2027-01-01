# Workspace Security fixtures

These files are upstream test fixtures copied verbatim so the parser tests run
offline against the exact report shapes of the pinned scanner versions. They
are not real findings from this workspace.

| File | Upstream source at the pinned tag | Upstream license |
| --- | --- | --- |
| `foxguard-native-report-v1.json` | `0sec-labs/foxguard` `v0.14.2` — `tests/contracts/native-report-v1.json` | Apache-2.0 |
| `gitleaks-report.json` | `gitleaks/gitleaks` `v8.30.1` — `testdata/expected/report/json_simple.json` | MIT |

Raw URLs:

- https://raw.githubusercontent.com/0sec-labs/foxguard/v0.14.2/tests/contracts/native-report-v1.json
- https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.1/testdata/expected/report/json_simple.json

`gitleaks-report.json` intentionally contains upstream placeholder secret text
(`"Secret": "a secret"`). One parser test asserts that this value never reaches
the normalized finding objects.
