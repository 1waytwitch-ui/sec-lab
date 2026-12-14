# Security Assessment Methodology

SEC LAB is designed to distinguish observed security
risks from assessment uncertainty.

## SL-1 score

| Domain | Weight |
|---|---:|
| Vulnerabilities and updates | 30% |
| Windows protections | 25% |
| Integrity and persistence | 20% |
| Accounts and network exposure | 15% |
| Backup and resilience | 10% |

These weights are educational. Only the strongest supported penalty in each domain counts. A confirmed critical finding caps the result at 39.

## Assessment confidence

Assessment confidence is evaluated separately from
the security score.

Incomplete coverage must not be interpreted as
evidence of security.

## Principles

- No automatic restrictions
- No unsupported security guarantees
- No artificial inflation of vulnerability coverage
- No assumption that a vulnerability proves compromise
- Proportionate recommendations for sensitive operations

Eleven SL-1 assertions passed in the reference tests. See [method and thresholds (FR)](../Methode.md) and [synthetic tests](../ScoreTests.ps1).
