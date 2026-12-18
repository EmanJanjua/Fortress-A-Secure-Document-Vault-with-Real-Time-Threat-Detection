# Module 14 – Audit Hash Chain

**Single-File Basic OOP Implementation:** `Module14_AuditHashChain.cs`

## Contents
- `HashChainVerificationResult` — stores whether the chain is valid, how many entries were checked, and the exact tampered `LogId` if mismatch occurs.
- `AuditHashChainCalculator` — beginner-friendly SHA-256 canonical chaining calculator linking each audit row's `PrevHash` to the previous row's `EntryHash`.

## Workflow Followed (PDF Pages 9–10)
1. First record starts with 32 zero bytes (`GenesisPrevHash`).
2. Every subsequent record stores the previous entry's `EntryHash` inside `PrevHash`.
3. Any secret `UPDATE` or `DELETE` breaks `PrevHash`/`EntryHash` verification and pinpoints the exact tampered entry.
