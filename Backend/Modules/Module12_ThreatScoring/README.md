# Module 12 – Threat Scoring
**Author / Contributor:** Zunaisha Tahir
**Single-File Basic OOP Implementation:** `Module12_ThreatScoring.cs`

## Contents
- `ThreatScorePolicy` — beginner-friendly scoring rules:
  - Caps score between `0` and `100`
  - Classifies `Normal` (`0..39`), `Suspicious` (`40..69`), and `Critical` (`70+`)
  - Determines automatic account lock triggers while keeping Super User accounts protected
  - Supports periodic score decay when idle (`ReducePoints`)

## Database Tables, Procedures & Triggers Used
- `dbo.ThreatRules`, `dbo.Users`, `dbo.sp_DecayThreatScores`, `dbo.TR_EnforceThreatLockout`
