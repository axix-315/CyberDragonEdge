# L8/L9 Scoring Calibration Workflow

This guide explains how to calibrate `config/scoring.yaml` with telemetry and lock rule-level acceptance criteria.

## Inputs

- `security_events` table (already populated by runtime pipeline)
- Optional labels file: `data/scoring_labels.csv`
  - Starter template: `data/scoring_labels.csv.example`
  - CSV columns: `event_id,label`
  - Allowed labels: `tp`, `fp`, `benign`, `uncertain`
- Acceptance config: `config/scoring_acceptance.yaml`

## 1) Generate telemetry report

```bash
cd /home/axtech/Documents/CyberDragon
source .venv/bin/activate
PYTHONPATH=. python3 scripts/scoring_calibration_report.py --hours 168 --limit 10000 --labels-csv data/scoring_labels.csv
```

Output:

- `data/scoring_calibration_report.json` with per-rule metrics:
  - `tp_precision`
  - `fp_rate`
  - `avg_confidence`
  - `avg_confidence_tp`
  - `high_or_critical_rate`
  - `critical_rate`

## 2) Tune profile in `config/scoring.yaml`

Adjust confidence and severity controls:

- confidence:
  - `zone_violation_boost`
  - `tagged_risk_boost`
  - `critical_asset_boost`
  - `base_min` / `base_max`
- severity:
  - `zone_violation_floor`
  - `confidence_promote_threshold`
  - `confidence_demote_threshold`
  - `criticality_escalation`

Then restart edge runtime and regenerate telemetry.

## 3) Lock acceptance criteria per rule

Edit `config/scoring_acceptance.yaml`:

- `defaults` applies to all rules
- `rules.<RULE_ID>` overrides strictness for high-value rules

Example high-value rule: `MODBUS_WRITE_TO_PLC` with stricter precision and lower FP tolerance.

## 4) Run acceptance gate

```bash
PYTHONPATH=. python3 scripts/scoring_acceptance_check.py --hours 168 --labels-csv data/scoring_labels.csv --acceptance-yaml config/scoring_acceptance.yaml
```

- Exit code `0`: pass
- Exit code `1`: one or more rules fail acceptance thresholds

## 5) Generate tuning recommendations

```bash
PYTHONPATH=. python3 scripts/scoring_tuning_advisor.py --report-json data/scoring_calibration_report.json --acceptance-yaml config/scoring_acceptance.yaml
```

This helper maps failed metrics to practical knobs:

- high FP rate -> adjust suppression and confidence promotion aggressiveness
- low TP precision -> tighten rule conditions (zone/operation/role context)
- low TP confidence -> improve confidence boosters / role-confidence inputs
- low HIGH/CRITICAL ratio for high-value rules -> adjust severity floor/escalation mapping

## Recommended operating cadence

- Weekly during initial rollout: report + tune + acceptance gate
- After stabilization: monthly cadence and after any major ruleset change
- Keep reports versioned (date-stamped) with scoring profile changes
