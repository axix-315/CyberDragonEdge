# Edge Automation Workflows (Core-independent)

This document covers recurring Edge-side automation for rule tuning, inventory governance, and scoring calibration.

## L6 Rule tuning and FP budget workflows

- False-positive family budgets: `config/fp_budgets.yaml`
- Suppression retuning from scored telemetry:

```bash
PYTHONPATH=. .venv/bin/python scripts/retune_suppression_profile.py \
  --hours 168 \
  --labels-csv data/scoring_labels.csv \
  --suppression-yaml config/suppression.yaml \
  --output-yaml config/suppression.tuned.yaml
```

## L4 Inventory governance workflows

- Review-due reminder artifact:

```bash
PYTHONPATH=. .venv/bin/python scripts/inventory_review_due_report.py \
  --inventory-yaml config/asset_inventory.yaml \
  --within-days 14 \
  --output-json data/inventory_review_due.json
```

- Drift ticket artifact (requires observed assets JSON, e.g. dashboard API dump):

```bash
PYTHONPATH=. .venv/bin/python scripts/inventory_drift_ticket.py \
  --inventory-yaml config/asset_inventory.yaml \
  --observed-assets-json data/observed_assets.json \
  --output-json data/inventory_drift_ticket.json
```

## L8/L9 ongoing calibration loop automation

```bash
PYTHONPATH=. .venv/bin/python scripts/append_scoring_labels_from_events.py --hours 24
PYTHONPATH=. .venv/bin/python scripts/run_scoring_calibration_cycle.py --hours 168 --run-advisor
```

## Run all recurring automations

```bash
PYTHONPATH=. .venv/bin/python scripts/run_regular_edge_automation.py
```
