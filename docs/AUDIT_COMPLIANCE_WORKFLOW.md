# Audit and Compliance Workflow

This workflow adds tamper-evident verification for `logs/audit.jsonl` and produces a control-mapped compliance report.

## 1) Verify audit hash chain

```bash
cd /home/axtech/Documents/CyberDragon
source .venv/bin/activate
PYTHONPATH=. python scripts/verify_audit_hash_chain.py --audit-log logs/audit.jsonl
```

Strict mode (fails when legacy lines without hash fields are present):

```bash
PYTHONPATH=. python scripts/verify_audit_hash_chain.py --audit-log logs/audit.jsonl --strict
```

## 2) Generate compliance mapping report

```bash
PYTHONPATH=. python scripts/generate_compliance_report.py \
  --audit-log logs/audit.jsonl \
  --controls-yaml config/compliance_controls.yaml \
  --output-json data/compliance_report.json
```

The report includes:
- hash-chain validity and failures
- action counts from audit evidence
- per-control pass/fail and matched evidence

## 3) Customize control mapping

Edit `config/compliance_controls.yaml`:
- `id`: control identifier
- `title`: human-readable name
- `required_actions`: audit actions expected for control evidence
- `minimum_events`: minimum total matched events required
