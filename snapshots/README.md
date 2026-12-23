# Generated query snapshots

These manifests freeze the generated SPL and KQL currently accepted by CI.
`scripts/convert_rules.py` regenerates conversions and does not refresh either
snapshot.

## KQL

`snapshots/kql-manifest.json` stores the committed generated KQL for each rule.

```bash
python scripts/check_kql.py --check
```

The check regenerates KQL with the pinned Kusto backend, compares both the
regenerated queries and `conversions/kql/` to the snapshot, and evaluates each
query against the synthetic true-positive and near-miss fixtures with the
bounded offline evaluator in `scripts/kql_eval.py`. That evaluator covers only
the filter subset this repository emits. It is not a full KQL engine.

Refresh the snapshot only after reviewing an intentional conversion change:

```bash
python scripts/convert_rules.py
python scripts/check_kql.py --update-snapshot
```

`--update-snapshot` refuses to write if committed KQL is stale relative to the
current backend output.

## SPL

The matching SPL snapshot lives in `snapshots/spl-manifest.json` and is checked
with `python scripts/check_spl.py --check`. Update it with
`python scripts/check_spl.py --update-snapshot`.
