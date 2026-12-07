import copy
import unittest
from unittest.mock import patch

from audit_ext import execution_lag
from audit_ext.common import PROJECT_ROOT, InputFailure


class ExecutionLagTests(unittest.TestCase):
    def test_exact_paired_deltas_and_all_windows(self):
        rows = []
        for window in ("full", "holdout"):
            for lag in (1, 2):
                row = {"strategy": "equal_weight_monthly", "cost_bps": 5.0, "window": window,
                       "execution_lag": lag, "start": "2020-01-02", "end": "2020-01-03"}
                row.update({metric: "0.100000" if lag == 1 else "0.090000" for metric in execution_lag.METRICS})
                rows.append(row)
        result = execution_lag.paired_rows(rows)
        self.assertEqual(len(result), 2)
        self.assertEqual({row["window"] for row in result}, {"full", "holdout"})
        self.assertTrue(all(row["cagr_delta_lag2_minus_lag1"] == "-0.010000" for row in result))
        with self.assertRaises(InputFailure):
            execution_lag.paired_rows(rows + [copy.deepcopy(rows[0])])

    def test_undefined_metric_delta_remains_undefined(self):
        base = {"strategy": "buy_and_hold_SPY", "cost_bps": 0.0, "window": "full", "start": "2020-01-02", "end": "2020-01-03",
                **{metric: "nan" for metric in execution_lag.METRICS}}
        result = execution_lag.paired_rows([{**base, "execution_lag": lag} for lag in (1, 2)])
        self.assertEqual(result[0]["calmar_delta_lag2_minus_lag1"], "nan")

    def test_frozen_output_refused_before_engine_runs(self):
        with patch.object(execution_lag, "load_adj_close") as loader, self.assertRaises(ValueError):
            execution_lag.run_experiment(PROJECT_ROOT / "results")
        loader.assert_not_called()


if __name__ == "__main__":
    unittest.main()
