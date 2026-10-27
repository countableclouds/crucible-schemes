import unittest
from crucible_schemes.comparison import evaluate, vector


class ComparisonTests(unittest.TestCase):
    def test_dominance_requires_no_regressions_in_every_selected_metric(self):
        keys = ["public_key_bytes", "encapsulate_ns"]
        a = dict(zip(keys, [10, 20])); b = dict(zip(keys, [11, 20]))
        self.assertEqual(evaluate(a, b, keys, "p", "p")["result"], "a-dominates")
        b["encapsulate_ns"] = 19
        self.assertEqual(evaluate(a, b, keys, "p", "p")["result"], "tradeoff")
        self.assertEqual(evaluate(a, a, keys, "p", "p")["result"], "equal")

    def test_missing_values_and_different_measurement_profiles_cannot_win(self):
        keys = ["public_key_bytes", "encapsulate_ns"]
        a = dict(zip(keys, [1, None])); b = dict(zip(keys, [100, 10]))
        self.assertEqual(evaluate(a, b, keys, "p", "p")["result"], "incomplete")
        a["encapsulate_ns"] = 1
        self.assertEqual(evaluate(a, b, keys, "p", "q")["result"], "incomparable-profiles")
        self.assertEqual(evaluate(a, b, ["public_key_bytes"], "p", "q")["result"], "a-dominates")

    def test_exact_large_integer_difference_is_preserved(self):
        n = 2**60
        a = {"public_key_bytes": {"type": "integer", "decimal": str(n)}}
        b = {"public_key_bytes": {"type": "integer", "decimal": str(n + 1)}}
        self.assertEqual(evaluate(a, b, list(a), None, None)["result"], "a-dominates")

    def test_invalid_metrics_and_nonfinite_values_are_rejected(self):
        for keys in ([], ["made-up"], ["public_key_bytes"] * 2):
            with self.assertRaises(ValueError):
                evaluate({}, {}, keys, "p", "p")
        for value in (-1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                evaluate({"public_key_bytes": value}, {}, ["public_key_bytes"], "p", "p")

    def test_incomplete_samples_do_not_supply_a_performance_value(self):
        p = {"sizes_bytes": {"public_key": 800, "ciphertext": 768, "private_key": 1632}, "setup": {"delivery_bytes": 0}}
        r = {"computation": {"keygen": {"complete": False, "duration_ns": {"median": 1}}},
             "initialization_ns": [1], "profile": {"sampling": {"workers": 5}}}
        v = vector(p, r)
        self.assertIsNone(v["keygen_ns"])
        self.assertIsNone(v["initialization_ns"])
        self.assertEqual(v["public_key_bytes"], 800)


if __name__ == "__main__":
    unittest.main()
