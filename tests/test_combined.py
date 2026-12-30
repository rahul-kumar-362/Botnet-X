from unittest import TestCase

import numpy as np

from training import combined as c


class CombinedTest(TestCase):
    def test_unknown_recall_counts_only_unfamiliar(self):
        truth = np.array([0, 0, 1, 1, 1, 2, c.K, c.K, c.K, c.K, c.K + 1])
        pred = np.array([0, 1, 1, -1, -2, 1, -1, 0, 1, -2, -1])
        m = c.stats(truth, pred)
        self.assertEqual(m["unknown_recall"], 2 / 5)
        self.assertEqual(m["unknown_macro_recall"], (0.25 + 1) / 2)
        self.assertEqual(m["by_class"]["Bot"]["fp"], 2)
        self.assertEqual(m["benign_attack_fp"], 1)
        self.assertEqual(m["all_label_fp"]["Bot"], 3)
        self.assertEqual(m["by_class"]["Bot"]["precision"], 1 / 3)
        self.assertEqual(m["by_class"]["Bot"]["recall"], 1 / 3)
        self.assertIsNone(m["by_class"]["DDoS"]["precision"])
        self.assertEqual(m["by_class"]["DDoS"]["recall"], 0)
        self.assertEqual(m["unknown"][c.data.LABELS[c.K]]["ambiguous"], 1)

    def test_choice_precedes_test_and_uses_fixed_tie_break(self):
        a = {k: {"known_gated_macro_f1": 0.8, "benign_fpr": 0.1} for k in c.ARMS}
        self.assertEqual(c.choice(a), "cic")
        a["pooled"]["benign_fpr"] = 0.05
        self.assertEqual(c.choice(a), "pooled")
        a["augmented"]["known_gated_macro_f1"] = 0.81
        self.assertEqual(c.choice(a), "augmented")

    def test_decision_identity_catches_reordering(self):
        y = np.array([0, 0, 1, 2])
        a = c.stats(y, np.array([0, -1, 1, 2]))
        b = c.stats(y, np.array([-1, 0, 1, 2]))
        self.assertEqual(a["by_class"], b["by_class"])
        with self.assertRaisesRegex(ValueError, "differ"):
            c.verify(a, b)
