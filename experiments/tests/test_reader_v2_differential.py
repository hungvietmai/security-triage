"""Reader v2 never returns a known argument split that a JavaScript parser does not read.

The generated corpus of `experiments/reader_v2_differential.py` (deterministic seed) is read by
the JavaScript sink reader v2 of the default profile and parsed by the pinned `@babel/parser` in
eight configurations (`script`/`module` x no plugin, jsx, typescript, typescript+jsx). Where v2
returns known arguments they must equal the parser's in every configuration that parses the text;
uncertain calls stay located with `arguments_unknown`. See docs/plans/app-completion-cf10.md
section 13. Skipped only when node or the locator's npm dependencies are absent.
"""

from __future__ import annotations

import unittest

from experiments import reader_v2_differential as differential

SEED = 20261215
SIZE = 5000
# Readings of reader v1 (and of v2 c8b7776b) that a parser does not share: the check must see them.
KNOWN_DEFECTS = [
    "cp.exec(`${a + '`,`'}`)",
    'cp.exec("ls", /* c */)',
    "cp.exec(new Map<string, number>(), done)",
]


@unittest.skipIf(differential.parser_available() is not None, differential.parser_available())
class ReaderV2DifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from app.triage.sinks_javascript_v2 import read_javascript_sink_output_v2

        cls.corpus = differential.generated_corpus(SEED, SIZE)
        cls.rows = differential.run_texts(
            [text for _, text in cls.corpus], read_javascript_sink_output_v2
        )
        for (feature, _), row in zip(cls.corpus, cls.rows, strict=True):
            row["feature"] = feature
        cls.summary = differential.summarize(cls.rows)

    def test_no_known_split_differs_from_the_parser(self) -> None:
        different = [
            (row["text"], row["reading"].get("args"), row["differing_configs"])
            for row in self.rows
            if row["category"] == "known_different"
        ]
        self.assertEqual(different[:5], [])
        self.assertEqual(self.summary["counts"]["known_different"], 0)

    def test_a_call_v2_leaves_out_is_left_out_by_reader_v1_too(self) -> None:
        """v2 leaves out a call only where no reading finds its callee (here, a callee holding a
        comment, `cp /* c */ .exec`, whose arguments neither v1 nor the lexer can read)."""
        from app.triage.sinks_javascript import read_javascript_sink_output

        dropped = [row["text"] for row in self.rows if row["category"] == "dropped"]
        self.assertGreater(len(dropped), 0)
        for text in dropped:
            with self.subTest(text=text):
                reading = differential.reader_reading(text, read_javascript_sink_output)
                self.assertEqual(reading["status"], "dropped")

    def test_the_corpus_is_large_parsable_and_covers_every_feature_class(self) -> None:
        counts = self.summary["counts"]
        self.assertEqual(len(self.rows), SIZE)
        self.assertLessEqual(counts["parser_error"], SIZE * 0.15)
        self.assertGreaterEqual(counts["known_equal"], 1800)
        self.assertGreaterEqual(counts["unknown"], 1000)
        self.assertGreaterEqual(self.summary["dialect_ambiguous"], 10)
        for feature in differential.CLASSES:
            with self.subTest(feature=feature):
                found = self.summary["by_feature"][feature]
                parsed = sum(found.values()) - found["parser_error"]
                self.assertGreaterEqual(parsed, 150)
                self.assertGreaterEqual(found["known_equal"], 30)

    def test_the_check_sees_a_split_the_parser_does_not_share(self) -> None:
        from app.triage.sinks_javascript import read_javascript_sink_output

        rows = differential.run_texts(KNOWN_DEFECTS, read_javascript_sink_output)
        self.assertEqual([row["category"] for row in rows], ["known_different"] * 3)


if __name__ == "__main__":
    unittest.main()
