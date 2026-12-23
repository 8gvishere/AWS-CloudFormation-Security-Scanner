from evaluation.run_evaluation import evaluate


def test_fixture_corpus_all_expected_outcomes():
    stats = evaluate()
    assert stats["cases"] == 72
    assert stats["mismatches"] == []
