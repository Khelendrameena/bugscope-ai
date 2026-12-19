"""Laya scorer tests with a mocked agent (no model download in tests)."""
import asyncio

from bugscope.models import Endpoint
from bugscope.scoring.base import VULN_CLASSES
from bugscope.scoring.heuristic import HeuristicScorer
from bugscope.scoring.laya import QUESTIONS, LayaScorer, endpoint_text


class FakeAgent:
    """Mimics the real Laya predict() shape: {"answers": {q: {"noul": p}}}."""

    def __init__(self, probs=None, fail=False):
        self.probs = probs or {v: 0.1 for v in VULN_CLASSES}
        self.fail = fail
        self.calls = []

    def predict(self, state, questions, max_len=None):
        self.calls.append((state, questions))
        if self.fail:
            raise RuntimeError("model exploded")
        return {"answers": {q: {"type": "noul", "noul": self.probs[q]}
                            for q in questions}}


def ep():
    return Endpoint(url="https://t.com/api/users/123", method="GET",
                    params=["id"], source="js")


def test_questions_cover_six_classes_as_noul():
    assert set(QUESTIONS) == set(VULN_CLASSES)
    assert all(q["type"] == "noul" and "`body`" in q["instructions"]
               for q in QUESTIONS.values())


def test_endpoint_text_has_signals():
    t = endpoint_text(ep())
    assert "/api/users/123" in t and "GET" in t and "id" in t


def test_laya_blend_60_40():
    agent = FakeAgent({**{v: 0.1 for v in VULN_CLASSES}, "idor": 0.9})
    s = LayaScorer(agent=agent, verbose=False)
    r = asyncio.run(s.score([ep()]))[0]
    heur = HeuristicScorer()._score_one(ep()).scores["idor"]
    assert r.scores["idor"] == round(0.6 * 0.9 + 0.4 * heur, 4)
    assert r.top_vuln == "idor"
    assert s.engine == "laya" and s.fallback_count == 0
    # Real API shape used: text state under "body", typed questions
    state, questions = agent.calls[0]
    assert "body" in state and set(questions) == set(VULN_CLASSES)


def test_model_loaded_once():
    loads = []

    def loader(model_id, device):
        loads.append((model_id, device))
        return FakeAgent()

    s = LayaScorer(loader=loader, verbose=False)
    asyncio.run(s.score([ep(), ep(), ep()]))
    asyncio.run(s.score([ep()]))
    assert len(loads) == 1


def test_load_failure_falls_back_to_heuristic():
    def loader(model_id, device):
        raise ImportError("No module named 'laya'")

    s = LayaScorer(loader=loader, verbose=False)
    r = asyncio.run(s.score([ep()]))[0]
    heur = asyncio.run(HeuristicScorer().score([ep()]))[0]
    assert r.scores == heur.scores and r.top_vuln == "idor"
    assert s.engine == "heuristic-fallback" and "laya" in s.error


def test_predict_failure_falls_back_per_endpoint():
    s = LayaScorer(agent=FakeAgent(fail=True), verbose=False)
    r = asyncio.run(s.score([ep()]))[0]
    assert r.top_vuln == "idor"          # heuristic answer, scan did not crash
    assert s.fallback_count == 1


def test_missing_answers_use_heuristic_for_those_classes():
    class Partial:
        def predict(self, state, questions, max_len=None):
            return {"answers": {"idor": {"noul": 1.0}}}

    s = LayaScorer(agent=Partial(), verbose=False)
    r = asyncio.run(s.score([ep()]))[0]
    heur = HeuristicScorer()._score_one(ep()).scores
    assert r.scores["xss"] == heur["xss"]
    assert r.scores["idor"] > heur["idor"]


def test_empty_and_ranking():
    s = LayaScorer(agent=FakeAgent(), verbose=False)
    assert asyncio.run(s.score([])) == []
    eps = [Endpoint(url="https://t.com/blog/hello", source="crawl"),
           Endpoint(url="https://t.com/api/admin/users/1", method="DELETE",
                    params=["id"], source="js")]
    r = asyncio.run(s.score(eps))
    assert r[0].url == "https://t.com/api/admin/users/1"
