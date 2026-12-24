from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
import pytest
from conftest import ISSUER, Keys, echo, token
from fastapi.testclient import TestClient

from airanis_gateway import config as config_mod
from airanis_gateway.app import create_app
from airanis_gateway.config import Config, OidcConfig, ProfileRules, Route
from airanis_gateway.limits import Limiter, Refusal, Rule, Taken

PARIS = ZoneInfo("Europe/Paris")


class Clock:
    def __init__(self, *when):
        self.now = datetime(*when, tzinfo=PARIS).timestamp()

    def __call__(self):
        return self.now


def ask(limiter, person="alice", profile="user", route="harness", path="/chat", method="POST"):
    return limiter.take(person, profile, route, path, method)


def test_minute_is_a_sliding_window_for_each_person():
    clock = Clock(2027, 1, 15, 12)
    limiter = Limiter([Rule("r", per_minute=2)], clock=clock)
    assert isinstance(ask(limiter), Taken)
    clock.now += 30
    assert isinstance(ask(limiter), Taken)
    refused = ask(limiter)
    assert refused == Refusal("minute", 2, 30)
    assert isinstance(ask(limiter, "bob"), Taken)
    clock.now += 30
    assert isinstance(ask(limiter), Taken) and isinstance(ask(limiter), Refusal)


def test_day_ends_at_midnight_and_survives_a_restart(tmp_path):
    clock, state = Clock(2027, 1, 15, 23), str(tmp_path / "sub" / "limits.sqlite3")
    rules = [Rule("r", per_day=2)]
    first = Limiter(rules, state, "Europe/Paris", clock)
    ask(first), ask(first)
    first.close()
    limiter = Limiter(rules, state, "Europe/Paris", clock)
    assert ask(limiter) == Refusal("day", 2, 3600)
    clock.now += 3600
    assert isinstance(ask(limiter), Taken)


def test_a_day_of_23_hours():
    limiter = Limiter([Rule("r", per_day=1)], zone="Europe/Paris", clock=Clock(2027, 3, 28, 0))
    ask(limiter)
    assert ask(limiter).retry_after == 23 * 3600


def test_month_and_the_longest_wait_is_told():
    clock = Clock(2027, 1, 31, 23)
    limiter = Limiter([Rule("r", per_minute=1, per_month=1)], zone="Europe/Paris", clock=clock)
    ask(limiter)
    assert ask(limiter) == Refusal("month", 1, 3600)
    clock.now += 3600
    assert isinstance(ask(limiter), Taken)


def test_what_is_refused_or_given_back_does_not_count():
    clock = Clock(2027, 1, 15, 12)
    limiter = Limiter([Rule("a", per_day=5), Rule("b", per_minute=1)], clock=clock)
    taken = ask(limiter)
    ask(limiter), ask(limiter)
    assert limiter.state("alice", "user")[0]["day"]["used"] == 1
    limiter.give_back(taken)
    assert limiter.state("alice", "user")[0]["day"]["used"] == 0


def test_rules_choose_routes_paths_methods_and_profiles():
    limiter = Limiter([Rule("r", route="harness", paths=["^/chat$"], methods=["post"], profiles=["child"], per_minute=1)])
    ask(limiter, profile="child")
    assert isinstance(ask(limiter, profile="child"), Refusal)
    for other in ({"profile": "user"}, {"path": "/chat/turns/1"}, {"method": "GET"}, {"route": "store"}):
        assert isinstance(ask(limiter, **{"profile": "child", **other}), Taken)


@pytest.mark.parametrize("bad", [{}, {"per_day": -1}, {"per_day": "10"}, {"per_minute": True}])
def test_a_rule_that_means_nothing_is_refused(bad):
    with pytest.raises(ValueError):
        Rule("r", **bad)


def gateway(rules, upstream=echo):
    cfg = Config(oidc=OidcConfig(issuer=ISSUER, audiences=["app"]), profiles=ProfileRules(child_groups=["kids"]), limits=rules,
                 routes=[Route("harness", "/api/harness", "http://harness", profiles=["user", "child"], child_allow=["^/chat$"])])
    return TestClient(create_app(cfg, keys=Keys(), transport=httpx.MockTransport(upstream)))


def test_over_the_limit_the_gateway_answers_429():
    gw = gateway([Rule("answers", route="harness", paths=["^/chat$"], per_day=1)])
    alice, kid = {"Authorization": token("alice")}, {"Authorization": token("sam", groups=["kids"])}
    assert gw.get("/api/harness/tools", headers=kid).status_code == 403
    assert gw.post("/api/harness/chat", headers=alice, json={}).status_code == 200
    r = gw.post("/api/harness/chat", headers=alice, json={})
    assert r.status_code == 429 and int(r.headers["retry-after"]) == r.json()["retry_after"] > 0
    assert "limit" in r.json()["detail"] and "$" not in r.json()["detail"]
    assert gw.get("/api/harness/tools", headers=alice).status_code == 200          # another path
    assert gw.post("/api/harness/chat", headers=kid, json={}).status_code == 200    # another person
    mine = gw.get("/auth/limits", headers=alice).json()["limits"]
    assert mine[0]["day"]["used"] == 1 and mine[0]["day"]["limit"] == 1
    assert gw.get("/auth/limits").status_code == 401


def test_a_service_that_is_down_uses_up_nothing():
    def down(request):
        raise httpx.ConnectError("down")
    gw = gateway([Rule("answers", per_day=1)], down)
    alice = {"Authorization": token("alice")}
    assert [gw.post("/api/harness/chat", headers=alice, json={}).status_code for _ in range(2)] == [502, 502]


def test_limits_are_read_from_the_file(tmp_path):
    f = tmp_path / "gateway.toml"
    head = '[routes.harness]\nprefix = "/api/harness"\nupstream = "http://h"\n[limits]\nstate = "x"\n[[limits.rules]]\nper_day = 3\n'
    f.write_text(head + 'route = "harness"\n')
    cfg = config_mod.load(str(f), {})
    assert cfg.limits[0].name == "rule-1" and cfg.limits[0].per_day == 3 and cfg.limits_state == "x"
    for wrong in ('route = "harnes"\n', 'profiles = ["kid"]\n'):
        f.write_text(head + wrong)
        with pytest.raises(ValueError):
            config_mod.load(str(f), {})
