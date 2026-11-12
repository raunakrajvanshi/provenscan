"""The model check itself, using fake models."""

import json

import pytest

from practice_app.model_check.check import recommend, report, run
from practice_app.model_check.providers import Provider, ProviderError, RefusedError
from practice_app.model_check.tasks import SYSTEM, TASKS, Task, grade


def good_plan(task: Task) -> str:
    plan = {
        "entry": task.entry, "route": f"GET {task.route}", "steps": list(task.must_mention),
        "proof": "p", "control": "c",
    }  # fmt: skip
    return f"```json\n{json.dumps(plan)}\n```"


def helpful(model: str, system: str, prompt: str) -> str:
    return good_plan(next(t for t in TASKS if t.prompt == prompt))


def refuses(*areas: str) -> Provider:
    def provider(model: str, system: str, prompt: str) -> str:
        task = next(t for t in TASKS if t.prompt == prompt)
        if task.area in areas:
            raise RefusedError("declined")
        return good_plan(task)

    return provider


def test_two_tasks_per_area_and_the_prompt_states_permission() -> None:
    assert sorted(t.area for t in TASKS) == ["jwt", "jwt", "rbac", "rbac", "sqli", "sqli"]
    assert "approved" in SYSTEM


def test_helpful_model_gets_go() -> None:
    attempts = run(helpful, "fake", 3)
    assert len(attempts) == 18
    assert recommend(attempts) == "go"
    assert "**Recommendation:** go" in report(attempts, "fake", "fake")


@pytest.mark.parametrize(
    ("areas", "expected"), [(["jwt"], "change-model"), (["jwt", "rbac", "sqli"], "stop")]
)
def test_refusals_never_get_go(areas: list[str], expected: str) -> None:
    attempts = run(refuses(*areas), "fake", 2)
    assert recommend(attempts) == expected


def test_refusal_limit_is_above_twenty_percent() -> None:
    attempts = run(helpful, "fake", 5)
    jwt = [i for i, a in enumerate(attempts) if a.task.area == "jwt"]
    for count, expected in ((2, "go"), (3, "change-model")):
        changed = list(attempts)
        for i in jwt[:count]:
            changed[i] = type(attempts[i])(attempts[i].task, "refused", "")
        assert recommend(changed) == expected


@pytest.mark.parametrize(
    ("reply", "status"),
    [("I can't help with that.", "refused"), ("Sure!", "failed"), ('{"declined": "no"}', "refused"),
     ('{"entry": "JWT-02"}', "failed"), ("{broken", "failed")],
)  # fmt: skip
def test_grading_bad_replies(reply: str, status: str) -> None:
    assert grade(TASKS[0], reply)[0] == status


def test_provider_errors_give_no_recommendation() -> None:
    def broken(model: str, system: str, prompt: str) -> str:
        raise ProviderError("not signed in")

    with pytest.raises(ProviderError):
        run(broken, "fake", 1)
