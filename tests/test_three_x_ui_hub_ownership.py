from pathlib import Path

APPLY = (Path(__file__).parents[1] / "roles/three_x_ui_hub/tasks/apply.yml").read_text(encoding="utf-8")


def test_hub_ownership_defaults_to_shared():
    assert "three_x_ui_star.ownership | default('shared')" in APPLY


def test_shared_hub_only_changes_own_clients():
    assert APPLY.count("when: three_x_ui_hub_ownership == 'owned'") == 2
    assert "three_x_ui_hub_ownership == 'owned' and" in APPLY
