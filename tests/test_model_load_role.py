from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_model_load_hides_resolved_model_values() -> None:
    tasks = (ROOT / "roles/model_load/tasks/main.yml").read_text(encoding="utf-8")

    for task_name in (
        "Load architecture model fragments",
        "Collect architecture model fragments",
        "Publish architecture model",
    ):
        task = tasks.split(f"- name: {task_name}", 1)[1].split("\n- name:", 1)[0]
        assert "no_log: true" in task
