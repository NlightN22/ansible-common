from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_openwrt_common_supports_package_only_bootstrap():
    defaults = (ROOT / "roles/openwrt_common/defaults/main.yml").read_text()
    tasks = (ROOT / "roles/openwrt_common/tasks/main.yml").read_text()

    for variable in (
        "openwrt_manage_identity",
        "openwrt_manage_root_shell",
        "openwrt_manage_healthcheck_script",
    ):
        assert variable in defaults
        assert variable in tasks


def test_package_tasks_are_not_gated_by_identity_management():
    tasks = (ROOT / "roles/openwrt_common/tasks/main.yml").read_text()
    package_section = tasks[tasks.index("- name: Update OpenWrt package index"):tasks.index("- name: Read current OpenWrt root shell")]

    assert "openwrt_manage_identity" not in package_section
    assert "openwrt_manage_root_shell" not in package_section
    assert "openwrt_manage_healthcheck_script" not in package_section
