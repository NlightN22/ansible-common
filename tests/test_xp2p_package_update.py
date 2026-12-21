from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_openwrt_update_verifies_pinned_release_when_feed_is_stale() -> None:
    tasks = (ROOT / "roles/xp2p_package_update/tasks/openwrt.yml").read_text(encoding="utf-8")

    assert "opkg upgrade xp2p" in tasks
    assert "xp2p_package_update_openwrt_feed_version" in tasks
    assert "xp2p_package_update_openwrt_sha256" in tasks
    assert "sha256sum -c -" in tasks
    assert "opkg install" in tasks
    assert "--max-time 300" in tasks
