"""Panel credentials must enrich one intent without changing sibling endpoints."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("client_endpoint", ROOT / "plugins/filter/three_x_ui_client.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


@pytest.fixture
def model():
    return {
        "id": "relay", "panel": {"inbound_id": 1, "protocol": "trojan"},
        "endpoint": {"host": "relay.example.test", "port": 443, "sni": "relay.example.test"},
        "clients": [{"host": "router-a", "email": "client@example.test"}],
    }


@pytest.fixture
def intent():
    return {"tag": "proxy-relay", "source": "three_x_ui:relay", "state": "present", "allow_insecure": False}


def inbounds(password, email="client@example.test"):
    return [{"id": 1, "protocol": "trojan", "settings": json.dumps({"clients": [
        {"email": email, "password": password, "enable": True},
        {"email": "unrelated@example.test", "password": "unrelated-secret"},
    ]})}]


def test_selected_credential_and_link_encoding(model, intent):
    original = deepcopy(intent)
    secret = "p@ss/'word?&=#"
    result = module.three_x_ui_client_endpoint(intent, model, inbounds(secret), "router-a")
    assert intent == original
    assert result["tag"] == intent["tag"]
    assert result["password"] == secret
    assert not result["replace"]
    assert not result["allow_insecure"]
    link = urlsplit(result["link"])
    assert unquote(link.username) == secret
    assert unquote(link.fragment) == "client@example.test"
    assert parse_qs(link.query)["sni"] == ["relay.example.test"]


def test_missing_or_duplicate_clients_fail_without_exposing_credentials(model, intent):
    payload = inbounds("must-not-leak", email="missing@example.test")
    with pytest.raises(Exception) as failure:
        module.three_x_ui_client_endpoint(intent, model, payload, "router-a")
    assert "must-not-leak" not in str(failure.value)
    model["clients"].append(deepcopy(model["clients"][0]))
    with pytest.raises(Exception):
        module.three_x_ui_client_endpoint(intent, model, inbounds("secret"), "router-a")


def test_protocol_mismatch_and_disabled_client_fail_closed(model, intent):
    payload = inbounds("secret")
    payload[0]["protocol"] = "vless"
    with pytest.raises(Exception, match="Trojan"):
        module.three_x_ui_client_endpoint(intent, model, payload, "router-a")
    payload = inbounds("secret")
    settings = json.loads(payload[0]["settings"])
    settings["clients"][0]["enable"] = False
    payload[0]["settings"] = settings
    with pytest.raises(Exception, match="disabled"):
        module.three_x_ui_client_endpoint(intent, model, payload, "router-a")


def test_shared_api_role_only_logs_in_and_reads_selected_inbound(tmp_path, model, intent):
    calls = []
    secret = "selected-panel-secret"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *arguments):
            pass

        def do_POST(self):
            calls.append(("POST", self.path))
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "session=test-session; Path=/")
            self.end_headers()
            self.wfile.write(b'{"success":true}')

        def do_GET(self):
            calls.append(("GET", self.path))
            assert self.headers.get("Cookie") == "session=test-session"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"success": True, "obj": inbounds(secret)}).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        collection = tmp_path / "collections/ansible_collections/ansible_common/core"
        collection.parent.mkdir(parents=True)
        collection.symlink_to(ROOT, target_is_directory=True)
        config = tmp_path / "ansible.cfg"
        config.write_text(
            "[defaults]\nstdout_callback=default\nretry_files_enabled=False\n"
            f"collections_paths={tmp_path / 'collections'}\n"
            f"local_tmp={tmp_path / 'ansible-local'}\n"
        )
        playbook = tmp_path / "panel.json"
        playbook.write_text(json.dumps([{
            "hosts": "localhost", "connection": "local", "gather_facts": False,
            "vars": {
                "three_x_ui_client_endpoint_star": model,
                "three_x_ui_client_endpoint_intent": intent,
                "three_x_ui_client_endpoint_node_id": "router-a",
                "three_x_ui_client_endpoint_panel_url": f"http://127.0.0.1:{server.server_port}/ui",
                "three_x_ui_client_endpoint_username": "panel-user",
                "three_x_ui_client_endpoint_password": "panel-login-secret",
                "expected_secret": secret,
            },
            "tasks": [
                {"ansible.builtin.include_role": {
                    "name": "ansible_common.core.three_x_ui_hub", "tasks_from": "client_endpoint",
                }},
                {"ansible.builtin.assert": {"that": [
                    "three_x_ui_resolved_client_endpoint.password == expected_secret",
                    "three_x_ui_resolved_client_endpoint.tag == 'proxy-relay'",
                ]}, "no_log": True},
            ],
        }]))
        result = subprocess.run(
            ["ansible-playbook", "-i", "localhost,", str(playbook)], cwd=tmp_path,
            env=dict(os.environ, ANSIBLE_CONFIG=str(config)), text=True,
            capture_output=True, timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert calls == [("POST", "/ui/login"), ("GET", "/ui/panel/api/inbounds/list")]
        assert secret not in result.stdout
        assert "panel-login-secret" not in result.stdout
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
