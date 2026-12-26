"""规则：透传语义、导入导出、上游校验透传、无效输入不触达 probe。"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from manger.schemas import ExportDocument
from tests.conftest import API, CSRF_HEADER, FakeProbe

GOOD_RULE: dict[str, Any] = {
    "src_ip": "any",
    "dst_ip": "10.0.0.1/32",
    "dst_port": 443,
    "proto": "tcp",
}

# 与 ``manger.routes.rules.RULE_FIELDS`` 同源：导入只允许（剥离只读字段后）这四个键。
RULE_FIELDS = ("src_ip", "dst_ip", "dst_port", "proto")


def _create(client: TestClient, csrf: str, body: dict[str, Any]) -> dict[str, Any]:
    response = client.post(f"{API}/rules", json=body, headers={CSRF_HEADER: csrf})
    assert response.status_code == 201, response.text
    payload = response.json()
    assert isinstance(payload["rule"], dict)
    return dict(payload["rule"])


def test_create_rule(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    rule = _create(client, csrf, GOOD_RULE)
    assert rule["id"] == 1
    assert rule["dst_port"] == 443
    assert len(fake_probe.calls("POST", "/api/v1/filters")) == 1


def test_list_drops_unknown_params(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    client.get(f"{API}/rules", params={"src_ip": "any", "evil": "1", "id": "1"})
    call = fake_probe.calls("GET", "/api/v1/filters")[-1]
    assert dict(call.url.params) == {"src_ip": "any", "id": "1"}


def test_rule_crud(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    created = _create(client, csrf, GOOD_RULE)
    rule_id = created["id"]

    listed = client.get(f"{API}/rules")
    assert listed.status_code == 200
    assert listed.json()["count"] == 1

    single = client.get(f"{API}/rules/{rule_id}")
    assert single.status_code == 200
    assert single.json()["rule"]["id"] == rule_id

    updated = client.put(
        f"{API}/rules/{rule_id}",
        json={**GOOD_RULE, "dst_port": 8443},
        headers={CSRF_HEADER: csrf},
    )
    assert updated.status_code == 200
    assert updated.json()["rule"]["dst_port"] == 8443

    deleted = client.delete(f"{API}/rules/{rule_id}", headers={CSRF_HEADER: csrf})
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] == 1

    missing = client.get(f"{API}/rules/{rule_id}")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"
    assert fake_probe.calls("DELETE", f"/api/v1/filters/{rule_id}")


def test_upstream_validation_passthrough(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/rules",
        json={**GOOD_RULE, "proto": "icmp"},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    payload = response.json()
    assert payload["error"]["code"] == "invalid_argument"
    assert "proto" in payload["error"]["message"]


def test_write_requires_csrf(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    fake_probe.clear()
    response = client.post(f"{API}/rules", json=GOOD_RULE)
    assert response.status_code == 403
    assert fake_probe.calls("POST", "/api/v1/filters") == []


def test_batch_delete_validation(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    fake_probe.clear()
    for ids in ([], ["one"], [1, True], [1.5]):
        response = client.post(
            f"{API}/rules/delete", json={"ids": ids}, headers={CSRF_HEADER: csrf}
        )
        assert response.status_code == 400, ids
        assert response.json()["error"]["code"] == "invalid_argument", ids
    assert fake_probe.calls("POST", "/api/v1/filters/delete") == []


def test_batch_delete_ok(client: TestClient, csrf: str) -> None:
    first = _create(client, csrf, GOOD_RULE)
    second = _create(client, csrf, {**GOOD_RULE, "dst_port": 53, "proto": "udp"})
    response = client.post(
        f"{API}/rules/delete",
        json={"ids": [first["id"], second["id"]]},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 200
    assert response.json()["deleted"] == 2


def test_export(client: TestClient, csrf: str) -> None:
    _create(client, csrf, GOOD_RULE)
    response = client.get(f"{API}/rules/export")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert "attachment" in response.headers["content-disposition"]
    document = json.loads(response.text)
    assert document["schema"] == "probe.rules/v1"
    assert document["count"] == 1
    assert document["rules"][0]["dst_port"] == 443


def test_export_matches_export_document(client: TestClient, csrf: str) -> None:
    """导出文件必须能被 ``ExportDocument`` 反序列化（字段完整、类型对）。"""

    _create(client, csrf, GOOD_RULE)
    response = client.get(f"{API}/rules/export")
    assert response.status_code == 200
    document = json.loads(response.text)
    assert set(document) == {"schema", "exported_at", "count", "rules"}
    assert isinstance(document["exported_at"], str) and document["exported_at"]

    parsed = ExportDocument.model_validate(document)
    assert parsed.count == 1
    assert parsed.exported_at == document["exported_at"]
    assert parsed.rules[0].id == 1
    # 带着缩进与换行输出（下载文件可读），而不是单行 JSON。
    assert "\n  \"schema\"" in response.text


def test_export_drops_unknown_rule_fields(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    # probe 多给的字段不能漏进导出文件：响应模型是白名单。
    fake_probe.rules[7] = {
        "id": 7,
        "src_ip": "any",
        "dst_ip": "any",
        "dst_port": "any",
        "proto": "tcp",
        "created_at": "2024-01-01T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
        "comment": "not part of the contract",
        "token": "leak",
    }
    response = client.get(f"{API}/rules/export")
    assert response.status_code == 200
    document = json.loads(response.text)
    assert document["count"] == 1
    assert set(document["rules"][0]) == {
        "id",
        "src_ip",
        "dst_ip",
        "dst_port",
        "proto",
        "created_at",
        "updated_at",
    }
    assert "leak" not in response.text
    ExportDocument.model_validate(document)


def test_import_dry_run(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    fake_probe.clear()
    response = client.post(
        f"{API}/rules/import",
        json={"rules": [GOOD_RULE], "dry_run": True},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["dry_run"] is True
    assert payload["count"] == 1
    # QA P2：dry_run 只跑 BFF 的形状校验，不得暗示跑过 probe 的语义校验（proto 白名单等）。
    assert payload["validation"] == "shape_only"
    assert payload["results"] == [{"index": 0, "ok": True, "shape_ok": True}]
    assert fake_probe.calls("POST", "/api/v1/filters") == []


def test_import_dry_run_does_not_promise_semantic_validity(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """形状合法但语义会被 probe 拒的规则，dry_run 仍说 shape_only（不承诺可导入）。"""

    fake_probe.clear()
    response = client.post(
        f"{API}/rules/import",
        json={"rules": [{**GOOD_RULE, "proto": "icmp"}], "dry_run": True},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["validation"] == "shape_only"
    # 逐条 shape_ok 与 ok 同义；真正的语义校验只有真导入时 probe 才会做。
    assert payload["results"] == [{"index": 0, "ok": True, "shape_ok": True}]
    assert fake_probe.calls("POST", "/api/v1/filters") == []

    real = client.post(
        f"{API}/rules/import",
        json={"rules": [{**GOOD_RULE, "proto": "icmp"}], "dry_run": False},
        headers={CSRF_HEADER: csrf},
    )
    assert real.status_code == 200
    assert real.json()["failed"] == 1
    # 真导入没有 shape_only 标记（validation 为 null 时模型不输出）。
    assert "validation" not in real.json()
    assert "shape_ok" not in real.json()["results"][0]


def test_import_shape_error(client: TestClient, csrf: str, fake_probe: FakeProbe) -> None:
    fake_probe.clear()
    bad = {**GOOD_RULE, "evil": True}
    response = client.post(
        f"{API}/rules/import",
        json={"rules": [GOOD_RULE, bad]},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    payload = response.json()
    assert payload["error"]["code"] == "invalid_import"
    assert payload["error"]["detail"]["index"] == 1
    assert payload["error"]["detail"]["unknown"] == ["evil"]
    assert fake_probe.calls("POST", "/api/v1/filters") == []


def test_import_empty(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/rules/import", json={"rules": []}, headers={CSRF_HEADER: csrf}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_import"


def test_import_partial_failure(client: TestClient, csrf: str) -> None:
    response = client.post(
        f"{API}/rules/import",
        json={
            "rules": [GOOD_RULE, {**GOOD_RULE, "proto": "icmp"}],
            "dry_run": False,
        },
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["created"] == 1
    assert payload["failed"] == 1
    assert payload["results"][0]["ok"] is True
    assert payload["results"][1]["ok"] is False
    assert payload["results"][1]["error"]["code"] == "invalid_argument"


def test_import_still_rejects_unknown_fields_beside_read_only_ones(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """只读字段被剥离，但**不**顺带放过其它未知字段（白名单仍生效）。"""

    fake_probe.clear()
    exported_shape = {
        **GOOD_RULE,
        "id": 9,
        "created_at": "2024-01-01T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
        "evil": True,
    }
    response = client.post(
        f"{API}/rules/import",
        json={"rules": [exported_shape]},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 400
    detail = response.json()["error"]["detail"]
    assert detail["index"] == 0
    # 只读字段不再算未知字段，只剩真正的入侵字段被打红。
    assert detail["unknown"] == ["evil"]
    assert detail["missing"] == []
    assert fake_probe.calls("POST", "/api/v1/filters") == []


# ---- QA S1：导出的文件必须能原样回灌（round-trip）----


def _exported_document(client: TestClient, csrf: str) -> dict[str, Any]:
    created = _create(client, csrf, GOOD_RULE)
    _create(client, csrf, {**GOOD_RULE, "dst_ip": "any", "dst_port": "any", "proto": "udp"})
    response = client.get(f"{API}/rules/export")
    assert response.status_code == 200, response.text
    document = json.loads(response.text)
    # 导出文件确实带着三个只读字段（这正是 QA S1 报的冲突源）。
    assert len(document["rules"]) >= 2
    for item in document["rules"]:
        assert set(item) == {
            "id",
            "src_ip",
            "dst_ip",
            "dst_port",
            "proto",
            "created_at",
            "updated_at",
        }
        assert isinstance(item["id"], int)
    assert created["id"] in [item["id"] for item in document["rules"]]
    return document


def test_import_dry_run_accepts_export_document(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """导出文件的 ``rules``（含 ``id/created_at/updated_at``）→ dry_run 必须 200。"""

    document = _exported_document(client, csrf)
    fake_probe.clear()
    response = client.post(
        f"{API}/rules/import",
        json={"rules": document["rules"], "dry_run": True},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["dry_run"] is True
    assert payload["count"] == len(document["rules"])
    assert payload["validation"] == "shape_only"
    assert payload["results"] == [
        {"index": index, "ok": True, "shape_ok": True}
        for index in range(len(document["rules"]))
    ]
    assert fake_probe.calls("POST", "/api/v1/filters") == []


def test_import_dry_run_accepts_the_whole_export_file(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """整个导出文件（``schema/exported_at/count/rules``）也能直接当导入体。"""

    document = _exported_document(client, csrf)
    fake_probe.clear()
    response = client.post(
        f"{API}/rules/import",
        json={**document, "dry_run": True},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["count"] == len(document["rules"])
    assert payload["validation"] == "shape_only"
    assert fake_probe.calls("POST", "/api/v1/filters") == []


def test_import_round_trips_export_document(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """正式导入导出的文件：全部成功，且 probe 只收到四字段（无 ``id``/时间戳）。"""

    document = _exported_document(client, csrf)
    fake_probe.clear()
    response = client.post(
        f"{API}/rules/import",
        json={"rules": document["rules"], "dry_run": False},
        headers={CSRF_HEADER: csrf},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["created"] == len(document["rules"])
    assert payload["failed"] == 0
    assert "validation" not in payload
    assert all(item["ok"] is True for item in payload["results"])

    sent = fake_probe.calls("POST", "/api/v1/filters")
    assert len(sent) == len(document["rules"])
    for request, exported in zip(sent, document["rules"], strict=True):
        body = json.loads(request.content)
        # 只读字段不下发：键集合严格是写契约的四字段。
        assert set(body) == set(RULE_FIELDS)
        assert body == {field: exported[field] for field in RULE_FIELDS}


# ---- QA P1：probe 的 rules 不是数组时不得静默导空 ----


@pytest.mark.parametrize(
    "payload",
    [
        {"rules": {"0": {"id": 0}}, "count": 1},
        {"rules": "not-a-list", "count": 1},
        {"rules": None, "count": 0},
        {"count": 3},
    ],
)
def test_list_rules_rejects_non_list(
    client: TestClient,
    csrf: str,
    fake_probe: FakeProbe,
    payload: dict[str, Any],
) -> None:
    fake_probe.filters_payload = payload
    response = client.get(f"{API}/rules")
    assert response.status_code == 502
    error = response.json()["error"]
    assert error["code"] == "probe_invalid_response"
    assert error["detail"] == {"upstream_field": "rules", "expected": "list"}


def test_list_rules_rejects_non_json_probe_response(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """QA S2：probe 回 200 + HTML 页面时 ``GET /rules`` 同样 502，不兜底成空列表。"""

    fake_probe.non_json_content_type = "text/html; charset=utf-8"
    for path in ("rules", "rules/export"):
        response = client.get(f"{API}/{path}")
        assert response.status_code == 502, path
        assert response.json()["error"]["code"] == "probe_invalid_response"
        assert "<!doctype html>" not in response.text


@pytest.mark.parametrize(
    "payload",
    [
        {"rules": {"0": {"id": 0}}, "count": 1},
        {"rules": "not-a-list", "count": 1},
    ],
)
def test_export_rejects_non_list(
    client: TestClient,
    csrf: str,
    fake_probe: FakeProbe,
    payload: dict[str, Any],
) -> None:
    """导出不得拿 ``count=0`` 兜底：那会让用户以为规则被清空了。"""

    fake_probe.filters_payload = payload
    response = client.get(f"{API}/rules/export")
    assert response.status_code == 502
    error = response.json()["error"]
    assert error["code"] == "probe_invalid_response"
    assert "rules" in error["message"]


def test_list_rules_still_passes_through_a_list(
    client: TestClient, csrf: str, fake_probe: FakeProbe
) -> None:
    """校验只拦形状：正常数组仍然原样透传（含 count）。"""

    fake_probe.rules[3] = {
        "id": 3,
        "src_ip": "any",
        "dst_ip": "any",
        "dst_port": "any",
        "proto": "tcp",
    }
    response = client.get(f"{API}/rules")
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["rules"][0]["id"] == 3
