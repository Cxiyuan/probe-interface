"""规则：透传 probe 的 /api/v1/filters，外加导出/导入。

写操作必须经 probe（它串行化写库并原子替换内存快照），BFF 不碰 filters.db。
probe 的响应用不清时（``rules`` 不是数组）一律 502 ``probe_invalid_response``：
与 ``GET /rules`` 一样，导出也不得用 ``count=0`` 掩盖上游契约破裂（QA P1）。
导入接受导出文件自带的只读字段（``id``/``created_at``/``updated_at``）但**剥离**，
保证「导出 → 导入」round-trip 成功（QA S1）。

``GET /rules`` 的五个过滤参数用 FastAPI ``Query`` 显式声明（QA S3）：以前从
``request.query_params`` 里手工挑键，OpenAPI 的 ``parameters`` 为空（生成的前端类型
把它当 ``never``），UI 只能硬编码查询参数名。声明后名字/可空/类型都进了契约，
过滤与透传语义不变（未声明的键仍然丢弃，空串仍然不转发）。
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Body, Depends, Query, Request, Response
from pydantic import BaseModel

from manger.errors import ApiError
from manger.routes.deps import get_state, require_csrf
from manger.schemas import (
    DeleteResult,
    ExportDocument,
    ImportResult,
    RuleResponse,
    RulesResponse,
)
from manger.upstream import forward

router = APIRouter(
    prefix="/api/ui/v1",
    tags=["rules"],
    dependencies=[Depends(require_csrf)],
)

RULE_FIELDS = ("src_ip", "dst_ip", "dst_port", "proto")
# 导出文件里每条规则都带着 probe 分配的只读字段。导入时必须**接受并剥离**它们：
# probe 的 ``parse_rule_input``（``src/modules/api/api_module.cpp``）只认上面的
# ``RULE_FIELDS``，多一个键就 ``400 invalid_argument``（unknown field）。把导出文件
# 回灌时若这三个字段算「未知字段」，导出→导入 100% 失败（W31 QA S1）。只读字段只
# 在 BFF 内部被丢掉，绝不发给 probe。
READ_ONLY_FIELDS = ("id", "created_at", "updated_at")
ALLOWED_QUERY = ("id", "src_ip", "dst_ip", "dst_port", "proto")
EXPORT_SCHEMA = "probe.rules/v1"


class ImportBody(BaseModel):
    # 顶层只看 ``rules``/``dry_run``：多给的键（导出文件的 ``schema``/``exported_at``/
    # ``count``）按 pydantic 默认忽略，所以整个 ``/rules/export`` 文件也能直接当导入体。
    rules: list[Any]
    dry_run: bool = False


class DeleteBody(BaseModel):
    ids: list[Any]


def _validate_rule(item: Any, index: int) -> dict[str, Any]:
    """校验单条规则并**只**回写字段（``RULE_FIELDS``）。

    ``READ_ONLY_FIELDS``（``id``/``created_at``/``updated_at``）是导出文件自带的只读
    字段，接受但剥离；其余未知字段仍然 400 ``invalid_import``。因此回灌 ``/rules/export``
    的 ``rules`` 是幂等的：probe 收到的永远是四字段的写请求。
    """

    if not isinstance(item, dict):
        raise ApiError(
            400, "invalid_import", "each rule must be an object", detail={"index": index}
        )
    unknown = sorted(set(item) - set(RULE_FIELDS) - set(READ_ONLY_FIELDS))
    missing = [field for field in RULE_FIELDS if field not in item]
    if unknown or missing:
        raise ApiError(
            400,
            "invalid_import",
            "rule has unknown or missing fields",
            detail={"index": index, "unknown": unknown, "missing": missing},
        )
    for field in ("src_ip", "dst_ip", "proto"):
        if not isinstance(item[field], str):
            raise ApiError(
                400,
                "invalid_import",
                f"{field} must be a string",
                detail={"index": index, "field": field},
            )
    port = item["dst_port"]
    if isinstance(port, bool) or not isinstance(port, int | str):
        raise ApiError(
            400,
            "invalid_import",
            "dst_port must be an integer or a string",
            detail={"index": index, "field": "dst_port"},
        )
    return {field: item[field] for field in RULE_FIELDS}


def _probe_rules(payload: Mapping[str, Any]) -> list[Any]:
    """取 probe 回传的 ``rules``；不是数组就 502，不得拿 ``[]`` 兜底。

    QA P1：以前 ``rules`` 不是 list 时会静默变成空列表，导出文件看起来「成功导出了
    0 条规则」，UI 也得到 ``count=0``——用户会以为规则被删了。上游把数组写成对象/
    字符串是契约破裂，必须在 BFF 就暴露成 502。
    """

    rules = payload.get("rules")
    if not isinstance(rules, list):
        raise ApiError(
            502,
            "probe_invalid_response",
            "probe GET /api/v1/filters returned a non-list 'rules' field",
            detail={"upstream_field": "rules", "expected": "list"},
        )
    return rules


@router.get("/rules", response_model=RulesResponse)
async def list_rules(
    request: Request,
    # 声明而不是手抠 ``request.query_params``：过滤键要出现在 OpenAPI 的 parameters
    # 里，前端才能按契约生成类型。全部按字符串声明，BFF 不做类型转换（probe 负责解析
    # 端口/协议，校验失败的 400 原样透传）。
    rule_id: str | None = Query(
        default=None, alias="id", description="rule id filter (decimal string)"
    ),
    src_ip: str | None = Query(default=None, description="source IP / CIDR filter"),
    dst_ip: str | None = Query(default=None, description="destination IP / CIDR filter"),
    dst_port: str | None = Query(default=None, description="destination port filter"),
    proto: str | None = Query(default=None, description="protocol filter (tcp/udp/...)"),
) -> dict[str, Any]:
    state = get_state(request)
    provided = {
        "id": rule_id,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
    }
    params: dict[str, str] = {}
    for key in ALLOWED_QUERY:
        value = provided[key]
        if value is not None and value != "":
            params[key] = value
    payload = await forward(state.probe, "GET", "/api/v1/filters", params=params or None)
    # 透传但先验形状：``rules`` 不是数组就让客户端看到 502，而不是 count=0。
    _probe_rules(payload)
    return payload


@router.post("/rules", status_code=201, response_model=RuleResponse)
async def create_rule(request: Request, body: dict[str, Any] = Body(...)) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "POST", "/api/v1/filters", json_body=body)


# 导出端点必须先过 ``ExportDocument`` 再序列化：带着 ``response_model`` 直接返回
# ``Response`` 时 FastAPI 不做任何校验，probe 多给的字段、改名的字段会原样漏到文件里，
# 契约与 OpenAPI 声称的形状就会静默分叉。用模型构造 + ``model_dump_json`` 保证
# ``schema/exported_at/count/rules`` 与 ``Rule`` 字段白名单严格一致。
@router.get("/rules/export", response_model=ExportDocument)
async def export_rules(request: Request) -> Response:
    state = get_state(request)
    payload = await forward(state.probe, "GET", "/api/v1/filters")
    rules = _probe_rules(payload)
    document = ExportDocument.model_validate(
        {
            "schema": EXPORT_SCHEMA,
            "exported_at": datetime.now(tz=UTC).isoformat(),
            "count": len(rules),
            "rules": rules,
        }
    )
    return Response(
        content=document.model_dump_json(by_alias=True, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="probe-rules.json"'},
    )


@router.post("/rules/import", response_model=ImportResult, response_model_exclude_none=True)
async def import_rules(request: Request, body: ImportBody) -> dict[str, Any]:
    state = get_state(request)
    if not body.rules:
        raise ApiError(400, "invalid_import", "rules must not be empty")
    validated = [_validate_rule(item, index) for index, item in enumerate(body.rules)]
    if body.dry_run:
        # ``dry_run`` **只**跑 BFF 的形状校验（字段白名单/类型），不调 probe，所以
        # probe 的语义校验（proto 白名单、IP/端口合法性……）根本没发生。显式回
        # ``validation=shape_only`` + 逐条 ``shape_ok``，UI 不得把这当成「能导入」的承诺。
        # ``ok`` 保留原义（这里恒为 True）以兼容只用 ``ok`` 的现有 UI。
        return {
            "dry_run": True,
            "count": len(validated),
            "validation": "shape_only",
            "results": [
                {"index": index, "ok": True, "shape_ok": True}
                for index in range(len(validated))
            ],
        }

    results: list[dict[str, Any]] = []
    created = 0
    failed = 0
    for index, item in enumerate(validated):
        try:
            response = await forward(state.probe, "POST", "/api/v1/filters", json_body=item)
        except ApiError as exc:
            failed += 1
            results.append(
                {
                    "index": index,
                    "ok": False,
                    "error": {"code": exc.code, "message": exc.message},
                }
            )
            continue
        created += 1
        rule = response.get("rule")
        results.append({"index": index, "ok": True, "rule": rule})
    return {"dry_run": False, "created": created, "failed": failed, "results": results}


@router.post("/rules/delete", response_model=DeleteResult)
async def delete_rules(
    request: Request,
    body: DeleteBody,
) -> dict[str, Any]:
    state = get_state(request)
    if not body.ids:
        raise ApiError(400, "invalid_argument", "ids must not be empty")
    for value in body.ids:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ApiError(400, "invalid_argument", "ids must contain integers only")
    return await forward(
        state.probe,
        "POST",
        "/api/v1/filters/delete",
        json_body={"ids": body.ids},
    )


@router.get("/rules/{rule_id}", response_model=RuleResponse)
async def get_rule(request: Request, rule_id: int) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "GET", f"/api/v1/filters/{rule_id}")


@router.put("/rules/{rule_id}", response_model=RuleResponse)
async def update_rule(
    request: Request,
    rule_id: int,
    body: dict[str, Any] = Body(...),
) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "PUT", f"/api/v1/filters/{rule_id}", json_body=body)


@router.delete("/rules/{rule_id}", response_model=DeleteResult)
async def delete_rule(
    request: Request,
    rule_id: int,
) -> dict[str, Any]:
    state = get_state(request)
    return await forward(state.probe, "DELETE", f"/api/v1/filters/{rule_id}")
