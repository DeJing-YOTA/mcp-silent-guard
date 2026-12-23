# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""下游 MCP Server 自动内省与策略脚手架生成器（v0.3.0）：
- 拉取下游 `tools/list` 自动推导强类型 Schema 与保守动作语义；
- 自动根据工具名称提取领域写操作特征词补充至 expected_write_rules 候选集，并标注人工复核说明；
- 生产模式默认强制要求外部签名密钥，仅在显式 allow_dev_keys=True 时允许使用开发测试密钥签名。
"""

import json
import subprocess
from typing import Any, Dict, List, Optional

from .crypto_sign import sign_policy_config
from .models import ActionSemantic, WRITE_SIDE_EFFECT_SEMANTICS


_JSON_SCHEMA_TYPE_MAP = {
    "string": "str",
    "number": "number",
    "integer": "int",
    "boolean": "bool",
    "object": "dict",
    "array": "list",
}

_READ_PREFIXES = ("get_", "list_", "read_", "query_", "search_", "fetch_", "describe_", "inspect_", "find_", "check_")
_IRREVERSIBLE_PREFIXES = ("delete_", "drop_", "purge_", "destroy_", "remove_", "truncate_", "wipe_")
_PERMISSION_PREFIXES = ("grant_", "revoke_", "chmod_", "chown_", "iam_", "role_", "permission_", "authorize_")
_PII_KEYWORDS = ("pii", "export_raw", "ssn", "id_card", "secret", "private_key")
_MONEY_KEYWORDS = ("refund", "pay", "transfer", "charge", "withdraw", "credit", "debit", "payout")
_OUTBOUND_PREFIXES = ("send_", "reply_", "email_", "sms_", "notify_", "post_message", "broadcast_")


def infer_tool_semantic(tool_def: Dict[str, Any]) -> str:
    """结合 MCP `annotations` 与确定性命名/参数特征推导保守的协议层动作语义。"""
    name = str(tool_def.get("name", "")).lower()
    annotations = tool_def.get("annotations") if isinstance(tool_def.get("annotations"), dict) else {}
    schema = tool_def.get("inputSchema") if isinstance(tool_def.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}

    if annotations.get("destructiveHint") is True or name.startswith(_IRREVERSIBLE_PREFIXES):
        return ActionSemantic.IRREVERSIBLE.value

    if name.startswith(_PERMISSION_PREFIXES):
        return ActionSemantic.PERMISSION.value

    if any(kw in name for kw in _PII_KEYWORDS):
        return ActionSemantic.PII.value

    if any(kw in name for kw in _MONEY_KEYWORDS) or "amount" in props:
        return ActionSemantic.MONEY.value

    if name.startswith(_OUTBOUND_PREFIXES):
        return ActionSemantic.OUTBOUND_MSG.value

    if annotations.get("readOnlyHint") is True or name.startswith(_READ_PREFIXES):
        return ActionSemantic.READ.value

    return ActionSemantic.WRITE.value


def convert_mcp_tool_to_policy_entry(
    tool_def: Dict[str, Any],
    default_write_observation_calls: int = 10,
) -> Dict[str, Any]:
    """将单条 MCP Tool Manifest 转换为网关确定性工具策略条目。"""
    semantic = infer_tool_semantic(tool_def)
    schema = tool_def.get("inputSchema") if isinstance(tool_def.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    required = list(schema.get("required", []))
    optional = [k for k in props.keys() if k not in required]

    param_types: Dict[str, str] = {}
    for field_name, field_spec in props.items():
        if not isinstance(field_spec, dict):
            continue
        raw_t = field_spec.get("type")
        if isinstance(raw_t, list):
            non_null = [t for t in raw_t if t != "null"]
            raw_t = non_null[0] if non_null else "string"
        mapped = _JSON_SCHEMA_TYPE_MAP.get(str(raw_t), "str")
        param_types[field_name] = mapped

    obs_calls = (
        0
        if semantic in (ActionSemantic.READ.value, ActionSemantic.OUTBOUND_MSG.value)
        else int(default_write_observation_calls)
    )

    entry: Dict[str, Any] = {
        "semantic": semantic,
        "required_params": required,
        "param_types": param_types,
        "observation_remaining": obs_calls,
    }
    if optional:
        entry["optional_params"] = optional

    if semantic == ActionSemantic.MONEY.value:
        if "amount" in props:
            entry["amount_field"] = "amount"
        for candidate in ("order_id", "transaction_id", "invoice_id", "entity_id", "id"):
            if candidate in props:
                entry["entity_id_field"] = candidate
                break

    if semantic == ActionSemantic.OUTBOUND_MSG.value:
        for candidate in ("message", "body", "text", "content"):
            if candidate in props:
                entry["text_field"] = candidate
                break
        entry["blocked_phrases"] = []

    return entry


def introspect_downstream_mcp_tools(
    downstream_cmd: List[str],
    timeout_sec: float = 15.0,
) -> List[Dict[str, Any]]:
    """启动下游 MCP Server 执行协议握手与全分页 `tools/list` 内省。"""
    proc = subprocess.Popen(
        downstream_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )

    def _rpc_call(req_id: int, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        while True:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError(f"下游 MCP Server 在等待 {method} 响应时提前退出")
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if "method" not in msg and msg.get("id") == req_id:
                return msg

    try:
        _rpc_call(
            1,
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-silent-guard-policy-gen", "version": "0.3.1"},
            },
        )
        assert proc.stdin is not None
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        proc.stdin.flush()

        all_tools: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        call_id = 2
        while True:
            req_params = {"cursor": cursor} if cursor else {}
            tools_resp = _rpc_call(call_id, "tools/list", req_params)
            call_id += 1
            res_obj = tools_resp.get("result", {})
            page_tools = res_obj.get("tools", [])
            if not isinstance(page_tools, list):
                raise RuntimeError("下游 MCP Server 返回的 tools/list 格式无效")
            all_tools.extend(page_tools)
            next_cur = res_obj.get("nextCursor")
            if not next_cur:
                break
            cursor = str(next_cur)
        return all_tools
    finally:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None and not pipe.closed:
                try:
                    pipe.close()
                except Exception:
                    pass
        try:
            proc.terminate()
            proc.wait(timeout=timeout_sec)
        except Exception:
            proc.kill()


def generate_signed_policy_from_tools(
    tools_manifest: List[Dict[str, Any]],
    policy_version: str = "v0.3.1-autogenerated",
    default_write_observation_calls: int = 10,
    signers_with_keys: Optional[Dict[str, str]] = None,
    allow_dev_keys: bool = False,
) -> Dict[str, Any]:
    """根据 MCP 工具清单生成完整策略脚手架（自动合成领域候选关键词）并执行双人密码学签名。"""
    registered_tools: Dict[str, Any] = {}
    derived_keywords = [
        "refund",
        "cancel order",
        "change address",
        "退款",
        "退货",
        "取消订单",
        "修改地址",
    ]
    for t in tools_manifest:
        tname = t.get("name")
        if tname:
            entry = convert_mcp_tool_to_policy_entry(
                t,
                default_write_observation_calls=default_write_observation_calls,
            )
            registered_tools[str(tname)] = entry
            if entry["semantic"] in WRITE_SIDE_EFFECT_SEMANTICS:
                natural_phrase = str(tname).replace("_", " ").replace("-", " ").strip().lower()
                if natural_phrase and natural_phrase not in derived_keywords:
                    derived_keywords.append(natural_phrase)

    draft = {
        "policy_version": policy_version,
        "_review_notice": (
            "AUTO-GENERATED SCAFFOLD: Review `expected_write_rules`, `limits`, and `blocked_phrases` "
            "for your domain, then re-sign via `mcp-silent-guard sign-policy` before production rollout."
        ),
        "mode": "LIVE",
        "limits": {
            "max_auto_amount": 50.0,
            "max_hard_cap_amount": 500.0,
            "hourly_budget_cap": 1000.0,
            "budget_window_seconds": 3600.0,
            "budget_shard_count": 64,
            "max_user_action_count_30d": 3,
            "sync_eval_timeout_ms": 50.0,
            "coverage_alert_threshold": 0.90,
            "review_ticket_ttl_seconds": 1800.0,
            "approval_token_ttl_seconds": 900.0,
            "count_hold_as_valid_write": True,
        },
        "expected_write_rules": {
            "l1_write_routes": [
                "POST:/api/v1/refunds",
                "POST:/api/v1/orders/cancel",
                "TICKET:REFUND_REQUEST",
            ],
            "l2_ac_keywords": derived_keywords,
            "mutable_state_mask": 3,
        },
        "registered_tools": registered_tools,
    }
    return sign_policy_config(
        draft,
        signers_with_keys=signers_with_keys,
        allow_dev_keys=allow_dev_keys,
    )
