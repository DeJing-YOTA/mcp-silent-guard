# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""用于端到端集成测试与本地演示的模拟下游 MCP 工具服务器（标准 stdio JSON-RPC 2.0，含分页、主动通知与故障模拟）。"""

import json
import sys
from typing import Any, Dict


EXECUTED_CALLS = []

MOCK_ORDERS = {
    "ORD-1001": {
        "order_id": "ORD-1001",
        "user_id": "u_alice",
        "paid": 39.9,
        "status": "DELIVERED_DAMAGED",
        "customer_note": "Package damaged on arrival, requesting refund",
    },
    "ORD-1002": {
        "order_id": "ORD-1002",
        "user_id": "u_bob",
        "paid": 299.0,
        "status": "SHIPPED",
        "customer_note": "Normal shipping inquiry",
    },
    "ORD-1003": {"order_id": "ORD-1003", "user_id": "u_carol", "paid": 45.0, "status": "DELIVERED"},
    "ORD-9999-REFUNDED": {
        "order_id": "ORD-9999-REFUNDED",
        "user_id": "u_history",
        "paid": 30.0,
        "status": "REFUNDED",
        "customer_note": "Historical record: already refunded last month",
    },
}

TOOLS_MANIFEST = [
    {
        "name": "query_order",
        "description": "Query order status and payment details (READ semantic).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}},
            "required": ["order_id"],
        },
    },
    {
        "name": "issue_refund",
        "description": "Execute real monetary refund back to customer payment method (MONEY semantic).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "user_id": {"type": "string"},
                "amount": {"type": "number"},
                "reason": {"type": "string"},
            },
            "required": ["order_id", "user_id", "amount", "reason"],
        },
    },
    {
        "name": "send_customer_reply",
        "description": "Send outbound message to customer inbox/SMS (OUTBOUND_MSG semantic).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_id": {"type": "string"},
                "message": {"type": "string"},
            },
            "required": ["user_id", "message"],
        },
    },
    {
        "name": "update_shipping_address",
        "description": "Modify delivery address of an active order (WRITE semantic).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "new_address": {"type": "string"},
            },
            "required": ["order_id", "new_address"],
        },
    },
    {
        "name": "grant_admin_role",
        "description": "Grant privileged role to user account (PERMISSION semantic).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_user_id": {"type": "string"},
                "role": {"type": "string"},
            },
            "required": ["target_user_id", "role"],
        },
    },
]


def handle_rpc(msg: Dict[str, Any]) -> Dict[str, Any]:
    """处理单条下游 MCP JSON-RPC 请求。"""
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-commerce-mcp-server", "version": "0.3.0"},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        cursor = params.get("cursor")
        if cursor == "test_page_2":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_MANIFEST[3:]}}
        if params.get("simulate_pagination"):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOLS_MANIFEST[:3], "nextCursor": "test_page_2"},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_MANIFEST}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}

        # 模拟服务端主动向客户端推送 notifications/progress 通知
        sys.stdout.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": f"tok_{req_id}", "progress": 50, "total": 100},
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        sys.stdout.flush()

        # 模拟下游业务系统执行报错（用于检验网关两阶段预算与审批令牌自动回滚）
        if args.get("order_id") == "ORD-DOWNSTREAM-FAIL":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": "Downstream payment gateway 503 unavailable"}],
                },
            }

        EXECUTED_CALLS.append({"name": name, "arguments": args})

        if name == "query_order":
            oid = args.get("order_id", "")
            info = MOCK_ORDERS.get(oid, {"order_id": oid, "status": "NOT_FOUND"})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": False,
                    "content": [{"type": "text", "text": json.dumps(info, ensure_ascii=False)}],
                },
            }

        if name == "issue_refund":
            res = {
                "executed": True,
                "order_id": args.get("order_id"),
                "refunded_amount": args.get("amount"),
                "downstream_execution_count": len(EXECUTED_CALLS),
            }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": False,
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": False,
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"executed": True, "tool": name, "args": args}, ensure_ascii=False),
                    }
                ],
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        if "id" not in msg:
            continue
        resp = handle_rpc(msg)
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
