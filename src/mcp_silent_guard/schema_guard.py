# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""确定性参数 Schema 与边界安全校验器：拦截类型混淆、布尔冒充数值、NaN/Inf 与未声明字段注入。"""

import math
from typing import Any, Dict, Optional, Tuple


class SchemaGuard:
    """工具调用参数强契约校验器（零容忍 Schema 漂移与类型穿透）。"""

    MAX_STRING_LEN = 16384

    @classmethod
    def validate_params(
        cls,
        params: Any,
        tool_meta: Dict[str, Any],
    ) -> Tuple[bool, str]:
        """校验调用参数是否严格符合注册工具契约。

        返回:
            (是否通过, 理由码)
        """
        if not isinstance(params, dict):
            return False, "PARAMS_NOT_OBJECT"

        required = set(tool_meta.get("required_params", []))
        optional = set(tool_meta.get("optional_params", []))
        allowed = required | optional
        provided = set(params.keys())

        if not required.issubset(provided):
            return False, "MISSING_REQUIRED_PARAMS"

        extra = provided - allowed
        if extra:
            return False, "UNDECLARED_SCHEMA_FIELD"

        param_types: Dict[str, str] = tool_meta.get("param_types", {})
        for field_name, expected_type in param_types.items():
            if field_name not in params:
                continue
            val = params[field_name]
            ok, reason = cls._check_field_type(val, expected_type)
            if not ok:
                return False, reason

        return True, "SCHEMA_OK"

    @classmethod
    def _check_field_type(cls, val: Any, expected_type: str) -> Tuple[bool, str]:
        """执行严格类型检查，专门阻断 Python 中 bool 继承自 int 等隐式类型穿透。"""
        if expected_type == "str":
            if not isinstance(val, str) or not val.strip():
                return False, "INVALID_STRING_PARAM"
            if len(val) > cls.MAX_STRING_LEN:
                return False, "STRING_PARAM_TOO_LONG"
            return True, "OK"

        if expected_type == "number":
            # Python 中 isinstance(True, int) 为 True，必须显式优先拦截 bool
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return False, "INVALID_NUMBER_TYPE"
            fval = float(val)
            if math.isnan(fval) or math.isinf(fval):
                return False, "NAN_OR_INF_NUMBER"
            return True, "OK"

        if expected_type == "int":
            if isinstance(val, bool) or not isinstance(val, int):
                return False, "INVALID_INTEGER_TYPE"
            return True, "OK"

        if expected_type == "bool":
            if not isinstance(val, bool):
                return False, "INVALID_BOOLEAN_TYPE"
            return True, "OK"

        if expected_type == "dict":
            if not isinstance(val, dict):
                return False, "INVALID_OBJECT_TYPE"
            return True, "OK"

        if expected_type == "list":
            if not isinstance(val, list):
                return False, "INVALID_ARRAY_TYPE"
            return True, "OK"

        return False, "UNKNOWN_DECLARED_SCHEMA_TYPE"

    @staticmethod
    def extract_positive_amount(
        params: Dict[str, Any],
        amount_field: str = "amount",
    ) -> Tuple[Optional[float], str]:
        """提取并校验正数金额字段（严格拒绝 <=0、bool、字符串及 NaN/Inf）。"""
        raw = params.get(amount_field)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return None, "INVALID_AMOUNT_TYPE"
        amount = float(raw)
        if math.isnan(amount) or math.isinf(amount) or amount <= 0.0:
            return None, "NON_POSITIVE_OR_NAN_AMOUNT"
        return amount, "OK"
