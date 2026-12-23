# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""策略配置密码学四眼真验签模块（v0.3.0 信任模型加固版）：
- 彻底禁止策略 JSON 通过自身字段关闭验签（验签开关完全由宿主引擎代码参数控制）；
- 生产模式默认拒绝使用源码内置开发测试密钥，强制要求独立外部环境变量或密钥环注入。
"""

import copy
import hashlib
import hmac
import json
import os
from typing import Any, Dict, Optional


# 仅供显式开发/演示模式（allow_dev_keys=True / --dev-keys）使用的测试密钥环；生产默认严禁使用
DEFAULT_DEV_SIGNING_KEYS: Dict[str, str] = {
    "sec_lead_alice": "mcp-guard-dev-key-alice-2026",
    "platform_lead_bob": "mcp-guard-dev-key-bob-2026",
}

_KNOWN_PUBLIC_DEV_SECRETS = frozenset(DEFAULT_DEV_SIGNING_KEYS.values())
_SIGNATURE_META_FIELDS = frozenset({"policy_signature", "approver_signatures"})


def resolve_signing_keyring(
    explicit_keyring: Optional[Dict[str, str]] = None,
    allow_dev_keys: bool = False,
) -> Dict[str, str]:
    """解析生效的审批人密钥环。

    当 allow_dev_keys=False（生产默认）时：
    - 必须通过 explicit_keyring 或环境变量 MCP_GUARD_SIGNING_KEYS 提供至少 2 把独立私钥；
    - 严禁在生产模式下使用仓库公开的 DEFAULT_DEV_SIGNING_KEYS 原值。
    """
    if explicit_keyring is not None:
        keyring = {k.strip(): v.strip() for k, v in explicit_keyring.items() if k.strip() and v.strip()}
        if not allow_dev_keys and any(sec in _KNOWN_PUBLIC_DEV_SECRETS for sec in keyring.values()):
            raise ValueError("生产模式下禁止使用公开的内置开发测试密钥，请更换独立随机密钥")
        return keyring

    env_raw = os.environ.get("MCP_GUARD_SIGNING_KEYS", "").strip()
    if env_raw:
        parsed: Dict[str, str] = {}
        for pair in env_raw.split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k.strip() and v.strip():
                    parsed[k.strip()] = v.strip()
        if len(parsed) < 2:
            raise ValueError("环境变量 MCP_GUARD_SIGNING_KEYS 至少需包含 2 位独立审批人密钥（格式: userA=key1,userB=key2）")
        if not allow_dev_keys and any(sec in _KNOWN_PUBLIC_DEV_SECRETS for sec in parsed.values()):
            raise ValueError("生产模式下 MCP_GUARD_SIGNING_KEYS 禁止使用公开的内置开发测试密钥")
        if allow_dev_keys:
            merged = dict(DEFAULT_DEV_SIGNING_KEYS)
            merged.update(parsed)
            return merged
        return parsed

    if allow_dev_keys:
        return dict(DEFAULT_DEV_SIGNING_KEYS)

    raise ValueError(
        "未配置生产签名密钥环境变量 MCP_GUARD_SIGNING_KEYS（若处于本地演示或测试环境，请显式传入 allow_dev_keys=True 或 --dev-keys）"
    )


def canonical_policy_bytes(cfg: Dict[str, Any]) -> bytes:
    """剥离签名元数据字段并生成确定性排序的 Canonical JSON 字节流。"""
    body = {k: v for k, v in cfg.items() if k not in _SIGNATURE_META_FIELDS}
    canonical_str = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return canonical_str.encode("utf-8")


def compute_policy_sha256(cfg: Dict[str, Any]) -> str:
    """计算策略配置正文的 SHA-256 完整性摘要。"""
    digest = hashlib.sha256(canonical_policy_bytes(cfg)).hexdigest()
    return f"sha256:{digest}"


def compute_approver_hmac(policy_sha256: str, signer_id: str, secret_key: str) -> str:
    """针对指定策略摘要与审批人标识生成独立 HMAC-SHA256 密码学签名。"""
    msg = f"{signer_id}:{policy_sha256}".encode("utf-8")
    mac = hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{mac}"


def sign_policy_config(
    cfg: Dict[str, Any],
    signers_with_keys: Optional[Dict[str, str]] = None,
    allow_dev_keys: bool = False,
) -> Dict[str, Any]:
    """对策略配置执行真实双人（或多方）密码学签名并返回签名后的完整字典。"""
    keyring = resolve_signing_keyring(signers_with_keys, allow_dev_keys=allow_dev_keys)
    if len(keyring) < 2:
        raise ValueError("四眼原则签名至少需要 2 位独立审批人密钥")

    out = copy.deepcopy(cfg)
    # 清理可能残留的旧开关字段，避免给人造成策略可自关闭验签的误解
    out.pop("require_four_eyes_signature", None)
    signer_ids = sorted(keyring.keys())
    out["signed_by"] = signer_ids

    policy_hash = compute_policy_sha256(out)
    out["policy_signature"] = policy_hash
    out["approver_signatures"] = {
        sid: compute_approver_hmac(policy_hash, sid, keyring[sid]) for sid in signer_ids
    }
    return out


def verify_policy_integrity(
    cfg: Dict[str, Any],
    keyring: Optional[Dict[str, str]] = None,
    allow_unsigned: bool = False,
    allow_dev_keys: bool = False,
) -> None:
    """严格校验策略正文 SHA-256 摘要与至少两位独立审批人的 HMAC-SHA256 密码学签名。

    关键信任边界：
    - 绝不读取 cfg['require_four_eyes_signature'] 跳过验签；
    - 仅当引擎宿主代码显式传入 allow_unsigned=True 时才允许加载未签名开发策略。
    """
    if not isinstance(cfg, dict) or "policy_version" not in cfg:
        raise ValueError("无效策略配置：缺少 policy_version")

    if allow_unsigned:
        return

    if cfg.get("require_four_eyes_signature") is False:
        raise ValueError(
            "安全违规：策略配置文件不可通过 require_four_eyes_signature=false 自行关闭密码学验签"
        )

    signers = cfg.get("signed_by", [])
    if not isinstance(signers, list) or len(set(signers)) < 2:
        raise ValueError("策略配置未满足四眼原则：signed_by 必须包含至少 2 位不同审批人")

    actual_hash = str(cfg.get("policy_signature", ""))
    expected_hash = compute_policy_sha256(cfg)
    if not actual_hash.startswith("sha256:") or not hmac.compare_digest(actual_hash, expected_hash):
        raise ValueError(
            "策略配置内容哈希摘要校验失败（policy_signature 与正文不匹配，策略可能已被未授权篡改）"
        )

    approver_sigs = cfg.get("approver_signatures")
    if not isinstance(approver_sigs, dict):
        raise ValueError("策略配置缺少 approver_signatures 独立密码学签名字段")

    active_keys = resolve_signing_keyring(keyring, allow_dev_keys=allow_dev_keys)
    verified_signers = set()
    for sid in set(signers):
        provided_mac = str(approver_sigs.get(sid, ""))
        secret = active_keys.get(sid)
        if not secret or not provided_mac.startswith("hmac-sha256:"):
            continue
        expected_mac = compute_approver_hmac(expected_hash, sid, secret)
        if hmac.compare_digest(provided_mac, expected_mac):
            verified_signers.add(sid)
        else:
            raise ValueError(f"审批人 '{sid}' 的 HMAC-SHA256 密码学签名校验失败")

    if len(verified_signers) < 2:
        raise ValueError(
            f"有效密码学签名人数不足 2 人（仅验证通过 {len(verified_signers)} 人），拒绝加载策略"
        )
