# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""三层纯确定性入站预期写操作判定引擎（零大模型依赖，含 Aho-Corasick 多模式自动机与状态位图校验）。"""

from collections import deque
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .models import ExpectedWriteMatch


class _ACNode:
    """Aho-Corasick 自动机 Trie 节点。"""

    __slots__ = ("children", "fail", "outputs")

    def __init__(self) -> None:
        self.children: Dict[str, "_ACNode"] = {}
        self.fail: Optional["_ACNode"] = None
        self.outputs: List[str] = []


class AhoCorasickAutomaton:
    """零依赖确定性多模式字符串匹配自动机（构建 O(Σ|P|)，单次扫描 O(L) 线性时间复杂度）。"""

    def __init__(self, patterns: Iterable[str], case_insensitive: bool = True) -> None:
        self._case_insensitive = case_insensitive
        self._root = _ACNode()
        self._pattern_count = 0
        for raw_pat in patterns:
            if not raw_pat or not raw_pat.strip():
                continue
            pat = raw_pat.strip().lower() if self._case_insensitive else raw_pat.strip()
            self._insert(pat, raw_pat.strip())
        self._build_failure_links()

    @property
    def pattern_count(self) -> int:
        """返回已编译的有效模式串数量。"""
        return self._pattern_count

    def _insert(self, normalized_pat: str, original_pat: str) -> None:
        node = self._root
        for ch in normalized_pat:
            nxt = node.children.get(ch)
            if nxt is None:
                nxt = _ACNode()
                node.children[ch] = nxt
            node = nxt
        if original_pat not in node.outputs:
            node.outputs.append(original_pat)
            self._pattern_count += 1

    def _build_failure_links(self) -> None:
        """通过广度优先搜索（BFS）构建失配转移指针并合并后缀输出集。"""
        queue: deque = deque()
        self._root.fail = self._root
        for ch, child in self._root.children.items():
            child.fail = self._root
            queue.append(child)

        while queue:
            curr = queue.popleft()
            for ch, nxt in curr.children.items():
                queue.append(nxt)
                fail_node = curr.fail
                while fail_node is not self._root and ch not in fail_node.children:  # type: ignore[union-attr]
                    fail_node = fail_node.fail  # type: ignore[union-attr]
                if fail_node is not None and ch in fail_node.children and fail_node.children[ch] is not nxt:
                    nxt.fail = fail_node.children[ch]
                else:
                    nxt.fail = self._root

                if nxt.fail and nxt.fail.outputs:
                    for inherited in nxt.fail.outputs:
                        if inherited not in nxt.outputs:
                            nxt.outputs.append(inherited)

    def search_first(self, text: str) -> Optional[Tuple[int, str]]:
        """在目标文本中线性扫描首个命中的特征词，返回 (结束字符索引, 原始特征词)。"""
        if not text or self._pattern_count == 0:
            return None
        scan_text = text.lower() if self._case_insensitive else text
        node = self._root
        for idx, ch in enumerate(scan_text):
            while node is not self._root and ch not in node.children:
                node = node.fail if node.fail is not None else self._root
            if ch in node.children:
                node = node.children[ch]
            if node.outputs:
                return idx, node.outputs[0]
        return None

    def search_all(self, text: str) -> List[Tuple[int, str]]:
        """在目标文本中单次扫描返回全部命中项列表 [(结束字符索引, 原始特征词), ...]。"""
        if not text or self._pattern_count == 0:
            return []
        scan_text = text.lower() if self._case_insensitive else text
        node = self._root
        hits: List[Tuple[int, str]] = []
        for idx, ch in enumerate(scan_text):
            while node is not self._root and ch not in node.children:
                node = node.fail if node.fail is not None else self._root
            if ch in node.children:
                node = node.children[ch]
            for pat in node.outputs:
                hits.append((idx, pat))
        return hits


class ExpectedWriteEngine:
    """入站请求三层纯确定性预期写基线判定引擎。

    判定层级：
    - 第一层（L1_STATIC_ROUTE）：结构化 API 入口路由或业务工单枚举静态集合 O(1) 匹配；
    - 第二层（L2_AC_BITMAP）：Aho-Corasick 自动机 O(L) 扫描入站自然语言负载 + 目标实体状态位图按位与校验；
    - 第三层（L3_DEFAULT_READONLY）：前两层均未命中或目标实体处于只读终态，确定性回退为只读预期。
    """

    def __init__(
        self,
        l1_write_routes: Optional[Iterable[str]] = None,
        l2_ac_keywords: Optional[Iterable[str]] = None,
        mutable_state_mask: int = 0b11,
    ) -> None:
        self._l1_routes: Set[str] = {
            r.strip().upper() for r in (l1_write_routes or []) if r and r.strip()
        }
        self._automaton = AhoCorasickAutomaton(l2_ac_keywords or [], case_insensitive=True)
        self._mutable_mask = int(mutable_state_mask)

    @classmethod
    def from_config(cls, rules_cfg: Optional[Dict[str, Any]]) -> "ExpectedWriteEngine":
        """从策略配置的 expected_write_rules 节点构建判定引擎。"""
        cfg = rules_cfg or {}
        return cls(
            l1_write_routes=cfg.get("l1_write_routes", []),
            l2_ac_keywords=cfg.get("l2_ac_keywords", []),
            mutable_state_mask=int(cfg.get("mutable_state_mask", 0b11)),
        )

    def evaluate(
        self,
        route_key: str = "",
        inbound_text: str = "",
        entity_state_bitmap: int = 0b01,
    ) -> ExpectedWriteMatch:
        """对入站请求执行确定性预期写判定。

        参数:
            route_key: 结构化入口标识（如 "POST:/api/v1/refunds" 或 "TICKET:REFUND_REQUEST"）。
            inbound_text: 用户原始自然语言请求文本或会话首轮提示词。
            entity_state_bitmap: 目标业务实体当前状态位图（默认为 0b01 可变更活跃态；0 表示已锁定/已完结终态）。
        """
        norm_route = (route_key or "").strip().upper()
        if norm_route and norm_route in self._l1_routes:
            return ExpectedWriteMatch(
                expected_write=True,
                matched_layer="L1_STATIC_ROUTE",
                matched_token=route_key.strip(),
                entity_state_bitmap=entity_state_bitmap,
            )

        hit = self._automaton.search_first(inbound_text or "")
        if hit is not None:
            _, matched_kw = hit
            # 仅当特征词命中且目标实体状态位图与可变掩码按位与非零时，才判定为预期写操作
            if (int(entity_state_bitmap) & self._mutable_mask) != 0:
                return ExpectedWriteMatch(
                    expected_write=True,
                    matched_layer="L2_AC_BITMAP",
                    matched_token=matched_kw,
                    entity_state_bitmap=entity_state_bitmap,
                )

        return ExpectedWriteMatch(
            expected_write=False,
            matched_layer="L3_DEFAULT_READONLY",
            matched_token=None,
            entity_state_bitmap=entity_state_bitmap,
        )
