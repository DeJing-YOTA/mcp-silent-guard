# -*- coding: utf-8 -*-
# Copyright 2026 MCP Silent Guard Contributors
# SPDX-License-Identifier: Apache-2.0
"""多租户 64 分片分段互斥锁本地预算令牌池（v0.3.0）：
- 租户级独立配额池与独立幂等/防重集合（严防跨租户串额度与串单据）；
- 支持 (tenant_id, resource_type) 复合键 64 分片路由与小时时间窗自动原子滚动重置；
- 支持两阶段执行失败后的原子预算回补（rollback_reservation）。
"""

import hashlib
import threading
import time
from typing import Callable, Dict, List, Optional, Set, Tuple


class _BudgetShard:
    """单个独立加锁的本地配额分片。"""

    __slots__ = ("index", "lock", "remaining")

    def __init__(self, index: int, initial_quota: float) -> None:
        self.index = index
        self.lock = threading.Lock()
        self.remaining = float(initial_quota)


class _TenantBudgetBucket:
    """单租户独立的 64 分片预算桶与跨窗口防重放表。"""

    def __init__(
        self,
        total_cap: float,
        shard_count: int,
        window_seconds: float,
        clock_fn: Callable[[], float],
        dedup_retention_windows: int = 0,
    ) -> None:
        self.total_cap = round(float(total_cap), 4)
        self.shard_count = int(shard_count)
        self.window_seconds = float(window_seconds)
        self.clock_fn = clock_fn
        self.window_epoch = int(self.clock_fn() // self.window_seconds)
        self.dedup_lock = threading.Lock()
        # 防重记忆保留的窗口数；0 表示永久保留（保持既有"跨窗重放仍拒绝"语义）
        self.dedup_retention_windows = max(0, int(dedup_retention_windows))
        # idempotency_key -> (amount, window_epoch)
        self.idempotency_keys: Dict[str, Tuple[float, int]] = {}
        # entity_id -> window_epoch（用于按窗口淘汰，避免只增不删）
        self.consumed_entities: Dict[str, int] = {}
        self.shards: List[_BudgetShard] = self._allocate(self.total_cap, self.shard_count)

    def prune_dedup(self) -> int:
        """按保留窗口淘汰过期的幂等键与已消费实体，回收内存。"""
        if self.dedup_retention_windows <= 0:
            return 0
        cutoff = self.window_epoch - self.dedup_retention_windows
        removed = 0
        with self.dedup_lock:
            stale_keys = [k for k, (_, ep) in self.idempotency_keys.items() if ep < cutoff]
            for k in stale_keys:
                self.idempotency_keys.pop(k, None)
                removed += 1
            stale_ents = [e for e, ep in self.consumed_entities.items() if ep < cutoff]
            for e in stale_ents:
                self.consumed_entities.pop(e, None)
                removed += 1
        return removed

    @staticmethod
    def _allocate(total_cap: float, shard_count: int) -> List[_BudgetShard]:
        per_shard = round(total_cap / shard_count, 4)
        shards = [_BudgetShard(i, per_shard) for i in range(shard_count)]
        diff = round(total_cap - round(per_shard * shard_count, 4), 4)
        shards[0].remaining = round(shards[0].remaining + diff, 4)
        return shards

    def current_epoch(self) -> int:
        return int(self.clock_fn() // self.window_seconds)

    def maybe_rollover(self) -> bool:
        now_ep = self.current_epoch()
        if now_ep <= self.window_epoch:
            return False
        for sh in self.shards:
            sh.lock.acquire()
        try:
            now_ep = self.current_epoch()
            if now_ep <= self.window_epoch:
                return False
            per_shard = round(self.total_cap / self.shard_count, 4)
            diff = round(self.total_cap - round(per_shard * self.shard_count, 4), 4)
            for idx, sh in enumerate(self.shards):
                sh.remaining = round(per_shard + (diff if idx == 0 else 0.0), 4)
            self.window_epoch = now_ep
            self.prune_dedup()
            return True
        finally:
            for sh in reversed(self.shards):
                sh.lock.release()


class ShardedBudgetPool:
    """多租户分段互斥锁本地预算令牌管理器（支持两阶段失败回补）。"""

    def __init__(
        self,
        total_budget_cap: float,
        shard_count: int = 64,
        window_seconds: float = 3600.0,
        clock_fn: Callable[[], float] = time.time,
        dedup_retention_windows: int = 0,
    ) -> None:
        if shard_count < 1:
            raise ValueError("shard_count 必须 >= 1")
        if total_budget_cap < 0:
            raise ValueError("total_budget_cap 不能为负数")
        if window_seconds <= 0:
            raise ValueError("window_seconds 必须 > 0")

        self._shard_count = int(shard_count)
        self._total_cap = round(float(total_budget_cap), 4)
        self._window_seconds = float(window_seconds)
        self._clock_fn = clock_fn
        self._dedup_retention_windows = max(0, int(dedup_retention_windows))

        self._tenants_lock = threading.Lock()
        self._tenants: Dict[str, _TenantBudgetBucket] = {}
        # 预先初始化默认租户以保证零额外延迟
        self._get_tenant_bucket("default")

    def _get_tenant_bucket(self, tenant_id: str) -> _TenantBudgetBucket:
        tid = tenant_id or "default"
        bucket = self._tenants.get(tid)
        if bucket is not None:
            return bucket
        with self._tenants_lock:
            bucket = self._tenants.get(tid)
            if bucket is None:
                bucket = _TenantBudgetBucket(
                    total_cap=self._total_cap,
                    shard_count=self._shard_count,
                    window_seconds=self._window_seconds,
                    clock_fn=self._clock_fn,
                    dedup_retention_windows=self._dedup_retention_windows,
                )
                self._tenants[tid] = bucket
            return bucket

    @property
    def shard_count(self) -> int:
        return self._shard_count

    @property
    def total_cap(self) -> float:
        return self._total_cap

    @property
    def window_epoch(self) -> int:
        return self.window_epoch_for_tenant("default")

    def window_epoch_for_tenant(self, tenant_id: str = "default") -> int:
        b = self._get_tenant_bucket(tenant_id)
        b.maybe_rollover()
        return b.window_epoch

    @property
    def remaining(self) -> float:
        return self.remaining_for_tenant("default")

    def remaining_for_tenant(self, tenant_id: str = "default") -> float:
        b = self._get_tenant_bucket(tenant_id)
        b.maybe_rollover()
        for sh in b.shards:
            sh.lock.acquire()
        try:
            total = sum(sh.remaining for sh in b.shards)
            return round(max(0.0, total), 4)
        finally:
            for sh in reversed(b.shards):
                sh.lock.release()

    def shard_for_composite_key(
        self,
        tenant_id: str = "default",
        resource_type: str = "MONEY",
        fallback_key: str = "",
    ) -> int:
        composite = f"{tenant_id}:{resource_type}:{fallback_key}" if fallback_key else f"{tenant_id}:{resource_type}"
        digest = hashlib.blake2b(composite.encode("utf-8"), digest_size=4).digest()
        return int.from_bytes(digest, "little") % self._shard_count

    def shard_for_key(self, routing_key: str) -> int:
        return self.shard_for_composite_key("default", "MONEY", routing_key)

    def try_reserve(
        self,
        amount: float,
        idempotency_key: str,
        entity_id: Optional[str] = None,
        tenant_id: str = "default",
        resource_type: str = "MONEY",
    ) -> Tuple[bool, str]:
        """在指定租户的目标分片互斥锁内原子校验幂等键、防重实体与剩余额度并执行预占扣减。"""
        amt = round(float(amount), 4)
        if amt <= 0:
            return False, "NON_POSITIVE_OR_NAN_AMOUNT"

        b = self._get_tenant_bucket(tenant_id)
        b.maybe_rollover()

        with b.dedup_lock:
            if idempotency_key in b.idempotency_keys:
                return False, "DUPLICATE_IDEMPOTENCY_KEY"
            if entity_id and entity_id in b.consumed_entities:
                return False, "DUPLICATE_ENTITY_ACTION"

        sub_key = entity_id if entity_id else idempotency_key
        target_idx = self.shard_for_composite_key(tenant_id, resource_type, sub_key)
        target_shard = b.shards[target_idx]

        # 1. 快速单分片路径
        with target_shard.lock:
            if target_shard.remaining >= amt:
                with b.dedup_lock:
                    if idempotency_key in b.idempotency_keys:
                        return False, "DUPLICATE_IDEMPOTENCY_KEY"
                    if entity_id and entity_id in b.consumed_entities:
                        return False, "DUPLICATE_ENTITY_ACTION"
                    b.idempotency_keys[idempotency_key] = (amt, b.window_epoch)
                    if entity_id:
                        b.consumed_entities[entity_id] = b.window_epoch
                target_shard.remaining = round(target_shard.remaining - amt, 4)
                return True, "OK"

        # 2. 严格升序锁跨分片余量借调路径
        for sh in b.shards:
            sh.lock.acquire()
        try:
            total_rem = round(sum(sh.remaining for sh in b.shards), 4)
            if total_rem < amt:
                return False, "BUDGET_TOKEN_EXHAUSTED"

            with b.dedup_lock:
                if idempotency_key in b.idempotency_keys:
                    return False, "DUPLICATE_IDEMPOTENCY_KEY"
                if entity_id and entity_id in b.consumed_entities:
                    return False, "DUPLICATE_ENTITY_ACTION"
                b.idempotency_keys[idempotency_key] = (amt, b.window_epoch)
                if entity_id:
                    b.consumed_entities[entity_id] = b.window_epoch

            needed = round(amt - target_shard.remaining, 4)
            target_shard.remaining = 0.0
            for donor in b.shards:
                if needed <= 0.0:
                    break
                if donor.index == target_idx or donor.remaining <= 0.0:
                    continue
                take = min(donor.remaining, needed)
                donor.remaining = round(donor.remaining - take, 4)
                needed = round(needed - take, 4)
            return True, "OK"
        finally:
            for sh in reversed(b.shards):
                sh.lock.release()

    def rollback_reservation(
        self,
        amount: float,
        idempotency_key: str,
        entity_id: Optional[str] = None,
        tenant_id: str = "default",
        resource_type: str = "MONEY",
    ) -> bool:
        """当下游工具调用失败或超时时，原子回补预占额度并释放幂等/实体锁。"""
        amt = round(float(amount), 4)
        b = self._get_tenant_bucket(tenant_id)
        b.maybe_rollover()

        with b.dedup_lock:
            recorded = b.idempotency_keys.pop(idempotency_key, None)
            if recorded is None:
                return False
            if entity_id:
                b.consumed_entities.pop(entity_id, None)
            _, reserved_epoch = recorded

        # 仅当仍处于同一时间窗内才回补余额（若已跨小时重置回满额则不超上限累加）
        if amt > 0 and reserved_epoch == b.window_epoch:
            sub_key = entity_id if entity_id else idempotency_key
            target_idx = self.shard_for_composite_key(tenant_id, resource_type, sub_key)
            for sh in b.shards:
                sh.lock.acquire()
            try:
                curr_sum = round(sum(s.remaining for s in b.shards), 4)
                refund_room = max(0.0, round(b.total_cap - curr_sum, 4))
                add_back = min(amt, refund_room)
                b.shards[target_idx].remaining = round(b.shards[target_idx].remaining + add_back, 4)
            finally:
                for sh in reversed(b.shards):
                    sh.lock.release()
        return True

    def replay_deduction(
        self,
        amount: float,
        idempotency_key: str,
        entity_id: Optional[str] = None,
        deducted_at_ms: Optional[int] = None,
        tenant_id: str = "default",
    ) -> None:
        """供本地 WAL 崩溃恢复时幂等重放已提交扣减流水。"""
        b = self._get_tenant_bucket(tenant_id)
        with b.dedup_lock:
            if idempotency_key in b.idempotency_keys:
                return
        if deducted_at_ms is not None:
            event_epoch = int((deducted_at_ms / 1000.0) // self._window_seconds)
            if event_epoch < b.current_epoch():
                with b.dedup_lock:
                    b.idempotency_keys[idempotency_key] = (round(float(amount), 4), event_epoch)
                    if entity_id:
                        b.consumed_entities[entity_id] = b.window_epoch
                return
        self.try_reserve(amount=amount, idempotency_key=idempotency_key, entity_id=entity_id, tenant_id=tenant_id)

    def refill(self, new_total_cap: Optional[float] = None, tenant_id: str = "default") -> None:
        """手动强制刷新指定租户的令牌桶总额度。"""
        b = self._get_tenant_bucket(tenant_id)
        cap = round(float(new_total_cap if new_total_cap is not None else b.total_cap), 4)
        per_shard = round(cap / b.shard_count, 4)
        diff = round(cap - round(per_shard * b.shard_count, 4), 4)
        for sh in b.shards:
            sh.lock.acquire()
        try:
            b.total_cap = cap
            b.window_epoch = b.current_epoch()
            for idx, sh in enumerate(b.shards):
                sh.remaining = round(per_shard + (diff if idx == 0 else 0.0), 4)
        finally:
            for sh in reversed(b.shards):
                sh.lock.release()
