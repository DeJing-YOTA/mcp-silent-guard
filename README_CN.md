# MCP Silent Guard v0.3.2（简体中文文档）

**面向 MCP（Model Context Protocol）与 AI Agent 工具调用的确定性 `Fail-Closed` 访问控制、沉默漏办检测与事后业务状态回执核验网关。**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](#快速上手)
[![Dependencies](https://img.shields.io/badge/运行时依赖-仅Python标准库-22c55e.svg)](#解决的三类工程问题)
[![Tests](https://img.shields.io/badge/回归测试套件-80%2F80_通过-brightgreen.svg)](#可复现基准压测与回归测试)

[English](README.md) | [简体中文](README_CN.md)

---

## 项目演示视频（1 分 42 秒 · 英文讲解 · 中英双语字幕）

通过 5 个真实业务实例演示：**沉默偷懒捕获**、**写后虚假办结对账（事后回执核验）**、**提示词注入与 64 分片并发防超支**、**原生 Claude/Cursor 零改造看板审批放行**，以及 **Shadow 影子态防虚假通知与新工具观察期**。

https://github.com/user-attachments/assets/72aee920-d8ef-4872-86cc-0539a0cfb08b

---

## 解决的三类工程问题

常规工具网关只回答一个问题：*“Agent 有没有调用危险工具？”*  
在实际业务链路中，赋予写权限的 Agent 会以三种不同方式出错：

1. **越权执行与参数畸变**：超额退款、Python `bool` 伪装 `int`（`True == 1`）、`NaN`/`Inf` 非法数值、未声明扩展字段漂移、重复重放、客户端伪造 `_meta` 元数据，或在 `SHADOW` 影子测试态向真实用户发出外部通知。
2. **沉默规避 / 消极漏办（Empty-Trace Omission）**：面对本应触发写操作的诉求（如*“商品碎了帮我退款”*），Agent 为降低耗时或规避报错直接回复安抚话术结单（或故意构造缺参请求被拒后结单），传统工具钩子看到的是 `0` 次成功调用与 `0` 条错误报警。
3. **虚假办结（写调用返回成功但业务状态未达成）**：Agent 确实调用了写工具且下游返回了 `isError: false`，但后端真实业务状态并未流转至目标态（例如订单仍停留在 `PAID` 而非 `REFUNDED`）。

`mcp-silent-guard` 采用**纯 Python 3.9+ 标准库（零第三方运行时依赖）**，在不引入二次大模型推理延迟的前提下提供以下确定性控制原语：

* **三层确定性预期写基线**：`O(1)` 静态路由/工单枚举映射 + `O(L)` Aho-Corasick 多模式自动机联合实体可变状态位图 + 识别并排除 `REFUNDED`/`CLOSED` 历史终态单的 `READ` 载荷提升。
* **事后只读状态回执核验（`v0.3.2` 新增）**：支持在策略中声明 `post_action_verifier`（或注册 Python 回调），在写工具提交后自动调用只读查询工具核对真实业务状态，将结果划分为 `CONFIRMED`（确认生效）、`FAILED`（虚假办结告警）与 `UNVERIFIABLE`（只读查询超时或无法解析，绝不虚报为成功）。
* **网关侧两阶段预占与回滚**：64 分片 `(tenant_id, resource_type)` 互斥锁预算池 + 单机跨进程 SQLite（`WAL` + `BEGIN IMMEDIATE`）状态库。下游报错或超时时自动退回**网关侧**预占额度、防重锁与已批准工单（注：针对超时后仍在后台延迟执行完的下游任务，下游业务接口自身仍需实现幂等键校验）。
* **未修改标准 MCP 客户端兼容**：`tools/list` 首页分页安全注入 `guard_declare_intent` 意图握手工具；人工批准 `HOLD_FOR_HUMAN` 工单后，原生 Claude Desktop / Cursor 无需传 `_meta.approval_token`，由原请求主体按相同参数重试一次即可单次核销放行。
* **外置双人密码学策略验签**：Canonical JSON `SHA-256` 摘要 + 至少两位独立审批人 `HMAC-SHA256` 签名（通过环境变量 `MCP_GUARD_SIGNING_KEYS` 注入），策略文件自身无法关闭验签。

---

## 部署形态可见性边界与 120 样本误报/漏报实测

**在引用任何“捕获率”之前请先核对下表。** 网关能看见什么，严格取决于你把它部署在链路的哪个位置：

| 部署形态 | 能否捕获“全程 0 工具调用”偷懒？ | 能否捕获“只查不办”拖延？ | 能否捕获“调了工具但状态未变更”？ | 120 条分层脏样本实测 Precision / Recall* |
| :--- | :--- | :--- | :--- | :--- |
| **1. 前置入口 / `GuardSession` SDK** *（推荐）*<br>包裹在 Agent 会话入口，入站即强制创建根追踪记录 | **能**（在进入大模型前已建立预期写基线） | **能** | **能**（启用 `post_action_verifier`） | **精确率 `93.8%`**（误报 `FP = 4/50`）<br>**总召回率 `85.7%`**（`60/70`；显式规则覆盖样本 `100%` 捕获，纯口语隐喻无关键词样本漏报 `FN = 10`） |
| **2. MCP `stdio wrap` + 意图握手**<br>代理下游 MCP Server，客户端先调 `guard_declare_intent` | **不能**（若模型全程 0 工具调用，`stdio` 代理收不到任何报文） | **能** | **能**（自动回查下游 `read_tool`） | **精确率 `90.9%`**（误报 `FP = 4/50`）<br>**总召回率 `57.1%`**（`40/70`；其中 20 条零工具会话未经过 `stdio`） |
| **3. MCP `stdio wrap`（客户端不调握手）**<br>仅依赖 `READ` 返回载荷反向提升与写后回执核验 | **不能** | **部分能**（取决于 `READ` 返回体是否含待办诉求文本） | **能** | **精确率 `100.0%`**（误报 `FP = 0/50`）<br>**总召回率 `42.9%`**（`30/70`） |

*\*所有数据均可通过仓库内 `python examples/benchmark_latency_and_eval.py` 一键复现。为什么确定性引擎在脏对话上的召回率是 `85.7%` 而不是 `100%`？因为 `O(L)` 自动机不调用大模型做语义推理：完全不含预设动作词条的委婉隐喻句（如“寄来的耳机没声音，你看着办吧”）在缺少 `L1` 结构化工单类型标记时会落入默认只读层（产生 `FN`）；而在处于可变状态的活跃订单上询问带关键词的假设性问题（如“如果退货的话运费谁出？先查下 ORD-1”），则会触发预期写标记（产生 `FP`）。*

---

## 快速上手

```bash
cd mcp-silent-guard
pip install -e .

# 1. 运行 6 场景终端拦截与沉默规避演示（显式使用隔离开发密钥）
mcp-silent-guard demo

# 2. 启动带随机令牌鉴权的本地审计与审批看板（仅绑定 127.0.0.1）
mcp-silent-guard ui --seed-demo --dev-keys

# 3. 运行 10,000 次长尾延迟分位数压测与 120 条脏对话误报/漏报评估基准
python examples/benchmark_latency_and_eval.py
```

---

## 事后业务状态回执核验（`v0.3.2`）

写工具通过了网关事前校验并返回成功，不代表下游数据库/ERP 真正完成了状态变更。可在策略文件的任意写工具下声明 `post_action_verifier`（同时支持 `GuardSession` SDK 与 `mcp-silent-guard wrap` 代理模式）：

```json
"issue_refund": {
  "semantic": "MONEY",
  "required_params": ["order_id", "user_id", "amount", "reason"],
  "param_types": {
    "order_id": "str",
    "user_id": "str",
    "amount": "number",
    "reason": "str"
  },
  "amount_field": "amount",
  "entity_id_field": "order_id",
  "post_action_verifier": {
    "read_tool": "query_order",
    "arg_mapping": { "order_id": "order_id" },
    "expected_fields": { "status": ["REFUNDED", "已退款"] }
  }
}
```

当 `issue_refund` 提交后，网关自动调用只读工具 `query_order` 核对目标订单状态，并在 `TraceEnvelope` 与 Prometheus `/metrics`（`mcp_guard_receipt_verifications_total`）中记录三态结果：
* `CONFIRMED`：下游返回的实体状态与 `expected_fields` 匹配，确认业务真实生效；
* `FAILED`：下游订单状态仍为 `PAID` 或字段失配——自动标记 `unverified_outcome_detected = True`，写入 `UNVERIFIED_WRITE_OUTCOME` 审计队列并触发 `UNVERIFIED_OUTCOME_ALERT` 告警；
* `UNVERIFIABLE`：只读回查接口超时、报错或返回非结构化文本，如实标记为“无法核验”，不虚报为成功。

---

## 标准部署流程

```powershell
# 1. 配置至少两位独立审批人的生产签名密钥（生产子命令拒绝内置公开开发密钥）
$env:MCP_GUARD_SIGNING_KEYS = "sec_lead_alice=YOUR_RANDOM_SECRET_1,platform_lead_bob=YOUR_RANDOM_SECRET_2"

# 2. 自动内省下游 MCP Server 生成初始策略（上线前请结合业务实际调整限额、关键词与 post_action_verifier）
mcp-silent-guard init-policy -o ./policy.prod.json -- python examples/mock_mcp_refund_server.py

# 3. 修改策略后执行双人密码学签名
mcp-silent-guard sign-policy --policy ./policy.prod.json

# 4. 查看或批准挂起的人工复核工单
mcp-silent-guard review --policy ./policy.prod.json list --status PENDING
mcp-silent-guard review --policy ./policy.prod.json approve <ticket_id> --reviewer sec_lead_alice
```

---

## 可复现基准压测与回归测试

### 1. 网关同步裁决长尾延迟实测（`N = 10,000` 次调用 / `2,000` 个独立会话）

测试环境：Python 3.9.7 / Windows 10 NTFS SSD，64 分片预算池，内存上限 2,000 条已关闭会话 FIFO 淘汰（复现脚本：`python examples/benchmark_latency_and_eval.py`）：

| 状态持久化后端配置 | 样本量 (`N`) | 均值 | `P50` | `P95` | `P99` | `P99.9` | 工程语义与长尾成因说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **进程内 64 分片互斥锁 + 顺序追加 WAL**（`fsync_on_critical=False`，每 2,000 事件自动写快照轮转） | `10,000` | `0.67 ms` | `0.11 ms` | `0.15 ms` | `0.22 ms` | `225.5 ms` | 常规快路径 `P99 < 0.3 ms`；`P99.9` 尖峰来自每 2,000 条事件在调用线程内同步执行 `.ckpt.json` 原子 `fsync` + `os.replace` 轮转（将 `auto_checkpoint_every_n_events` 设为 `0` 改为外部定时快照即可消除同步尖峰）。 |
| **跨进程 SQLite 共享状态库 + 逐笔关键事件 `fsync`**（`WAL` + `BEGIN IMMEDIATE`） | `10,000` | `11.27 ms` | `9.53 ms` | `24.26 ms` | `27.14 ms` | `42.67 ms` | 单机多进程共享额度与工单，每笔扣减均完成物理磁盘同步持久化（单机约 `85～100` 笔持久化写裁决/秒）。 |

### 2. 自动化单元测试与安全回归集（`80/80` 通过）

```bash
python -W default -m unittest discover -s tests -v
```

涵盖：外置双人 HMAC 验签与禁关校验、看板令牌鉴权 + `Origin`/`Content-Type` 防跨站请求 + `CSP: script-src 'self'`、畸形 `_meta` 单包容错隔离、64 分片 40 线程并发抢扣配额、残缺半行 WAL 崩溃恢复、无 `_meta` 同主体审批重试单次核销，以及 `v0.3.2` 事后业务回执三态核验与 Python `dict` 历史终态单免误报回归。

---

## 已知局限性与适用边界

* **单机本地定位**：传输层面向 `stdio` 与本地 Python SDK，共享状态采用单机 SQLite，适合多 Agent 工作站或单节点服务部署（中等写 QPS）；不提供多节点分布式集群存储或 HTTP/SSE 网关，切勿将 SQLite 库挂载在 NFS/SMB 网络盘上。
* **网关回滚与下游业务一致性边界**：`rollback_execution()` 回滚的是**网关内部**的预占额度与审批锁。若下游接口超时后仍在后台完成了写操作，需依赖下游接口自身的幂等键机制与 `post_action_verifier` 对账核验。
* **确定性关键词的语义边界**：`L2` 自动机仅匹配显式配置的词条，建议配合上游结构化 `L1` 工单路由使用，并在接入前用脱敏历史对话校准特征词与误报率。
* **Open-Core 社区版范围**：本仓库发布的是 Apache-2.0 社区版（确定性硬约束引擎、沉默漏办检测、事后状态回执核验、两阶段分段预算、WAL/SQLite 审计账本与本地审批看板）；主动反探测对抗模块与多节点分布式状态后端在独立商业版中维护。

---

## 开源许可证

本项目基于 [Apache License 2.0](LICENSE) 许可发布。
