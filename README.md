# DNS 转发实验（FastAPI + dnslib）

终端仍向同一个 DNS 地址发起 UDP A 查询，本服务按**可热更新的后缀规则**把查询转发
到不同上游解析器；规则通过 FastAPI 提供的 HTTP 接口在 `/docs` 页面维护。
规则与仍有效的答复缓存放数据卷持久化：容器被强制结束并重建后，最后生效的规则和
仍在 TTL 内的 A / 带 SOA 的 NXDOMAIN 答复会自动恢复（停机时间计入 TTL）。

## 架构

```
终端 (UDP A 查询)
      │ 127.0.0.1:5300/udp
      ▼
┌─────────────────────────────── dns_forwarder ───────────────────────────────┐
│ UDP 协议层 (asyncio DatagramEndpoint)                                        │
│   ├─ 仅接受 A 查询，其他类型返回 REFUSED；畸形报文直接丢弃                    │
│   ├─ 规则匹配：最长 DNS 后缀优先，无匹配走 default_upstream                   │
│   ├─ 缓存层：A 答复 / 带 SOA 的 NXDOMAIN，按墙钟 TTL 过期，命中时回写剩余 TTL │
│   └─ 在途查询：每个查询一个 loop 任务，每次上游尝试一个独立 UDP socket        │
│ 持久化层 (dns_forwarder/persistence.py)                                       │
│   └─ /data/state.json：规则 + 缓存一个 JSON 文档，临时文件 + os.replace 原子写 │
│ FastAPI 控制面 (0.0.0.0:8080)：/docs、/rules、/cache、/inflight、/stats      │
└──────────────┬───────────────────────────────────┬──────────────────────────┘
               ▼                                     ▼
        upstream-a:5353/udp                    upstream-b:5353/udp
        (mock_upstream, 可延迟应答)            (mock_upstream, 可延迟应答)
        控制面 8090                             控制面 8091

              命名数据卷 forwarder-state 挂载到 /data，重建/强退不丢状态
```

所有组件运行在同一个 asyncio 事件循环里（转发器内部），因此规则更新、缓存失效、
在途查询改投都在同一次 API 调用中同步完成，**不等待任何上游应答**。

## 持久化与崩溃恢复语义

| 需求 | 实现 |
| --- | --- |
| 首次启动用初始规则，之后从数据卷恢复 | 数据卷无 `state.json`（或文档损坏）时回退到 `RULES_FILE` 初始规则；存在则恢复最后生效的规则与缓存 |
| 恢复仍有效的 A 与带 SOA 的 NXDOMAIN | 缓存条目（含原始 wire 报文、上游、墙钟过期时刻）随规则写入同一文档，启动时逐条校验并丢弃已过期项 |
| 停机时间计入 TTL | 缓存改用墙钟 `time.time()` 记录 `stored_at/expires_at`；进程停机期间 TTL 照常流逝，重启即对过期条目失效 |
| 改规则 / 清缓存与缓存变更一起落盘才报成功 | 管理调用在规则锁内：先暂存新规则、算出要驱逐的键，再把“规则 + 变更后缓存”原子写盘，写成功才提交生效；`POST /cache/flush` 同样先把空缓存落盘再清内存 |
| 强退也不能恢复已清空 / 改路失效的条目 | 成功的管理调用返回前，新状态已 `fsync` 落盘；旧条目不在新文档里，重启无法复活 |
| 管理操作写盘失败 | 返回 HTTP 500，回滚暂存规则，内存规则 / 缓存 / 在途转发保持原样，`stats.persistence_failures` 计数 |
| 上游答复写盘失败 | 照常把答复回给客户端，但该答复不进内存缓存、不落盘（`stats.persistence_failures` 计数），下次查询重新走上游 |
| 原子性 | 临时文件 + `os.replace` + 目录 `fsync`，任何时刻只可能读到上一份完整文档或新文档 |

## 关键语义与实现方式

| 需求 | 实现 |
| --- | --- |
| 最长后缀匹配，无匹配走默认上游 | `dns_forwarder/rules.py` 的 `Matcher.match`，规则不可变快照 + 单调版本号 |
| 按 TTL 缓存 A 答复 | 取应答区最小 TTL；命中缓存时按墙钟已存放时间递减所有 RR 的 TTL（跳过 EDNS OPT） |
| 缓存带 SOA 的 NXDOMAIN | RFC 2308：负向 TTL = min(SOA RR TTL, SOA MINIMUM)；无 SOA 的 NXDOMAIN、NODATA、SERVFAIL、TTL=0 一律不缓存 |
| 改规则不等上游、立即生效 | `PUT/POST/DELETE /rules` 在规则锁内暂存 diff、落盘成功后同步生效，立即返回失效/改投计数 |
| 改走其他上游的域名立即停用旧缓存 | diff 对比每个缓存条目“产生它的上游”与新规则选出的上游，不同即驱逐并随规则一起落盘；上游未变的条目保留原过期时间 |
| 在途查询随即改投新上游 | 取消当前 attempt 任务并关闭其 socket，loop 任务按新规则重选上游重新发起；写盘失败则整体回滚，在途查询不受影响 |
| 丢弃迟到的旧应答 | 每次 attempt 使用一次性 socket，取消即关闭，旧上游迟到报文被内核丢弃；另有一层“应答上游 ≠ 当前规则上游则丢弃”的防御检查（`stale_replies_discarded`） |
| 上游超时或失败返回 SERVFAIL | `UPSTREAM_TIMEOUT`（默认 2s）超时、socket/ICMP 错误、应答无法解析均回 SERVFAIL，且不缓存、不忙等重试 |
| 上游未变的域名继续命中原缓存 | 失效判定只看上游端点是否变化，TTL 窗口不重置 |

## HTTP 接口（交互式文档：`http://127.0.0.1:8080/docs`）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/rules` | 查看当前规则集 |
| PUT | `/rules` | 整体替换规则集（先落盘后生效；失败返回 500 且原样保留），body：`{"default_upstream": "host:port", "rules": [{"suffix": "lab.example.com", "upstream": "host:port"}]}` |
| POST | `/rules` | 新增/更新单条后缀规则（同上持久化语义） |
| DELETE | `/rules/{suffix}` | 删除单条后缀规则（默认规则不可删；同上持久化语义） |
| GET | `/cache` | 缓存条目与剩余 TTL |
| POST | `/cache/flush` | 清空缓存：空缓存与当前规则一起落盘成功后才清内存，失败返回 500 |
| GET | `/inflight` | 在途查询、当前上游、尝试次数 |
| GET | `/stats` | 计数器（查询、命中、改投、取消、SERVFAIL、超时、`persistence_failures` 等） |
| GET | `/health` | 存活探针 |

写盘失败统一返回 `500`，响应体形如
`{"detail": {"error": "persistence_failed", "message": "..."}}`；此时规则、缓存与
在途转发均保持调用前状态。

上游控制面（模拟上游）：`PUT /records/{qname}` 配置记录、`POST /delay`
配置逐域名/全局应答延迟、`GET /counters` 查询统计。

## 用 Docker Compose 启动

```bash
docker compose up --build
# 转发器：127.0.0.1:5300/udp，规则 API：http://127.0.0.1:8080/docs
# 上游 A 控制面：http://127.0.0.1:8090，上游 B：http://127.0.0.1:8091
```

转发器把持久化状态写到命名数据卷 `forwarder-state`（容器内 `/data/state.json`）。
重建容器（含 `docker compose up --force-recreate`、`docker kill` 后重启）不会清空
该卷：终端继续查询同一地址即可命中仍在 TTL 内的缓存；只有显式 `docker compose down
-v` 删除数据卷才会回到初始规则。

让 A 对某个域名慢应答 3 秒：

```bash
curl -X POST 127.0.0.1:8090/delay -H 'content-type: application/json' \
  -d '{"qnames": {"slow.lab.example.com.": 3.0}}'
```

把 `lab.example.com` 从 A 切到 B（落盘成功后立即生效，旧缓存驱逐、在途查询改投）：

```bash
curl -X PUT 127.0.0.1:8080/rules -H 'content-type: application/json' -d '{
  "default_upstream": "upstream-a:5353",
  "rules": [{"suffix": "lab.example.com", "upstream": "upstream-b:5353"}]
}'
```

## 不依赖 Docker 的本地验证

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tests/integration_test.py     # 功能端到端：7 组 51 项断言
.venv/bin/python tests/persistence_test.py     # 持久化端到端：SIGKILL 重建等 7 组 50 项断言
```

持久化测试用真实子进程 + SIGKILL 验证：规则/A/NXDOMAIN 缓存恢复、停机计入 TTL、
改路与清缓存的强一致性、只读数据卷下管理操作返回 500 且状态不变、上游答复写盘失败
时照常回包但不入缓存。

## 目录结构

```
dns_forwarder/            转发服务（规则、缓存、在途注册表、持久化、UDP、FastAPI、入口）
  persistence.py          数据卷上的原子状态文档（规则 + 缓存）与崩溃恢复加载
mock_upstream/            可配置/可延迟的模拟 DNS 上游 + 两份 zone
config/                   初始规则（compose 用容器别名，本地测试用 127.0.0.1）
tests/integration_test.py 功能端到端测试（7 组 51 项断言）
tests/persistence_test.py 持久化端到端测试（SIGKILL/重建/写盘失败，7 组 50 项断言）
docker-compose.yml        forwarder + upstream-a + upstream-b + 命名数据卷
```
