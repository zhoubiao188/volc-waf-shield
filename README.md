# volc-waf-shield

用 Java 把「火山引擎云安全 WAF」手里的那几件事自己实现一遍 —— **规则匹配、规范化、限速** —— 然后针对一个真实的商品搜索接口，逐个开关地量。

一句话结论：**上线三周零误报零告警的 WAF，很可能是一条规则都没生效。**

| 场景（64 线程 × 12s） | 吞吐 | 拦截 | 注入成功 | 误拦 |
|---|---|---|---|---|
| 无 WAF，混合攻击 | 7174 QPS | — | **25,720 / 86,087（29.9%）** | — |
| 「旧规则」WAF，混合攻击 | 8723 QPS | 19,843 | **14,051（13.4%）** | 0 |
| 「旧规则」WAF，只打绕过 payload | 6851 QPS | **0** | **41,251 / 82,214（50.2%）** | 0 |
| 「修好的规则」WAF，混合攻击 | 11,497 QPS | 62,070 | **0** | — |
| 「修好的规则」WAF，技术书类正常搜索 | 7634 QPS | 10,207 | 0 | **11.1%** |
| 「收紧后」WAF，技术书类正常搜索 | 6719 QPS | 0 | 0 | **0** |

正常业务流量下，WAF 的代价是 **-2.4% 吞吐、P99 +6ms**，规则判定本身平均 **13µs/请求**。

## 链路

```
bench/Attack ──64 并发──→ Waf(18201) ──HTTP──→ Biz(18200) 商品搜索（LIKE 扫描 6ms，SQL 字符串拼接）
                              │                    │
                              ├ legacy：URI 原样匹配、8 条 String.matches（每次重编译）、先规则后限速、IP 取 XFF 首段
                              ├ fixed ：解码×2 + 注释还原 + 折叠空白 + 预编译 + 危险字符预筛、限速前置、IP 取 XFF 末段
                              └ tuned ：fixed 去掉「裸 or 1=1」规则（在本接口里它只贡献误报）
```

## 目录

```
src/main/java/com/example/volcwaf/
  Biz.java     被保护的业务：搜索接口 + 注入判定 + 统计（18200 / 管理 18203）
  Waf.java     反向代理 + 判定 + 统计（18201 / 管理 18202，管理端口必须独立）
  Rules.java   legacy / fixed / tuned 三套规则 + 规范化 + 令牌桶限速
bench/
  Attack.java  零依赖压测器：normal / mixed / bypass / book / spoof 五种流量
  bench.sh     15 个场景一键跑完
scripts/start.sh  WAF_MODE=off|legacy|fixed|tuned  WAF_RATE=N
```

## 跑起来

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 19)   # 虚拟线程在 19 上还是 preview
./bench/bench.sh                                    # 全量实验，约 4 分钟
WAF_MODE=tuned WAF_RATE=0 ./scripts/start.sh
curl 'http://127.0.0.1:18201/api/search?kw=1%27%20OR%20%271%27%3D%271'   # 403
curl 'http://127.0.0.1:18201/api/search?kw=%E6%89%8B%E6%9C%BA'           # 200
curl -s http://127.0.0.1:18202/admin/stats                              # WAF 计数与自身耗时
./scripts/stop.sh
```

数据来自 Apple M1 Pro / JDK 19.0.2 / 全部本机回环。压测机与业务同机，绝对值偏乐观，但**同一台机器上的相对差异是可比的**。

## 三个能直接搬走的结论

1. **先规范化再匹配**。不解码就等于没规则：`%27`、`%20`、`un/**/ion`、`%2527` 能绕过所有「明文关键字」规则。
2. **规则要跟着接口走**。`or 1=1` 在参数化查询里是噪声，在字符串拼接里是命门；同一个 WAF 对 `/api/search` 和 `/admin/login` 不该用同一套规则。
3. **限速的 key 决定它有没有用**。取 `X-Forwarded-For` 第一段，攻击者每次换一个假 IP 就完全绕过；取链路最右一段（上一跳代理追加的真实地址）才能合并计数。

详细实测过程、代码和踩坑见 [docs/article.md](docs/article.md)。
