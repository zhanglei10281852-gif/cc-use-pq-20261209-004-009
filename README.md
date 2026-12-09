# VisitWitness 上门陪伴凭证取证台

社区陪伴服务的质量核查员可以用本项目复核合成的上门到访记录。派出工作台、随行终端和见证端共同写入一次试验。即使终端各自报告了到访、确认和离开，发生时刻也可能已超出派出工作台给出的授权。报告保留判断依据、原始二进制日志、制品身份、每条证据的发生时间及接收顺序。

所有标识和时刻都来自项目内的合成台架。台架只运行项目自带的 ELF 程序。判读规则用于台架试验。

## 使用环境

Linux x86-64，Node.js 22.23.4，npm 10.9.9，GCC 12.2.0，GNU Binutils 2.40。项目采用 Node.js 内置库。下面三项可以在离线环境完成。

```sh
npm run build
npm test
npm run acceptance
npm run forensics
```

`npm run forensics` 用项目自带 ELF 实际跑出普通双组与接收拥塞两组负载，对照 128 KiB 预算核查十项条件（预算、设备正常结束、覆盖与容量处置、撤销保留且不误放、另一场独立有效），全部通过时退出码为 0。

构建时核对被测 ELF 的 GNU build ID 和取证符号。采集时临时编译制品，让工作台及其子进程向 FD 3 写出二进制记录。各进程结束后清理临时文件。案卷目录应位于支持硬链接的本机文件系统，不要通过外部程序同时改动已收录文件。

## 现场案卷

```sh
node bin/visit.js collect --cabinet work --id morning --situation routine
node bin/visit.js review --cabinet work --id morning
node bin/visit.js tape --cabinet work --id morning --visit 41
node bin/visit.js frame --cabinet work --id morning --number 2
```

工况包括正常到访（`routine`）、授权撤回（`revoked`）、未见确认（`unconfirmed`）、超时后到访（`late`）和两组到访交错（`parallel`）。另外两个台架工况服务于有资源上限的取证：`paired` 是同台架上的普通双组运行（41/凭号 91 已在 tick 300 被撤销，42/凭号 92 全程完整，共 14 帧 448 字节）；`congested` 在同一业务时间线外连续产生 900 个背景场次（每场 6 帧），全流共 5414 帧、173248 字节，真实超过固定 128 KiB 原始证据预算。`review` 复核案卷摘要并从原始记录重算。每组到访的结论分为 `confirmed`、`outside-authority`、`needs-evidence`。终端时间使用单轮合成时钟的毫秒刻度。授权从发放时刻起有效，到有效期届满、撤回、会合窗口届满或已结案的最早时刻失效，失效点本身不再有效。见证在到访后、离开前，最多晚于到访 150 毫秒。确认的接触时间至少为 60 毫秒。

`tape` 显示接收顺序与推定的发生顺序，`frame` 解释一帧所用的派出依据，`sources` 分别显示三个来源。用 `timing` 查接收先后与发生时钟的差异。该命令统计一条记录到达时，已经收到的记录中有几条的发生时刻更晚。同一时刻不构成一次顺序倒置。`extract` 按连续帧范围给出精确字节副本及原始位置，片段保留源证据引用。

`compare --cabinet DIR --a ID --b ID` 比较同制品及判读规则下的证据变化和结论。`reproduce` 重跑已登记的工况并比较，接收顺序不同可以得出相同的业务结果。`list` 支持按 ID 分页，损坏文件继续可见。`qualify` 以给定案卷的制品和判读版本查看五类工况的台架覆盖，重复的同工况同字节证据合并计数。扫库上限或坏档会使覆盖结论待定。

资料文件保存完整字节和摘要。CRC32 与 SHA-256 用于检测证据损坏，目录仅面向授权本地使用者。程序以 JSON 输出结果，成功取到试次证据后可正常返回待证或超授权结论。退出码 64 表示参数问题，66 表示没有该记录，73 表示同编号已提交，1 表示采集或复核失败。

## 有资源上限的取证（固定 128 KiB 原始预算）

核查工具处理不过来、又不能挂起现场终端时，采集走有界取证通道：采集器持续排空 FD 3，任何预算压力都不会杀死或阻塞发出记录的工作台与终端子进程，设备按自身流程走到退出码 0；预算只约束**保全下来的原始证据**。预算常量固定为 `RAW_BUDGET_BYTES = 128 * 1024`（4096 帧，与协议帧长 32 字节一致），不随工况或参数改变。

```sh
node bin/visit.js collect   --cabinet work --id busy-01 --situation congested
node bin/visit.js forensics --cabinet work --id busy-01 --situation congested [--policy authority-first|tail]
node bin/visit.js review    --cabinet work --id busy-01
node bin/visit.js coverage  --cabinet work --id busy-01 [--visit 41]
node bin/visit.js frame     --cabinet work --id busy-01 --number 5
node bin/visit.js extract   --cabinet work --id busy-01 --first 5 --last 5
node bin/visit.js bench     --cabinet work/fb --prefix demo
npm run forensics
```

`collect --situation paired|congested` 会自动转入有界通道并写入 `visit-witness/forensic-evidence-1` 案卷；旧五类工况仍走完整严格磁带路径，超预算即按 `BUDGET` 失败（行为不变）。`forensics` 显式运行单个有界工况并归档；`bench` 同一次构建内跑 `paired` 与 `congested`，并对同一拥塞流分别用主策略和朴素尾段策略出报告，返回十项核查结果；`bin/forensics-bench.js`（即 `npm run forensics`）默认把三组案卷保存在 `work/forensic-runs/` 下的独立运行目录，便于随后回查。

**容量处置策略**（`--policy`）：

- `authority-first`（默认）：按证据层级确定性保留——先保批次终止帧；再保工作台权威链 `open/grant/revoke/close`，预算紧张时角色优先序为 `revoke > grant > open > close`；随后按场次整链填充 `arrive/verify/depart`，含撤销的场次优先，余量按最早接收次序分配，装不下的链按接收序保留前缀并登记缺失。所有保留帧都是原始 32 字节的精确副本，帧号仍是全流接收序号。
- `tail`：朴素基线，只保留最后 4096 帧，对应“容量不足直接留最后一段”。它会把位于第 5 帧的撤销挤出保留窗，用于对照演示该做法如何藏起已发生的撤销。

**取证覆盖与报告口径**。案卷与 `review`/`coverage` 报告列明：预算字节/帧数；全流接收字节、帧数、坏帧、重送与序号冲突；保留字节/帧数、丢弃帧数与字节、溢出量、保留比例、容量状态（`complete`/`budget-trimmed`/`selective`）和处置方式（`authority-chain-priority`/`keep-last-segment`）；按来源、事件类型、按场次（含每种关键事实的接收/保留计数与整链完整性）的覆盖；每条撤销事实的接收/保留位置；被丢弃帧的逐条清单（物理帧号、类型、来源序号、场次、原因）。归档读取时重算 CRC、帧索引与保留字节的一致性、磁带摘要和判读结论，任何不一致按 `ARCHIVE` 拒绝。

判读仍按既有授权规则对**保留帧**重算，并遵守证据克制：保全范围不足以证明某场仍持有效许可时，该场只能给 `needs-evidence`，报告列出可复核的 `knownFacts`（带帧号/来源/序号/时刻与字节引用）和具名 `pendingReasons`（如 `no-verify`、`capacity-dropped-revoke`），绝不输出 `confirmed`。每场授权只按自己的到访号与凭号成窗：一场忙时丢失的旁证（例如 41 的见证帧）不影响另一场（42/凭号 92）独立成链并说明有效范围（发放 260、截止 1800）。

自建负载对照的实测口径（每次运行接收顺序可能因多进程交错而不同，业务结论稳定）：`paired` 接收 14 帧 448 字节、覆盖 100%，41 判 `outside-authority`（撤销时刻 300 为截止点，其后到访/见证/离开均越权），42 判 `confirmed`；`congested` 接收 5414 帧 173248 字节，主策略保留恰好 4096 帧 131072 字节、丢弃 1318 个背景事实帧，41/42 关键链 7/7 与 6/6 全保，撤销在物理第 5 帧可字节回查，41 仍为 `outside-authority`（撤销后不误放），42 仍为 `confirmed`；`tail` 基线中撤销状态为 `received-but-not-preserved`，41/42 均降为 `needs-evidence` 并给出容量丢弃原因，证明尾段策略会隐藏撤销而有界报告不会据此放行。

## 原生字节协议

每帧 32 字节。开头是 ASCII `VLOG`，后接版本、事件类型、来源和保留位四个字节。其余为小端无符号整数，依次是来源内发送序号、到访编号、派出凭号、相对发生时刻、按事件类型解释的附属值、前 28 字节的 CRC32。来源区分派出工作台、现场终端和见证端。每个来源的发送序号从 1 开始，独立于记录的发生时钟。字节完全相同的同序号重送只算一次；同序号不同内容、断号、尾帧不全或终止帧后还有字节都会使采集失败。

| 事件 | 取证来源 | 附属值 |
|---|---|---|
| open | 工作台 | 预计结案上限 |
| grant | 工作台 | 授权有效期上限 |
| revoke | 工作台 | 0 |
| arrive | 终端 | 0 |
| verify | 见证端 | 0 |
| depart | 终端 | 0 |
| close | 工作台 | 0 |
| end | 工作台 | 本轮声明的到访数 |

严格磁带读取（旧五类工况与 `readTape`）要求物理帧不超过 4096、原始字节不超过 128 KiB，超出以 `BUDGET` 失败；有界取证通道（`wire/budget.js` 的 `FrameLog` 与 `selectRetention`）对全流逐帧校验但不设接收上限，再把保全副本裁剪到同一固定 128 KiB，帧的原始物理序号与字节在案卷索引中保留。新增 `paired`/`congested` 工况只复用上述八种帧，不引入新事件类型；`congested` 的背景场次到访号为 1000–1899、凭号 5000–5899，结束帧声明 902 个到访。

