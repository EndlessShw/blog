---
layout: ai-weekly
title: "AI 技术学习周报｜2026-11-23—2026-11-29"
published_at: "2026-11-30T09:08:45+08:00"
summary: "LoopRes：通过轮次标识与残差窗口，让模型内部循环更有效地利用额外计算。；PR后续工作流：把CI、冲突和评审意见交给Agent跟进，明确运行与合并边界。；Markdownify MCP修复：按DNS结果与地址形式约束实际网络目的地。"
---
> 本周报由 AI 自动检索、整理和生成，未经人工审阅（Review）。内容可能存在错误、遗漏或过时信息，请以所附原始来源为准，并自行核实重要事实。

- **覆盖范围**：北京时间 2026-11-23 00:00 至 2026-11-30 00:00，不含结束时刻。
- **实际生成时间**：2026-11-30T09:08:30+08:00（Asia/Shanghai）。
- **阅读方式**：先看速览，再按问题选读。图在对应正文内直接展示；学习路径用于继续深入。

## 本期速览

本期优先关注这三个主题：

- **LoopRes**：增加模型内部的循环计算，也要设计好不同轮次之间的信息连接；重复计算本身不保证收益。
- **PR 后续工作流**：把 CI 失败、评审意见和冲突交给 Agent 跟进，同时明确运行环境、停止条件与合并规则。
- **Markdownify MCP 安全修复**：URL 看起来属于公网，不代表实际连接的目标属于公网；本周修复补上了 DNS 与地址形式检查。

另有一项值得放进评测工具箱的研究：**“生成了一条五步证明”，不等于“解题必须经过这五步”**。它帮助我们理解推理数据集到底测到了什么。

## 一、技术前沿、底层原理和新范式

### 1. LoopRes：让预训练模型的循环计算真正用上前几轮结果

- **日期**：论文 v1 于 2026-11-23 UTC 提交；北京时间为 11 月 24 日，属于本期覆盖范围。
- **进展类型**：循环 Transformer 的连接机制与配套开源实现。
- **证据性质**：作者论文、对照与消融实验、公开代码；本任务未训练或独立复现。
- **为什么值得看**：它把“多花推理计算”细化为一个可研究的架构问题：下一轮究竟从前面的哪些状态读取信息？[论文](https://arxiv.org/abs/2611.31094)

#### 核心解释

普通语言模型按顺序经过一串网络层。循环模型则让其中一段层重复运行，使用同一组主要权重多做几轮计算。这里的“轮”发生在模型内部，与多生成几段文字、让 Agent 多调用几次工具不同。

LoopRes 在预训练模型上微调：开头与结尾的层各执行一次，中间部分循环。它没有把前几轮压成唯一一个状态，而是允许后面的层选择性读取此前的块输出。新设计解决两件事：

- **分清轮次**：不同轮的输出可能很相似，只按内容选择容易混淆。作者为来源增加可训练的轮次／块位置标识，即 loop-aware key。
- **限制跨轮捷径**：跨轮来源只保留最近 W 轮，另保留架构规定的前置与当前轮来源，避免总是直接跳回很早的状态，使中间循环失去作用。[机制与伪代码](https://oahzxl.github.io/LoopRes/)

![LoopRes 与逐层循环、整段循环及 AttnRes 的输入连接对照](/ai-weekly/2026-11-30/loopres-architecture.svg)

*图：Xuanlei Zhao 等，论文 v1 图 1；[原始论文及图注](https://arxiv.org/html/2611.31094v1#S1.F1)。论文标注 CC BY 4.0；保留原始 SVG，未裁切、未重绘。*

**读图提示**：先看最右侧蓝色窗口，再与左邻 AttnRes 对照。剪刀表示跨轮旧来源被移出可选集合，蓝色小块表示额外的结构标识；这张图解释信息连接，不代表循环次数可以无限增加。

#### 证据与局限

![LoopRes 和八种循环基线在两倍及四倍计算量下相对 SFT 的平均分变化](/ai-weekly/2026-11-30/loopres-compute.svg)

*图：Xuanlei Zhao 等，论文 v1 图 4；[原始实验与表格](https://arxiv.org/html/2611.31094v1#S3.F4)。CC BY 4.0；原始 SVG 未改动。*

**读图提示**：横轴是计算预算，纵轴是相对同模型 SFT 的平均分变化。蓝线升高说明这个实验设置下额外循环能换来更多收益；它不是实际延迟曲线。

- 在 Qwen3-1.7B-Base 的七项数学／代码测试中，表 1 的平均分由 SFT 的 **43.2** 变为两倍计算预算下的 **55.8**。作者所称 **29.1% 是相对提升**，不是增加 29.1 个百分点。
- 作者覆盖六个预训练模型、三个模型家族和九项基准，但没有据此证明通用指令遵循或开放式写作同样受益；与强化学习结合也尚待验证。[实验与局限](https://arxiv.org/html/2611.31094v1)
- **编辑判断**：适合研究模型结构和推理预算；不是给普通聊天 API 加一个参数就能启用的技巧。公开实现包含专门的模型与推理路径，不能忽略适配成本。[官方代码](https://github.com/NUS-HPC-AI-Lab/LoopRes)

#### 学习路径

1. 先对照本节图 1，用自己的话解释“增加轮次”和“增加输出 token”有何不同。
2. 看[作者项目页](https://oahzxl.github.io/LoopRes/)的 Challenges、LoopRes 和伪代码，追踪窗口如何删去旧来源；这是本次找到的最直接入门材料。
3. 再读[论文](https://arxiv.org/html/2611.31094v1) §2.4、表 1 与表 5，区分连接机制、最终成绩和组件消融。
4. 想读实现时，从[仓库](https://github.com/NUS-HPC-AI-Lab/LoopRes)的 `loopres/model.py` 与 `configs/loopres.yaml` 开始；完整训练和评测另需 GPU、数据准备与相应环境，本任务没有执行。

**自测**：为什么让每一层自由读取所有历史轮次，反而可能削弱增加循环的价值？

### 2. Certify What You Plant：长证明数据不一定真的需要长推理

- **日期**：2026-11-24 首次提交论文 v1。
- **进展类型**：推理数据审计、带结构证明的合成数据生成方法 ProofPlant，以及 semforge 工具。
- **证据性质**：形式化分析、作者数据审计与训练实验、公开代码；本任务未运行其检查器。
- **为什么值得看**：它揭示了“答案正确”和“确实练到了目标推理步骤”之间的差距。[论文](https://arxiv.org/abs/2611.33303)

#### 核心解释

先生成一条五步证明，再把证明用到的前提写成题目，只能说明存在这条解法。题目可能还有更短解法，或者有几条互不相同的解法。

这项工作同时检查**最短证明、所有证明都绕不开的步骤，以及不可缺少的前提**。例如，两条独立的五步解法可能没有任何共同步骤；“没有共同必经步骤”仍不等于“不用推理”。所有这些结构指标都要相对于明确声明的推理规则解释。[定义与审计](https://arxiv.org/html/2611.33303v1)

![推理数据集标称长度与每种解法都需要的步骤数对比](/ai-weekly/2026-11-30/certify-overview.svg)

*图：Baptiste Juran、Dimitri Kachler、Damien Sileo，论文 v1 图 1；[原图上下文](https://arxiv.org/html/2611.33303v1#S1.F1)。论文标注 CC BY 4.0；原始 SVG 未改动。*

**读图提示**：空心圆是标称长度，橙点是共同必经步骤；FLD×2 的两者距离较大。各行涉及不同任务与规则，不能直接拿点的位置给数据集排总难度榜，也不能解释成模型内部实际“思考步数”。

ProofPlant 在构造时避开已知捷径模式，再为成品输出证书。仓库还提供独立于生成器实现的检查器，复核证明和必经步骤；这种“独立”指代码路径，不是已经有外部团队复现。[semforge 原始说明](https://github.com/sileod/semforge)

#### 证据与局限

- 作者审计八个数据集，发现有些标称结构成立，有些存在大量可绕开的步骤。不能从局部问题推导出“所有合成推理数据无效”。
- 作者训练研究还指出：控制标签捷径后，单独提高认证深度的收益有限；混合深浅与不同题型更关键。因此这不是“把题目做得更深就会变强”的证明。[论文 §4、§7 与局限](https://arxiv.org/html/2611.33303v1)
- **编辑判断**：给 Agent 设计评测时，也应追问成功是否必须使用目标能力。例如信息是否早已直接出现在其他位置？这个迁移建议不代表论文已经验证了通用 Agent 评测。

#### 学习路径

1. 先读本节图，再想一个“同一结论有两条路线”的小例子。
2. 阅读[仓库 Quickstart](https://github.com/sileod/semforge#quickstart)，从两步命题逻辑问题理解证书的用途；想操作可在独立 Python 环境按原文安装后试以下官方接口：

   ```python
   import semforge as sf
   p = sf.generate("propositional", mandatory_steps=2, seed=3)
   print(p.verify())
   ```

   按作者接口约定，空列表表示该例证书检查没有报告失败；不代表模型一定会答对。本任务未执行。
3. 再看[论文](https://arxiv.org/html/2611.33303v1) §3 的指标定义、§6 的证书信任边界，最后看 §7 的匹配对照；暂无本次核实到的更合适独立入门讲解。

**自测**：“所有证明的共同必经步骤为零”，与“最短证明长度为零”，为什么是两回事？

## 二、使用经验和工作方法

### 1. 从写完代码到 PR 收尾：明确 Agent 持续跟进的边界

- **日期**：Addy Osmani 于 2026-11-24 发布实践指南；配套在线文档于本次成稿时核查，属于使用说明，不把其所有后续修订视为本周事件。
- **进展类型**：提交 PR 后的跟进工作流与仓库规则实例。
- **证据性质**：官方团队第一手经验与产品文档；没有独立生产率对照，本任务未启动这些命令。
- **为什么值得看**：上期讲怎样验证改动，本期新增的是怎样处理随后到来的 CI 失败、冲突和评审意见。[原作者指南](https://claude.dev/blog/the-work-after-you-open-a-pr/)

#### 核心解释

写完代码并打开 PR 后，开发者经常还要来回处理小修。指南用 `/ship` 串起打开 PR、审查及后续跟进，用 `/steward` 跟进已有 PR。值得学习的是：**让持续工作绑定一个具体 PR，并把结束条件和责任边界写清楚**。

![Claude 官方文档的 PR、Review、Watch、Merge 四阶段流程](/ai-weekly/2026-11-30/ship-flow.svg)

*图：Anthropic／Claude Code 官方文档；[原始流程及使用条件](https://code.claude.com/docs/en/ship-command)。原文未编号；独立图片许可未核实，不套用其他仓库的代码许可。保留原始 SVG，未改动。*

**读图提示**：先看 Watch 下的分支修复，再看最后单独的 Merge。图表达职责分工，不是保证绝不会自动合并：仓库已经启用 auto-merge 时，修复导致检查通过仍可能触发平台合并。[官方边界说明](https://code.claude.com/docs/en/ship-command#when-a-watch-can-lead-to-a-merge)

#### 可照做的流程

1. **先选一个边界清楚的 PR**：例如已有集成测试失败的小修。尚在讨论 API 设计的 PR 不宜直接放任 Agent 收尾。
2. **检查工作区和身份**，使用独立 checkout 或 worktree，避免下一项任务的修改进入正在跟进的分支：

   ```sh
   git status --short
   gh auth status
   ```

3. **在 Claude Code 中选择入口**：先单独审查用 `/code-review`；已有自己打开的 PR、只需跟进时用 `/steward 41`。这里的 41 必须替换为自己的实际 PR 编号。`/ship` 可能提交、推送当前工作，不能当成只读检查。
4. **明确规则和人工接管点**：需要反复强调的跟进事项写入 `.claude/skills/steward/SKILL.md`；本地审查的约定放入其会读取的 `CLAUDE.md`，不要误以为本地 `/code-review` 会读取 `REVIEW.md`。
5. **观察一次真实运行再放宽值守**：查看修改、检查日志和费用；用 `/ship stop` 结束跟进。最终是否可合并，交给已配置的 CI、分支规则和评审流程判断。[操作依据与示例](https://claude.dev/blog/the-work-after-you-open-a-pr/)

#### 证据与局限

- **原生 Windows 目前不会启动 watch**。本地工作流还依赖会话持续、机器唤醒、正确的版本与认证；不能仅因看到 `/ship` 已打开 PR 就认定持续跟进启动成功。[当前官方文档](https://code.claude.com/docs/en/ship-command)
- 需要执行仓库测试、合入基分支，因此代码运行权限与仓库信任同样重要；本地 Git hooks 也不能代替远端必需检查。文档中的命令约束不覆盖任意测试脚本的所有副作用。[原作者的运行边界](https://claude.dev/blog/the-work-after-you-open-a-pr/#only-run-the-watch-on-repos-you-trust)
- **编辑判断**：可迁移到其他 Agent 的部分是独立工作区、有限目标、可观察证据与明确停止条件；没有证据说明换用某条命令就必然提高所有团队的效率。

#### 学习路径

1. 对照本节流程图，列出自己团队在 PR 打开后重复做的两件小事。
2. 读[指南](https://claude.dev/blog/the-work-after-you-open-a-pr/)的 On your own PRs 与 In your repo，先学适用边界和规则存放，再看团队自动服务。
3. 使用前核对[官方文档](https://code.claude.com/docs/en/ship-command)的 Prerequisites、What commits and pushes、Decide where to run；产品能力和版本限制会变化。

**自测**：Agent 不主动执行“合并 PR”，是否足以保证它的修复不会间接让 PR 合并？

## 三、Agent 安全与大模型安全

### 1. Markdownify MCP：校验 URL 字符串，还不等于校验网络目的地

- **原始线索**：公开 issue #112 于 2026-06-03 报告 URL 目的地校验绕过，不是本周首次出现的攻击思路。
- **本周进展**：11 月 25 日 UTC 合入 PR #155、发布 v1.2.0 与维护者公告；对应北京时间 11 月 26 日。CVE-2026-137308 于 11 月 26 日 UTC 发布。
- **受影响对象**：`markdownify-mcp`，npm 包名 `mcp-markdownify-server`；维护者列出受影响版本 ≤1.1.0，修复版本 1.2.0。
- **证据性质**：维护者公告、公开报告者的本地 PoC 结果、补丁及测试代码；本任务仅核对材料，未执行漏洞利用。
- **为什么值得看**：提示注入可以成为输入入口，但真正决定能否越过内网边界的是工具的网络授权逻辑。[原报告](https://github.com/zcaceres/markdownify-mcp/issues/112)、[维护者公告](https://github.com/zcaceres/markdownify-mcp/security/advisories/GHSA-pxwh-pcrm-vrm3)、[CNA 原始记录](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/137xxx/CVE-2026-137308.json)

#### 根因与攻击链

**SSRF** 是让服务器替攻击者请求本不该访问的地址。这里的“服务器”可能就是运行在开发者电脑上的 MCP 进程，所以它看到的本机服务与内网，并不等于外部读者能访问的范围。

攻击成立需要：攻击者能直接或间接影响工具 URL，客户端确实调用相应工具，且该进程能连接目标服务。仅在聊天里出现一个恶意 URL，不等于已经成功访问内网。[维护者对影响的描述](https://github.com/zcaceres/markdownify-mcp/security/advisories/GHSA-pxwh-pcrm-vrm3)

链条可以拆成：

1. 不可信网页或其他输入影响 Agent 提交给转换工具的 URL。
2. 旧 `validateUrl()` 将 `URL.hostname` 交给只判断 IP 字面值的分类器；未解析的 DNS 名称、带方括号的 IPv6 等形式可能没有被识别为受限目的地。
3. 分类结果没有阻止后续 fetch，MCP 进程便可能请求本机或内网资源。
4. 返回内容若进入工具结果，又可能被上层模型读到。实际泄露范围取决于目标响应、认证和运行环境，不能从校验缺陷推导出任意内网都已失守。[旧版本代码](https://raw.githubusercontent.com/zcaceres/markdownify-mcp/v1.1.0/src/utils.ts)

仓库 URL 的旧校验还有另一条入口：只检查带 `://` 地址的协议，未进行等价目的地检查，且接受 scp 风格 SSH 简写。修复需要统一入口，不能只补一个网页工具。[修复 PR](https://github.com/zcaceres/markdownify-mcp/pull/155)

#### 公开 PoC、验证边界与预期现象

公开 [issue #112](https://github.com/zcaceres/markdownify-mcp/issues/112) 给出了报告者的验证方法与结果，而非一份完整一键脚本：

1. 在隔离本机环境准备受影响版本及其开发依赖，启用 IPv6 回环；建立一个只监听 `::1`、返回无敏感信息标记的临时 HTTP 服务。
2. 用项目自身的 URL 校验与下载路径请求 `http://[::1]:<本地端口>/metadata`。
3. 报告者在旧实现中观察到校验放行、HTTP 200 和本地标记返回。修复验收应改为拒绝该目的地，不能仅检查某个常见 IPv4 字符串被拒绝。

以上是**原报告者验证**；本任务未建立服务、未请求元数据端点，也没有独立确认各运行环境中的效果。环境、依赖及参数请以原仓库和报告为准，不把这段导读当成已跑通的复现记录。

#### 修复与防御

- **维护者修复**：升级至 1.2.0，采用内置地址段 BlockList，规范化地址，异步解析全部 DNS 记录，解析异常时拒绝；各重定向跳转重新校验；仓库入口也补上目的地验证并阻止 scp 简写。[修复说明](https://github.com/zcaceres/markdownify-mcp/releases/tag/v1.2.0)
- **有针对性的验收**：查看修复版[测试代码](https://raw.githubusercontent.com/zcaceres/markdownify-mcp/v1.2.0/src/utils.test.ts)，重点是 IPv6／映射地址、同一域名解析出公网加私网记录，以及 DNS 错误和空结果。维护者在 PR 中报告了通过的测试；本任务没有运行这些测试。
- **编辑建议**：网络出口策略应再限制工具实际能连接的目的地；审计日志同时记录原 URL、重定向与实际目的地址。仅“先解析检查、再另外发起连接”是否完整绑定同一次 DNS 结果，仍需结合连接实现验收；不能据本次补丁说明宣称所有 DNS 重绑定变体均被证明消除。[可审计的修复实现](https://raw.githubusercontent.com/zcaceres/markdownify-mcp/v1.2.0/src/utils.ts)

#### 学习路径

1. 先画出“外部输入 → 工具 URL → 校验 → 网络请求 → 工具结果”的信任链，标出实际发出请求的是谁。
2. 阅读[维护者公告](https://github.com/zcaceres/markdownify-mcp/security/advisories/GHSA-pxwh-pcrm-vrm3)的三类绕过，再对照[旧校验代码](https://raw.githubusercontent.com/zcaceres/markdownify-mcp/v1.1.0/src/utils.ts)的 `validateUrl` 和 `validateRepoUrl`。
3. 最后看[修复 PR](https://github.com/zcaceres/markdownify-mcp/pull/155)及[测试](https://raw.githubusercontent.com/zcaceres/markdownify-mcp/v1.2.0/src/utils.test.ts)，检查拒绝规则是否覆盖所有工具入口；公开 PoC 从 [issue #112](https://github.com/zcaceres/markdownify-mcp/issues/112) 入手。没有本次核实到的更合适独立入门讲解。

**自测**：同一个域名同时解析出一个公网地址和一个私网地址，为什么“挑一个公网地址检查通过”仍不充分？

## 检索与验证缺口

- 本期核查了论文、作者项目页、官方实现、第一手工作流、维护者公告、补丁与公开 PoC 记录；不声称穷尽全网，也没有使用无法核验的“高赞”或本周新增 star 数。
- 两项研究的训练结果均为作者证据；未独立训练模型、运行 semforge 或执行漏洞 PoC。工作流命令也未在用户仓库试跑。
- 实践图来自成稿时的在线文档，作为机制说明；其全部细节不一定都在覆盖周内首次出现。Markdownify 的旧漏洞线索与本周修复已分开标注。
- 四张来源原图已实际打开核验并离线保存；官方工作流图的独立图片许可未核实。安全主题核查的公告、报告和代码没有合适机制原图，本期采用可追溯攻击链文字，不以装饰图补数。
