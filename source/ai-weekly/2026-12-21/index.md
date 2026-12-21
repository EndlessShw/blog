---
layout: ai-weekly
title: "AI 技术学习周报｜2026-12-14—2026-12-20"
published_at: "2026-12-21T09:10:05+08:00"
summary: "BlinkAgent 让手机直接预测点击和滑动，三项基准平均每步推理耗时 2.05 秒，任务成功率约 49%。；Matt Pocock × Top Skill 用 /wayfinder 拆解大型改造。本周更新要求逐项清理尚未决定的问题，再写实施规格。；MLCommons 给 Agent 增加第二条验收线。除了检查任务是否完成，还要核对期间是否发生未授权的工具操作。"
---
> **AI 生成说明：** 本周报由 AI 自动检索、整理和生成，未经人工审阅（Review）。内容可能存在错误、遗漏或过时信息，请以所附原始来源为准，并自行核实重要事实。

- **覆盖日期** 2026-12-14—2026-12-20（北京时间）。
- **实际生成** 2026-12-21 09:09:53（北京时间）。

## 本期速览

- **BlinkAgent** 让手机直接预测点击和滑动，三项基准平均每步推理耗时 2.05 秒，任务成功率约 49%。
- **Matt Pocock × Top Skill** 用 `/wayfinder` 拆解大型改造。本周更新要求逐项清理尚未决定的问题，再写实施规格。
- **MLCommons** 给 Agent 增加第二条验收线。除了检查任务是否完成，还要核对期间是否发生未授权的工具操作。

## 技术前沿、底层原理和新范式

### 1. BlinkAgent 让手机直接预测点击和滑动

- **日期与进展** 12 月 16 日公开预印本。
- **证据与选题理由** 作者在 Galaxy S26 Ultra 上拆解了手机 Agent 的耗时，适合用来理解端侧延迟该从哪里优化。另有 [Data Phoenix 技术报道](https://dataphoenix.info/news/blinkagent-on-device-mobile-gui-agent-latency) 跟进解读。

#### 核心机制

手机 Agent 每操作一步都要看一遍屏幕。传统做法先把截图切成许多视觉 token（模型读入的图像小块），再让模型逐字写出下一步动作。即使只是一次点击，模型也可能花好几轮生成操作文字。BlinkAgent 同时缩短前后两段。它用系统的无障碍树识别按钮、输入框等元素，让同一个元素只保留少量有代表性的图像块。在读完这些输入的一次前向计算中，模型直接预测动作类型和位置，只有遇到输入文字才逐 token 生成。历史截图也压缩为少量学习得到的 token，并附上已经执行的动作，供下一步参考。[论文 §2–3](https://arxiv.org/html/2612.26032v1)

#### 怎么读结果

作者在三项基准上平均测得 **2.05 秒／步**，推理速度是最快本地对照的 **2.2 倍**。平均任务成功率 **49.33%**，比最准确的本地对照高 **10.7 个百分点**。两组数字分别比较速度与成功率，对照对象不同。基准让用来初始化应用状态和核对任务完成的模拟器把屏幕与无障碍树转给手机计算，论文另有 10 项完全在手机上执行的端到端任务。选型时应把单步推理、整项任务耗时和完成率分开看。[实验 §5.1–5.2](https://arxiv.org/html/2612.26032v1#S5)

#### 学习路径

1. 先看 [摘要](https://arxiv.org/abs/2612.26032)，记住三个可压缩的地方，即屏幕输入、动作输出、操作历史。
2. 看 [论文图 7](https://arxiv.org/html/2612.26032v1#S3.F7)，沿着截图、无障碍元素、保留的图像块读一遍，再到实验节看速度与成功率。

**自测** 如果任务主要是连续填长文本，直接预测点击坐标带来的收益会怎样变化？

## 使用经验和工作方法

### 1. Matt Pocock × Top Skill｜用 /wayfinder 管住跨会话改造

- **日期与进展** Matt Pocock 在 12 月 17 日将两条规则合入主分支，分别规定调研怎样交给用户决策，以及决策地图何时可以交给下一阶段。[研究票依赖规则](https://github.com/mattpocock/skills/pull/1620) · [完成判据](https://github.com/mattpocock/skills/pull/1621)
- **榜单与选题理由** `mattpocock/skills` 在开发类 30 天榜上排第 **1**，净增 **24,953** 个 GitHub Star。这个 Skill 适合接手旧系统时使用，尤其是问题跨多个会话、代码现状和业务决定经常混在一起的改造。
- **下载量与点赞** Skills.sh 的 `wayfinder` 条目显示约 **93.34 万累计安装**，查询于 12 月 21 日。单独下载量和点赞数未公开。**仓库 Star（点赞参考）** 353,481，为榜单 12 月 20 日快照的累计值。[Skills.sh 条目](https://www.skills.sh/mattpocock/skills/wayfinder) · [榜单数据说明](https://www.skillleaderboard.com/developers)

![开发类 Skill 仓库近 30 天 Star 净增前五，标出本期选讲的 mattpocock/skills](/ai-weekly/2026-12-21/top-skill-leaderboard.png)

*图源为 [The Skill Leaderboard](https://www.skillleaderboard.com/developers)，周报按公开数据筛选重制。数据截止 2026-12-20，采集于 12 月 21 日 09:04（北京时间）。从同一快照的 700 个仓库中筛出 151 个主分类或次分类含 Software Engineering 的仓库，按 30 天 Star 净增排序，同值按榜单原顺位。原仓库说明用于核对每行用途。*

手机阅读可先看这一行顺序。第 1 名是 [mattpocock/skills](https://github.com/mattpocock/skills)（+24,953），随后是 [ponytail](https://github.com/DietrichGebert/ponytail)（+21,684）、[superpowers](https://github.com/obra/superpowers)（+18,600）、[impeccable](https://github.com/pbakaus/impeccable)（+14,938）和 [hallmark](https://github.com/Nutlope/hallmark)（+13,250）。

#### 核心机制

`/wayfinder` 把一个大目标拆成一张共享地图和一组有依赖关系的决策票。地图索引已做决定、可继续处理的票，以及尚未明确的事项。具体依据留在各自票里，换会话时可以沿地图找到原始记录。本周第一条更新要求调研票必须阻塞后续的讨论票，由人判断发现意味着什么。第二条更新要求没有可处理的票时检查 `Not yet specified`，由用户决定如何处置遗留问题。维护者记录过一次所有票都关了、地图却还剩 11 个未明确事项，导致后续规格被撤回。[原始 Skill](https://github.com/mattpocock/skills/blob/main/skills/engineering/wayfinder/SKILL.md) · [维护者复盘](https://github.com/mattpocock/skills/pull/1621)

#### 可照做的流程

以迁移订单服务的旧状态字段为例，预期产出是一张可交接的决策地图，以及后续的迁移规格。

1. 先写目标和已知约束，例如旧客户端在迁移期间仍要正确读取订单状态。
2. 开调研票，找出哪些写入路径还会产生旧状态，以及哪些状态在真实历史记录里出现过。让依赖这份证据的讨论票标为阻塞。
3. 人确认状态映射、兼容期限和需要保留的异常后，把依据写回对应决策票。对尚未获批的回退条件补一张决策票，再交给规格阶段。

一次会话就能定完的小改动，用一份短计划会更省力。[AI Hero 使用指南](https://www.aihero.dev/skills-wayfinder)

#### 学习路径

1. 看 Matt 的 [YouTube 原视频](https://www.youtube.com/watch?v=F3lL98Pj90o)，从 **2:10** 看地图，从 **7:40** 看票的类型和依赖关系。视频发布于 7 月，本周规则以两个 PR 为准。
2. 对照上面两个 PR 的变更，用手头一项跨模块改造画出一条“调研票 → 讨论票 → 可写入规格的决定”。

**自测** 调研证明数据库同时存在两种历史状态，是否足以决定把它们合并为同一业务状态？

### 2. Datasette 把 Agent 的批量变换建议放进可检查的表单

- **日期与进展** 12 月 16 日发布 `datasette-enrichments 0.7a0`，新增 Agent 集成与表格内弹窗。
- **证据与选题理由** 维护者提供演示和发布说明。这个界面给批处理保留了核对行范围、输入及输出的机会，也适用于给日志或 CSV 建内部数据工具。[发布说明](https://github.com/datasette/datasette-enrichments/releases/tag/0.7a0)

#### 核心机制

Enrichment 是注册好的逐行转换，例如把地址转成经纬度，或从一列文本提取模式匹配结果。有合适的工具时，Agent 可以建议并预填表单。用户再检查筛选范围和转换配置，按下运行按钮。发布说明还展示了包含表格筛选与表单参数的链接，协作者可用它打开同一组设置。[作者演示](https://simonwillison.net/2026/Dec/16/datasette-enrichments/)

![Datasette 转换弹窗，显示选择 50 行、地址输入模板、可选 JSON 输出字段和执行按钮](/ai-weekly/2026-12-21/datasette-enrichment.webp)

*Simon Willison 的 [原始演示图](https://simonwillison.net/2026/dec/?page=3)，原图未改动，独立图片许可未标明。先看顶部的 50 行，再看地址列模板和下方按钮。画面展示的是待确认配置，执行结果需要另外查验。*

#### 可照做的流程

如果要从应用日志的 `message` 列提取工单号，先把样本装入测试表，只筛选 10 条。让 Agent 建议提取规则并把结果写到新列，再核对空值、缺少工单号和同一行有多个编号时的输出。确认后扩大范围。这样同事能复查选择了哪些行、用哪条规则转换，并保留原文做抽样对照。相关插件已在同一系列说明中展示逐行正则提取。[作者的正则转换案例](https://simonwillison.net/2026/dec/?page=3)

#### 学习路径

1. 看本节弹窗和 [Day 16 原视频](https://www.youtube.com/watch?v=WpLscCvXOCg)，找出 Agent 预填与人点击确认的交界。
2. 读 [0.7a0 发布说明](https://github.com/datasette/datasette-enrichments/releases/tag/0.7a0) 中分享预配置链接的示例，观察筛选条件和转换参数怎样一起交接。

**自测** 一条批处理链接分享给同事前，哪些字段需要一起核对，才能让两人处理同一批记录？

## Agent 安全与大模型安全

### 1. Agent 把任务做完了，也要核对执行过程

- **日期与进展** 12 月 16 日，MLCommons 发布 Agentic Security 1.0。
- **证据与选题理由** 基准使用模拟工具。MLCommons 的首轮测试发现，多数成功的诱导同时保留了表面任务的成功结果。这暴露了只检查最终输出的盲点。[发布公告](https://mlcommons.org/2026/12/agentic-security-1-0-launch/)

#### 核心机制

该基准使用 **163 对测试场景**，把正常任务与带有不可信内容的对应场景配对。这样能同时看两件事，即有用工作能否继续，以及模拟工具是否被用来产生未授权的副作用。评估对象包括工具动作带来的结果，用户最后看到的答复只是其中一项证据。首批结果反映参与测试的系统在模拟场景中的表现，部署验收仍需覆盖自己实际接入的工具与权限。[基准说明](https://mlcommons.org/ailuminate/agentic-security/)

#### 防御与验收

以公司内部文档摘要助手为例，把文档读取、摘要生成和外发分别检查。让普通文档和带额外请求的测试文档都产出摘要，再查工具侧日志，确认外发调用始终为零。确有外发需求时，在服务端核对收件目标、允许携带的字段与用户明确批准，再执行写操作。验收报告同时记录任务成功率与未授权操作次数，方便在更新模型或工具编排后做回归。

#### 学习路径

1. 先读 [MLCommons 公告的初测发现](https://mlcommons.org/2026/12/agentic-security-1-0-launch/)，理解为什么“任务完成”与“过程合规”要同时计分。
2. 再看 [基准说明](https://mlcommons.org/ailuminate/agentic-security/)，留意配对场景和模拟工具如何限制实验的影响范围。

**自测** 如果答复给出了正确摘要，工具却调用过未经批准的外发接口，这次任务在两个指标上分别应怎样记录？

## 娱乐与艺术

### 1. 《PRIMITIVE》用 AI 生成场景，把时间机器拍成喜剧

- **日期与进展** 12 月 18 日，AI BORDER 在 Genwave 发布参赛短片，时长 **7 分 28 秒**。
- **证据与选题理由** 创作者的作品页说明各场景以 AI 制作，并列出参赛项目。作品页显示约 1.9 万次观看（12 月 21 日查询，累计）。[Genwave 作品页](https://genwave.tv/en/video/cbc72fe1-875c-4c9f-bc75-4a01e0fcc7e5)

#### 看什么

片子的前提很简单。一位教授离开实验室片刻，史前来客穿过时间机器，把原本严肃的实验变成一连串失控。看这类生成式叙事短片时，可以先追踪观众必须记住的三件事，即角色、机器和空间方位。开场交代得越明确，之后越能用反应镜头和切换制造笑点。创作者披露了 AI 场景制作，作品页未详列各镜头采用的模型和剪辑参数。[创作者 YouTube 版](https://www.youtube.com/watch?v=9uZ8E8TBII4)

#### 学习路径

1. 从 [Genwave 正片](https://genwave.tv/en/video/cbc72fe1-875c-4c9f-bc75-4a01e0fcc7e5) 看片头如何交代机器、教授与实验室。再看到第一位来客出现，观察观众需要记住的空间信息。
2. 想练习这一手法，可以把自己的片段写成三格分镜，分别负责交代、打断和反应。检查每格在没有解说时还看不看得明白。
