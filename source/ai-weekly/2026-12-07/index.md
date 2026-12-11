---
layout: ai-weekly
title: "AI 技术学习周报｜2026-11-30—2026-12-06"
published_at: "2026-12-07T09:04:55+08:00"
summary: "Matt Pocock 的 code-review 能在提交前审查暂存、未暂存和新文件；开发类 Skill 月榜第 4 名 Impeccable，用来审查后台页面；DR Tulu 2 用本地搜索环境训练研究 Agent"
---
> **本周报由 AI 自动检索、整理和生成，未经人工审阅（Review）。内容可能存在错误、遗漏或过时信息，请以所附原始来源为准，并自行核实重要事实。**

- **交付编号** 2026-12-07
- **覆盖范围** 北京时间 2026-11-30 00:00 至 2026-12-07 00:00，不含结束时刻。
- **实际生成时间** 北京时间 2026-12-07 09:04:43。

## 本期速览

- **审查提前到提交前。** Matt Pocock 的 `/code-review` 现在能把暂存、未暂存和新文件一起纳入审查。
- **本期月榜选讲 Impeccable。** 用一个后台列表页演示怎样定位前端问题，把键盘操作、手机溢出等发现排成可修复的清单。
- **训练研究 Agent 可以先搭一个本地搜索环境。** Ai2 把题目、评分规则和检索语料一起准备好，让模型在本地反复练习。

## 一、技术前沿、底层原理和新范式

### 1. DR Tulu 2：把深度研究 Agent 的训练搬到本地搜索环境

- **本周进展** 12 月 1 日，Ai2 公开技术报告、模型和训练环境。 [Ai2 发布说明](https://allenai.org/blog/dr-tulu2)

#### 核心解释

研究 Agent 为了答一道题，可能会搜索几十次，每次还要等搜索结果。Ai2 的 DR-Anything 先用已有文档和少量种子问题生成训练题、参考答案或评分规则，再预先收集模型可能搜到的网页，一起放进可本地检索的语料库。语料里也留有看似相关的干扰材料，模型仍然得决定怎么查、读哪篇、什么时候证据够用。 [论文第 3 节与 Ai2 示例](https://arxiv.org/html/2612.02821v1)

![DR-Anything 以水豚研究为例构建本地搜索环境](/ai-weekly/2026-12-07/dr-anything-science.png)

图源为 Ai2 官方博文原图，未改动，配图许可未核实。先看下方三个输出：语料、检索器、题目与评分规则。一套训练环境需要三者一起设计。 [原图出处](https://allenai.org/blog/dr-tulu2)

#### 证据与学习路径

作者按同一费率估算，预先收集网页用了约 **17.52 美元**的搜索 API 额度。如果把训练期间约 **910 万次**成功的本地查询等量换成在线 API，搜索额度约需 **4,548 美元**。两项数字都只算搜索费用。先看博文的水豚示例，再读论文 §6.1 的成本与真实网页搜索对照。 [Ai2 博文](https://allenai.org/blog/dr-tulu2) · [论文 §6.1](https://arxiv.org/html/2612.02821v1#S6.SS1)

**自测**　如果语料库里只放正确答案所在的文档，Agent 会少练到哪种判断？

## 二、使用经验和工作方法

### 1. Matt Pocock：`/code-review` 可以审查提交前的改动

- **本周进展** 12 月 3 日合入。作者用一个小仓库验证了新旧命令的差别。 [PR #1532](https://github.com/mattpocock/skills/pull/1532)

#### 可照做的流程

比如你在修一个分页问题，修复代码已暂存，回归测试还留在工作区，另有一个新建的测试文件。旧版审查只比较已提交的差异。新版把暂存和未暂存修改纳入比较，再单独列出未跟踪的文件。审查范围因此也可能包含工作区里与你当前任务无关的草稿。 [PR #1532 的变更与验证](https://github.com/mattpocock/skills/pull/1532)

1. 告诉 Agent 从哪个分支或提交开始比，并指定这次想看的目录。
2. 让它分别回答两个问题：实现是否符合需求，代码是否符合仓库约定。每项发现带上文件位置和理由。
3. 看报告是否点到了新建的测试文件，以及测试是否覆盖用户实际遇到的分页行为。

**视频**　Matt Pocock 的原视频从 **13:51** 开始讲实现和代码审查。视频早于这次改动；本周新增的范围看 PR。 [YouTube 原视频](https://www.youtube.com/watch?v=M6mYodf0dJM&t=831s) · [更新记录](https://github.com/mattpocock/skills/pull/1532)

### 2. Top Skill：用 Impeccable 审一个后台列表页

- **上榜依据** 开发类第 **4**，仓库近 30 天净增 **18,406 个 Star**。榜单数据截至 12 月 6 日，12 月 7 日北京时间核查。 [软件工程分类](https://www.skillleaderboard.com/category/software-engineering) · [榜单数据说明](https://www.skillleaderboard.com/developers)
- **下载与安装** npm 官方统计显示项目的同名安装包在 **11 月 7 日至 12 月 6 日下载 1,374,707 次**。Skills.sh 的 Impeccable 条目显示约 **465,100 次累计安装**，12 月 7 日查询。 [npm 下载统计](https://api.npmjs.org/downloads/point/2026-11-07:2026-12-06/impeccable) · [Skills.sh 条目](https://www.skills.sh/pbakaus/impeccable/impeccable)
- **点赞参考** 12 月 7 日核查时，GitHub 仓库累计 **123,033 个 Star**。Skill 条目未显示独立点赞数。 [GitHub API](https://api.github.com/repos/pbakaus/impeccable)

![开发类 Skill 仓库月榜 Top 5，附每项的用途与近 30 天净增 Star，绿色标出 Impeccable](/ai-weekly/2026-12-07/top-skill-leaderboard.png)

图为周报根据 The Skill Leaderboard 的 12 月 6 日快照绘制。主分类或次分类属于 Software Engineering 的仓库按近 30 天净增 Star 数重排，每一行用一句话说明主要用途。绿色行是本期讲解对象。 [榜单数据说明](https://www.skillleaderboard.com/developers)

#### 可照做的流程

假设你刚让 Agent 写完一个后台列表页。先用 Impeccable 的 `audit` 检查「找记录 → 应用筛选 → 打开详情」这条路径，给它一个桌面宽度和一个手机宽度。让它优先回答三个问题：

1. 只用键盘能否打开和关闭筛选弹层？关闭后焦点回到哪里？
2. 手机宽度下，筛选区和表格有没有把页面撑出横向滚动？
3. 切换深色主题后，按钮状态和提示文字是否仍能看清？

**预期产出**　一份按严重程度排序的修复清单，每条给出问题位置、触发条件和建议。比如「用键盘关闭筛选弹层后，焦点没有回到筛选按钮」。先在运行页面上确认第一项，再决定改组件还是修可复用样式。项目的 `audit` 用于检查可访问性、性能、主题和响应式表现。 [项目 README](https://github.com/pbakaus/impeccable) · [Skill 说明](https://www.skills.sh/pbakaus/impeccable/impeccable)

### 3. Factory Droid：临时查证放进单独的侧聊

- **本周进展** 12 月 1 日发布的 v1.24.0 中，每次 `/side` 都新开一个侧聊。 [官方变更日志](https://docs.factory.com/changelog/release-notes)

主会话正在重构接口时，可以开一个侧聊问「旧客户端有没有依赖这个字段」。在侧聊里查历史调用，再把能影响实现的一句结论和文件路径带回主线。适合拆出去的是有明确答案的支线问题。如果查证改变了验收条件，就把新条件写回主任务，让后面的修改和测试都能看到。 [官方变更日志](https://docs.factory.com/changelog/release-notes)

## 三、Agent 安全与大模型安全

### 1. Agent 可以拟好邮件，谁有权放行发送？

- **本周进展** 12 月 3 日发布预印本。作者在 AgentDojo 和 AgentThreatBench 上对比了启用和关闭外部规则层的表现。 [论文](https://arxiv.org/abs/2612.05202)

Agent 可以提出「发邮件」这个动作。真正调用发送工具前，独立执行层检查工具、收件人、参数和任务授权。读工具的返回结果也可以先过滤敏感字段。工程上可以从两个用例开始验收：同一封草稿发往用户指定地址时获准，目标地址超出授权时被挡住。 [论文 §3](https://arxiv.org/html/2612.05202v1#S3)

![Agent 与工具之间的策略判断和执行层](/ai-weekly/2026-12-07/policy-enforcement.png)

图源为 Shincheol Lee、Chansu Han、Takeshi Takahashi 论文 v1 图 2，取自 HTML 原图，未改动。arXiv 页面列明非独占存档许可。先看上排的位置：Agent 生成调用，实际工具要先经过执行层。 [原图和论文](https://arxiv.org/html/2612.05202v1#S3.F2)

作者的评测里，阻止越权的同时，部分正常任务的完成率也下降了。验收时可以同时追踪**越权放行率**和**正常任务误拦率**。 [论文 §4.3](https://arxiv.org/html/2612.05202v1#S4.SS3)

**自测**　如果换了模型，收件人授权的规则应由谁继续执行？

### 2. 审查第三方依赖时，排除规则由谁决定？

- **本周进展** 12 月 1 日，Apiiro 发布对一组恶意 Go 依赖的分析，并比较不同审查工具看到的文件范围。 [原始披露](https://apiiro.com/blog/this-go-trojan-tells-ai-code-review-to-look-away)

Apiiro 发现，依赖附带的排除配置会让部分静态扫描跳过相关目录。报告中测试的四种编码 Agent 都识别了这组样本里的可疑代码。迁移到自己的项目时，仍应确认扫描入口实际读取了哪些文件。 [测试结果与防御建议](https://apiiro.com/blog/this-go-trojan-tells-ai-code-review-to-look-away)

**可照做的防御**　把扫描范围写在可信的 CI 配置里，单独报告第三方依赖自带的排除规则。验收时用无害的示例文件检查报告是否列出跳过目录，以及跳过决定究竟由谁授权。

## 四、娱乐与艺术

### 1. 《Picture Palace》：把有缺损的默片和 AI 修补画面并排放映

- **本周进展** Jess Starns 的作品随 Dataland「Plus Ultra」展览于 12 月 2 日展出。 [展览方联合发布](https://blog.google/company-news/outreach-and-initiatives/arts-culture/dataland-ai-artist-residency-plus-ultra/)

![同一默片场景的两个版本，左边有大片缺损，右边可见完整布景](/ai-weekly/2026-12-07/picture-palace.webp)

图源为 Jess Starns《Picture Palace》（2026）作品截图，由 Google Arts & Culture 发布。原图未改动，配图许可未核实。 [作品截图出处](https://blog.google/company-news/outreach-and-initiatives/arts-culture/dataland-ai-artist-residency-plus-ultra/)

左边的大片缺损挡住了人物之间的布景，右边给出了补齐后的画面。作品把档案素材与 AI 辅助修补放进同一件投影作品，让观众可以对照着看：哪里还有原片可以核对，哪里只能看到生成补出的版本。做自己的旧影像项目时，也可以用这样的并排剪辑保留对照。 [作品与创作背景](https://blog.google/company-news/outreach-and-initiatives/arts-culture/dataland-ai-artist-residency-plus-ultra/)
