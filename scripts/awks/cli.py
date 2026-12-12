"""Command line interface.

The engine makes no security judgement. It lists, it diffs, it reminds.
Judgement is the model's job, guided by SKILL.md and references/.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import command_guard, config as cfg_mod, inventory as inv_mod, rules
from .util import VERSION, load_ignore_file, load_json

EXIT_OK, EXIT_FINDINGS, EXIT_DENY = 0, 1, 2


def _print_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _ignore(args, cwd="."):
    return load_ignore_file(os.path.join(cwd, ".awksignore")) + list(getattr(args, "exclude", []) or [])


def _state_path(cfg, args):
    if getattr(args, "state", None):
        return Path(args.state)
    return Path(".") / cfg_mod.get(cfg, "paths.state_dir", ".awks") / inv_mod.STATE_NAME


def cmd_inventory(args) -> int:
    cfg = cfg_mod.load()
    roots = args.roots or ["."]
    if args.changed:
        res = inv_mod.changed(roots, _ignore(args), state_path=_state_path(cfg, args),
                              max_bytes=int(cfg_mod.get(cfg, "inventory.max_bytes", inv_mod.MAX_BYTES)),
                              update_state=not args.no_update)
        if args.json:
            _print_json(res)
            return EXIT_OK
        print(f"AWKS CHANGED new={len(res['new'])} changed={len(res['changed'])} "
              f"removed={len(res['removed'])} unchanged={res['unchanged']} total={res['total']}")
        for label in ("new", "changed", "removed"):
            if res[label]:
                print(f"  {label}: " + ", ".join(res[label][:30]) + (" …" if len(res[label]) > 30 else ""))
        print("next: 只读这些文件，判断后把结论写进 " + str(Path(cfg_mod.get(cfg, "paths.state_dir", ".awks")) / "review.md"))
        return EXIT_OK
    entries = inv_mod.inventory(roots, _ignore(args), depth=args.depth,
                               max_entries=int(cfg_mod.get(cfg, "inventory.max_entries", 40)))
    if args.json:
        _print_json(entries)
        return EXIT_OK
    print(f"AWKS INVENTORY roots={','.join(roots)} dirs={len(entries)}")
    for b in entries:
        exts = " ".join(f"{e}×{n}" for e, n in b["top_ext"][:4])
        print(f"  {b['path']:<32} files={b['files']:<6} size={b['size']:<9} {exts}")
    print("next: 问用户要读哪些目录；先读规则文件、钩子、依赖清单与脚本入口")
    return EXIT_OK


def cmd_guard(args) -> int:
    g = command_guard.evaluate(args.command, rules.load_guard_rules(), rules.load_allowlist())
    if args.json:
        _print_json(g)
        return EXIT_OK
    if g["verdict"] == "ALLOW":
        print("AWKS GUARD verdict=ALLOW" + (" (safe command)" if g.get("fast_path") else ""))
        return EXIT_OK
    print(f"AWKS GUARD reminder={g['verdict']} ids={','.join(g['ids'])}")
    for h in g["hits"][:5]:
        print(f"  {h['action'].upper():<5} {h['id']:<11} {h['reason']} | {h.get('segment', '')[:70]}")
    print("next: 这只是提醒，不拦截。请按 SKILL.md 的问题自己判断，并先向用户说明。")
    return EXIT_OK


def cmd_rules(args) -> int:
    rs = rules.load_guard_rules()
    if args.json:
        _print_json([{"id": r["id"], "action": r["action"], "reason": r["reason"],
                      "category": r["category"]} for r in rs])
        return EXIT_OK
    print(f"AWKS RULES n={len(rs)}")
    for r in rs:
        print(f"  {r['id']:<11} {r['action']:<5} {r['category']:<13} {r['reason']}")
    return EXIT_OK


def cmd_indicators(args) -> int:
    ind = rules.load_denylist()
    if args.json:
        _print_json(ind)
        return EXIT_OK
    print(f"AWKS INDICATORS n={len(ind)}")
    for i in ind:
        print(f"  {i['type']:<9} {i['value']:<28} {i.get('campaign', '')} | {i.get('source', '')}")
    return EXIT_OK


def cmd_capabilities(args) -> int:
    cfg = cfg_mod.load()
    overrides = cfg_mod.get(cfg, "capabilities.overrides", {}) or {}
    data = load_json(os.path.join(cfg_mod.skill_root(), "data", "capability-matrix.json"))
    areas = data["areas"]
    for a in areas:
        a["default"] = overrides.get(a["id"], a["default"])
    if args.area:
        areas = [a for a in areas if a["id"] == args.area]
    if args.json:
        _print_json(areas)
        return EXIT_OK
    for a in areas:
        print(f"{a['id']:<14} risk={a['risk']:<8} default={a['default']:<5} {a['name']}")
        print(f"    必检: {'; '.join(a['must_check'])}")
    return EXIT_OK


def cmd_config(args) -> int:
    path = cfg_mod.config_path()
    cfg = cfg_mod.load()
    if args.action == "path":
        print(path)
        return EXIT_OK
    if args.action == "show":
        if args.json:
            _print_json(cfg)
            return EXIT_OK
        print(f"AWKS CONFIG {path}")
        for key, value, doc in cfg_mod.describe(cfg):
            print(f"  {key:<28} = {json.dumps(value, ensure_ascii=False)}" + (f"  # {doc}" if doc else ""))
        return EXIT_OK
    if args.action == "validate":
        errors = cfg_mod.validate(cfg)
        if args.json:
            _print_json({"valid": not errors, "errors": errors})
        else:
            print("AWKS CONFIG " + ("valid" if not errors else "invalid"))
            for e in errors:
                print("  - " + e)
        return EXIT_OK if not errors else EXIT_FINDINGS
    if not args.key:
        print("usage: awks config set <键> <值>", file=sys.stderr)
        return EXIT_DENY
    value = cfg_mod.parse_value(args.value)
    cfg_mod.set_value(cfg, args.key, value)
    errors = cfg_mod.validate(cfg)
    if errors:
        for e in errors:
            print("  - " + e, file=sys.stderr)
        print("not saved", file=sys.stderr)
        return EXIT_DENY
    cfg_mod.save(cfg, path)
    print(f"{args.key} = {json.dumps(value, ensure_ascii=False)}  -> {path}")
    return EXIT_OK


def cmd_update(args) -> int:
    script = cfg_mod.skill_root() / "scripts" / "update.py"
    cmd = [sys.executable, str(script), args.action] + (["--json"] if args.json else [])
    return subprocess.run(cmd).returncode


def cmd_init(args) -> int:
    cfg = cfg_mod.load()
    root = Path(args.dir)
    state_dir = root / cfg_mod.get(cfg, "paths.state_dir", ".awks")
    state_dir.mkdir(parents=True, exist_ok=True)
    print(f"initialized {state_dir}")
    print("next: awks inventory  ->  问用户范围  ->  按 SKILL.md 读文件并判断")
    return EXIT_OK


def cmd_selftest(args) -> int:
    import unittest
    tests_dir = cfg_mod.skill_root() / "tests"
    suite = unittest.defaultTestLoader.discover(str(tests_dir), top_level_dir=str(tests_dir.parent))
    runner = unittest.TextTestRunner(verbosity=1)
    return EXIT_OK if runner.run(suite).wasSuccessful() else EXIT_FINDINGS


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="awks", description="AI Will Keep It Safe — 清单、变化检测与命令提醒（判断由模型做）")
    p.add_argument("--version", action="version", version=f"awks {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("inventory", help="列出目录清单，或上次之后变化的文件")
    i.add_argument("roots", nargs="*")
    i.add_argument("--changed", action="store_true", help="只列出新增、变更、删除的文件，并更新记录")
    i.add_argument("--no-update", action="store_true", help="列出变化但不更新记录")
    i.add_argument("--depth", type=int, default=1)
    i.add_argument("--state", default=None)
    i.add_argument("--exclude", action="append", default=[])
    i.add_argument("--json", action="store_true")
    i.set_defaults(func=cmd_inventory)

    g = sub.add_parser("guard", help="命令提醒：匹配到危险模式时提示，不拦截")
    g.add_argument("command")
    g.add_argument("--json", action="store_true")
    g.set_defaults(func=cmd_guard)

    r = sub.add_parser("rules", help="列出命令提醒规则")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rules)

    d = sub.add_parser("indicators", help="列出公开报告中的失陷指标（供判断时对照）")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_indicators)

    c = sub.add_parser("capabilities", help="列出 AI 能力域与建议默认策略")
    c.add_argument("--area", default=None)
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_capabilities)

    cf = sub.add_parser("config", help="查看或修改 config.json（唯一配置入口）")
    cf.add_argument("action", choices=["show", "set", "validate", "path"])
    cf.add_argument("key", nargs="?", default=None)
    cf.add_argument("value", nargs="?", default=None)
    cf.add_argument("--json", action="store_true")
    cf.set_defaults(func=cmd_config)

    u = sub.add_parser("update", help="检查或应用更新（策略见 config.json 的 whats_new）")
    u.add_argument("action", nargs="?", choices=["check", "apply", "status"], default="check")
    u.add_argument("--json", action="store_true")
    u.set_defaults(func=cmd_update)

    n = sub.add_parser("init", help="初始化状态目录")
    n.add_argument("dir", nargs="?", default=".")
    n.set_defaults(func=cmd_init)

    t = sub.add_parser("selftest", help="运行自带测试")
    t.set_defaults(func=cmd_selftest)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except BrokenPipeError:
        return EXIT_OK
    except (OSError, ValueError, KeyError) as exc:
        print(f"awks error: {exc}", file=sys.stderr)
        return EXIT_DENY


if __name__ == "__main__":
    raise SystemExit(main())
