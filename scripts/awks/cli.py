"""Command line interface.

Every default comes from config.json (see awks/config.py); flags only override.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import baseline, command_guard, config as cfg_mod, fingerprint as fp_mod, report, scanner, skill_auditor
from .signatures import by_id, load_allowlist, load_denylist, load_guard_rules, load_rules
from .util import VERSION, human_size, load_ignore_file, load_json

EXIT_OK, EXIT_FINDINGS, EXIT_DENY = 0, 1, 2


def _print_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _rules_and_ignore(args, cfg, cwd="."):
    rules = load_rules()
    ignore = (list(cfg_mod.get(cfg, "scan.ignore", []))
              + load_ignore_file(os.path.join(cwd, ".awksignore"))
              + list(getattr(args, "exclude", []) or []))
    return rules, ignore


def cmd_scan(args) -> int:
    cfg = cfg_mod.load()
    roots = args.roots or ["."]
    rules, ignore = _rules_and_ignore(args, cfg)
    if args.inventory:
        inv = scanner.inventory(roots, ignore)
        if args.json:
            _print_json(inv)
            return EXIT_OK
        print(f"AWKS INVENTORY roots={','.join(roots)} dirs={len(inv)}")
        for b in inv[:40]:
            exts = " ".join(f"{e}×{n}" for e, n in b["top_ext"][:4])
            print(f"  {b['path']:<32} files={b['files']:<6} size={b['size']:<9} {exts}")
        print("next: 询问用户要检查哪些目录，再用 awks scan <选中目录> 做全量扫描")
        return EXIT_OK

    st_path = baseline.state_path(".", args.state)
    use_state = (not args.no_state and not args.full and bool(cfg_mod.get(cfg, "scan.incremental", True)))
    state = baseline.load_state(st_path) if use_state else None
    cats = args.categories.split(",") if args.categories else (cfg_mod.get(cfg, "scan.categories") or None)
    categories = set(cats) if cats else None
    max_files = args.max_files if args.max_files is not None else (cfg_mod.get(cfg, "scan.max_files") or None)
    max_findings = args.max_findings if args.max_findings is not None else cfg_mod.get(cfg, "scan.max_findings", 12)
    redact = bool(cfg_mod.get(cfg, "scan.redact", True)) and not args.no_redact
    result = scanner.scan(roots, rules, ignore_patterns=ignore, state=state,
                          incremental=state is not None, redact_snippets=redact,
                          max_files=max_files, categories=categories,
                          max_bytes=int(cfg_mod.get(cfg, "scan.max_bytes", scanner.MAX_BYTES)))
    kept, suppressed = baseline.filter_accepted(state, result["findings"])
    view = dict(result)
    view["findings"] = kept
    view["summary"] = scanner.summarize(view)

    if args.explain:
        targets = {str(Path(r)) for r in roots}
        sel = [f for f in kept if any(f["path"] == t or f["path"].startswith(t.rstrip("/") + "/") for t in targets)]
        if args.json:
            _print_json(sel)
            return EXIT_OK
        rmap = by_id(rules)
        print(f"AWKS EXPLAIN matches={len(sel)}")
        for f in sel:
            r = rmap.get(f["rule"])
            print(f"  {f['severity'].upper()} {f['rule']} {f['path']}:{f['line']}")
            print(f"    片段: {f['snippet'][:140]}")
            if r:
                print(f"    说明: {r.desc} | 风险: {r.why} | 建议: {r.fix}")
        return EXIT_OK

    if args.json:
        _print_json(view)
    else:
        print(report.digest_scan(view, max_findings=max_findings, accepted=suppressed))

    if not args.no_state:
        new_state = baseline.build_state(result, roots, previous=state)
        baseline.save_state(st_path, new_state)
        if not args.json:
            print(f"state saved: {st_path}")
    if not args.no_report:
        rp = Path(args.report) if args.report else st_path.parent / "report.md"
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(report.markdown_report(view, state), encoding="utf-8")
    return EXIT_FINDINGS if view["summary"]["verdict"] in ("CRITICAL", "HIGH") else EXIT_OK


def cmd_audit_skill(args) -> int:
    cfg = cfg_mod.load()
    rules = load_rules()
    audit = skill_auditor.audit_skill(args.path, rules, load_denylist(),
                                      ignore_patterns=args.exclude,
                                      thresholds=cfg_mod.get(cfg, "audit", {}))
    max_issues = args.max_issues if args.max_issues is not None else cfg_mod.get(cfg, "audit.max_issues", 10)
    if args.json:
        _print_json(audit)
    else:
        print(report.digest_skill_audit(audit, max_issues=max_issues))
    return EXIT_DENY if audit["verdict"] == "BLOCK" else (EXIT_FINDINGS if audit["verdict"] == "REVIEW" else EXIT_OK)


def cmd_guard(args) -> int:
    g = command_guard.evaluate(args.command, load_guard_rules(), load_allowlist())
    if args.json:
        _print_json(g)
    else:
        print(report.digest_guard(g))
    if args.hook:
        return EXIT_OK if g["verdict"] == "ALLOW" else EXIT_DENY
    return {"ALLOW": EXIT_OK, "ASK": EXIT_FINDINGS, "DENY": EXIT_DENY}[g["verdict"]]


def cmd_fingerprint(args) -> int:
    cfg = cfg_mod.load()
    roots = args.roots or ["."]
    rules, ignore = _rules_and_ignore(args, cfg)
    scan_result = None
    if not args.no_scan:
        st_path = baseline.state_path(".", args.state)
        state = baseline.load_state(st_path)
        scan_result = scanner.scan(roots, rules, ignore_patterns=ignore, state=state,
                                   incremental=state is not None,
                                   max_files=int(cfg_mod.get(cfg, "fingerprint.max_files", 3000)) or None)
    prof = fp_mod.fingerprint(roots, ignore, scan_result=scan_result)
    if args.json:
        _print_json(prof)
    else:
        print(report.digest_fingerprint(prof))
    return EXIT_OK


def cmd_state(args) -> int:
    st_path = baseline.state_path(".", args.state)
    state = baseline.load_state(st_path)
    if args.action == "show":
        if not state:
            print(f"no state at {st_path}")
            return EXIT_OK
        s, c = state["summary"], state["counts"]
        print(f"AWKS STATE {st_path} updated={state['updated_at']} verdict={s['verdict']} files={c['files']} "
              f"findings={c['findings']} accepted={len(state.get('decisions', {}).get('accepted', []))}")
        return EXIT_OK
    if args.action == "reset":
        if st_path.is_file():
            st_path.unlink()
        print(f"state removed: {st_path}")
        return EXIT_OK
    if not state:
        print("no state yet; run awks scan first")
        return EXIT_FINDINGS
    for key in args.keys:
        baseline.accept(state, key, args.note or "")
    baseline.save_state(st_path, state)
    print("accepted: " + ", ".join(args.keys))
    return EXIT_OK


def cmd_explain(args) -> int:
    rmap = by_id(load_rules())
    gmap = {g["id"]: g for g in load_guard_rules()}
    for rid in args.ids:
        r = rmap.get(rid)
        if r:
            print(f"{r.id} [{r.severity}/{r.category}] {r.desc}")
            print(f"  风险: {r.why}")
            print(f"  建议: {r.fix}")
            if r.note:
                print(f"  备注: {r.note}")
            continue
        g = gmap.get(rid)
        if g:
            print(f"{g['id']} [{g['action']}/{g['category']}] {g['reason']}")
            continue
        print(f"unknown rule: {rid}")
    return EXIT_OK


def cmd_rules(args) -> int:
    rules = load_rules()
    if args.category:
        rules = [r for r in rules if r.category == args.category]
    if args.json:
        _print_json([{"id": r.id, "category": r.category, "severity": r.severity, "desc": r.desc}
                     for r in rules])
        return EXIT_OK
    cats = {}
    for r in rules:
        cats.setdefault(r.category, []).append(r)
    for cat, rs in cats.items():
        print(f"[{cat}] {len(rs)}")
        for r in rs:
            print(f"  {r.id:<12} {r.severity:<8} {r.desc}")
    return EXIT_OK


def cmd_indicators(args) -> int:
    ind = load_denylist()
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
        print(f"    守卫: {', '.join(a['guard_rules'])}")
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
    ig = root / ".awksignore"
    if not ig.exists():
        ig.write_text("# 每行一个忽略模式（fnmatch），例如：\n# node_modules/\n# examples/unsafe-skill/\n",
                      encoding="utf-8")
    print(f"initialized {state_dir} and {ig}")
    print("next: awks scan --inventory  ->  询问用户范围  ->  awks scan <目录> --full")
    return EXIT_OK


def cmd_selftest(args) -> int:
    import unittest
    tests_dir = cfg_mod.skill_root() / "tests"
    suite = unittest.defaultTestLoader.discover(str(tests_dir), top_level_dir=str(tests_dir.parent))
    runner = unittest.TextTestRunner(verbosity=1)
    return EXIT_OK if runner.run(suite).wasSuccessful() else EXIT_FINDINGS


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="awks", description="AI Will Keep It Safe — AI 代理安全检查引擎")
    p.add_argument("--version", action="version", version=f"awks {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="扫描文件（默认增量：只重扫变化的文件）")
    s.add_argument("roots", nargs="*")
    s.add_argument("--full", action="store_true", help="忽略基线做全量扫描")
    s.add_argument("--state", default=None)
    s.add_argument("--no-state", action="store_true")
    s.add_argument("--no-report", action="store_true")
    s.add_argument("--report", default=None)
    s.add_argument("--json", action="store_true")
    s.add_argument("--inventory", action="store_true", help="只列目录清单，用于让用户选择范围")
    s.add_argument("--explain", action="store_true", help="输出所给路径的全部发现及说明")
    s.add_argument("--max-findings", type=int, default=None, help="默认取 config.json 的 scan.max_findings")
    s.add_argument("--categories", default=None)
    s.add_argument("--exclude", action="append", default=[])
    s.add_argument("--max-files", type=int, default=None)
    s.add_argument("--no-redact", action="store_true")
    s.set_defaults(func=cmd_scan)

    a = sub.add_parser("audit-skill", help="安装前审计技能/插件目录")
    a.add_argument("path")
    a.add_argument("--json", action="store_true")
    a.add_argument("--max-issues", type=int, default=None)
    a.add_argument("--exclude", action="append", default=[],
                   help="忽略的路径模式（审计本技能自身时用于排除特征字符串文件）")
    a.set_defaults(func=cmd_audit_skill)

    g = sub.add_parser("guard", help="执行前评估一条命令")
    g.add_argument("command")
    g.add_argument("--json", action="store_true")
    g.add_argument("--hook", action="store_true", help="钩子模式：ASK 也视为阻断")
    g.set_defaults(func=cmd_guard)

    f = sub.add_parser("fingerprint", help="判断仓库类型（AI 编写特征）")
    f.add_argument("roots", nargs="*")
    f.add_argument("--json", action="store_true")
    f.add_argument("--no-scan", action="store_true")
    f.add_argument("--state", default=None)
    f.add_argument("--exclude", action="append", default=[])
    f.set_defaults(func=cmd_fingerprint)

    st = sub.add_parser("state", help="查看/更新基线状态")
    st.add_argument("action", choices=["show", "accept", "reset"])
    st.add_argument("keys", nargs="*")
    st.add_argument("--note", default="")
    st.add_argument("--state", default=None)
    st.set_defaults(func=cmd_state)

    e = sub.add_parser("explain", help="查看规则说明")
    e.add_argument("ids", nargs="+")
    e.set_defaults(func=cmd_explain)

    r = sub.add_parser("rules", help="列出签名规则")
    r.add_argument("--category", default=None)
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rules)

    i = sub.add_parser("indicators", help="列出公开报告中的失陷指标")
    i.add_argument("--json", action="store_true")
    i.set_defaults(func=cmd_indicators)

    c = sub.add_parser("capabilities", help="列出 AI harness 能力域与默认策略")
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

    n = sub.add_parser("init", help="初始化状态目录与 .awksignore")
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
