#!/usr/bin/env python3
"""Check for and apply updates to the installed AWKS skill.

    python3 scripts/update.py check [--json]     # 0=最新, 10=有更新, 20=无法判断
    python3 scripts/update.py apply [--json]     # 拉取并替换运行时文件
    python3 scripts/update.py status [--json]    # 只看本地记录，不联网

The mode (always / ask_me / no) lives in config.json under "whats_new".
The script never asks anyone; the caller (the AI) decides what to do with the
result. Updating keeps the user's config.json values and adds new keys.
"""
from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from awks import config as awks_config  # noqa: E402

RUNTIME = ["SKILL.md", "VERSION.json", "scripts", "data", "references", "rules"]
INSTALL_RECORD = "install.json"


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def parse_version(text):
    """'1.2.3' -> (1, 2, 3); unparsable parts become 0."""
    if not text:
        return None
    core = str(text).strip().lstrip("v").split("-")[0].split("+")[0]
    parts = []
    for p in core.split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    if not parts:
        return None
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def parse_ls_remote(output: str):
    for line in (output or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].endswith("/main") or (len(parts) == 2 and "heads/" in parts[1]):
            return parts[0]
    return None


def _http_json(url: str, timeout: int):
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "awks-update",
        **({"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"]} if os.environ.get("GITHUB_TOKEN") else {}),
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def remote_head(repo: str, branch: str, timeout: int = 20):
    """Commit sha of the remote branch. Tries git, falls back to the GitHub API."""
    url = f"https://github.com/{repo}.git"
    if shutil.which("git"):
        try:
            out = subprocess.run(["git", "ls-remote", url, f"refs/heads/{branch}"],
                                 capture_output=True, text=True, timeout=timeout)
            if out.returncode == 0:
                sha = parse_ls_remote(out.stdout)
                if sha:
                    return sha, "git"
        except (subprocess.SubprocessError, OSError):
            pass
    try:
        data = _http_json(f"https://api.github.com/repos/{repo}/commits/{branch}", timeout)
        return data.get("sha"), "api"
    except (urllib.error.URLError, ValueError, KeyError, OSError):
        return None, "none"


def remote_version(repo: str, branch: str, timeout: int = 20):
    try:
        data = _http_json(f"https://api.github.com/repos/{repo}/contents/VERSION.json?ref={branch}", timeout)
        raw = base64.b64decode(data["content"]).decode("utf-8")
        return json.loads(raw).get("version")
    except (urllib.error.URLError, ValueError, KeyError, OSError):
        return None


def local_version(root: Path = ROOT):
    try:
        return json.loads((root / "VERSION.json").read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError):
        return None


def local_head(root: Path = ROOT):
    if (root / ".git").exists() and shutil.which("git"):
        try:
            out = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                                 capture_output=True, text=True, timeout=10)
            if out.returncode == 0:
                return out.stdout.strip(), "git"
        except (subprocess.SubprocessError, OSError):
            pass
    try:
        rec = json.loads((root / INSTALL_RECORD).read_text(encoding="utf-8"))
        return rec.get("commit"), "install.json"
    except (OSError, ValueError):
        return None, "none"


def check(cfg=None, root: Path = ROOT) -> dict:
    cfg = cfg or awks_config.load()
    repo = awks_config.get(cfg, "update.repo")
    branch = awks_config.get(cfg, "update.branch", "main")
    timeout = int(awks_config.get(cfg, "update.timeout_seconds", 20))
    l_sha, l_src = local_head(root)
    r_sha, r_src = remote_head(repo, branch, timeout)
    l_ver, r_ver = local_version(root), None
    if not (l_sha and r_sha):
        r_ver = remote_version(repo, branch, timeout)
    status = "unknown"
    if l_sha and r_sha:
        status = "up_to_date" if l_sha == r_sha else "update_available"
    elif l_ver and r_ver:
        lv, rv = parse_version(l_ver), parse_version(r_ver)
        status = "up_to_date" if lv is not None and rv is not None and rv <= lv else "update_available"
    return {"status": status, "checked_at": now_iso(), "repo": repo, "branch": branch,
            "local": {"version": l_ver, "commit": l_sha, "source": l_src},
            "remote": {"version": r_ver, "commit": r_sha, "source": r_src},
            "whats_new": awks_config.get(cfg, "whats_new")}


def decide(mode: str, status: str) -> str:
    """What the caller should do: apply | ask | skip | none."""
    if mode == "always":
        return "apply" if status == "update_available" else ("skip" if status == "unknown" else "none")
    if mode == "ask_me":
        return "ask" if status == "update_available" else "none"
    return "skip"


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    dest = dest.resolve()
    for member in tar.getmembers():
        target = (dest / member.name).resolve()
        if not str(target).startswith(str(dest)):
            raise ValueError(f"unsafe path in archive: {member.name}")
    tar.extractall(dest)


def apply_from_tarball(root: Path, tar_bytes: bytes, commit=None, repo=None, branch=None) -> dict:
    """Replace runtime files from a source tarball; keep the user's config values."""
    with tempfile.TemporaryDirectory(dir=str(root.parent)) as tmp:
        tmp_path = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
            _safe_extract(tar, tmp_path)
        entries = [p for p in tmp_path.iterdir() if p.is_dir()]
        src = entries[0] if len(entries) == 1 else tmp_path
        replaced = []
        for name in RUNTIME:
            s = src / name
            if not s.exists():
                continue
            d = root / name
            if s.is_dir():
                if d.exists():
                    shutil.rmtree(d)
                shutil.copytree(s, d, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            else:
                shutil.copy2(s, d)
            replaced.append(name)
        user_cfg = {}
        try:
            user_cfg = json.loads((root / "config.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        new_defaults = {}
        try:
            new_defaults = json.loads((src / "config.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        # 逐键合并：用户改过的值优先，新版本带来的新键补上；旧版本里已不存在的键在这一步去掉
        merged = awks_config.migrate(awks_config._deep_merge(new_defaults, user_cfg))
        (root / "config.json").write_text(
            json.dumps({k: v for k, v in merged.items() if not k.startswith("_")},
                       ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (root / INSTALL_RECORD).write_text(json.dumps({
        "repo": repo, "branch": branch, "commit": commit, "updated_at": now_iso(),
        "method": "tarball", "version": local_version(root),
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"replaced": replaced, "commit": commit, "version": local_version(root)}


def apply(cfg=None, root: Path = ROOT) -> dict:
    cfg = cfg or awks_config.load()
    repo = awks_config.get(cfg, "update.repo")
    branch = awks_config.get(cfg, "update.branch", "main")
    timeout = int(awks_config.get(cfg, "update.timeout_seconds", 20))
    r_sha, _ = remote_head(repo, branch, timeout)
    if (root / ".git").exists() and shutil.which("git"):
        out = subprocess.run(["git", "-C", str(root), "pull", "--ff-only", "origin", branch],
                             capture_output=True, text=True, timeout=max(60, timeout * 3))
        if out.returncode != 0:
            return {"status": "failed", "method": "git", "error": (out.stderr or out.stdout).strip()[-300:]}
        sha, _ = local_head(root)
        return {"status": "updated", "method": "git", "commit": sha, "version": local_version(root)}
    url = f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "awks-update"}),
                                    timeout=max(60, timeout * 3)) as resp:
            data = resp.read()
    except (urllib.error.URLError, OSError) as exc:
        return {"status": "failed", "method": "tarball", "error": str(exc)[:300]}
    res = apply_from_tarball(root, data, commit=r_sha, repo=repo, branch=branch)
    res.update({"status": "updated", "method": "tarball"})
    return res


def _digest(result: dict) -> str:
    mode = result.get("whats_new")
    l, r = result.get("local", {}), result.get("remote", {})
    line = (f"AWKS UPDATE status={result['status']} mode={mode} "
            f"local={l.get('version') or '?'}({(l.get('commit') or '?')[:7]}) "
            f"remote={r.get('version') or '?'}({(r.get('commit') or '?')[:7]})")
    if result["status"] == "update_available":
        line += "\nnext: " + {"apply": "运行 update.py apply 直接拉取",
                               "ask": "先问用户要不要更新，同意后运行 update.py apply",
                               "skip": "配置为不更新"}.get(decide(mode, result["status"]), "")
    elif result["status"] == "unknown":
        line += "\nnext: 无法判断远端状态（网络或权限问题），本次不更新"
    else:
        line += "\nnext: 已是最新，无需操作"
    return line


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in argv
    action = next((a for a in argv if not a.startswith("-")), "check")
    try:
        if action == "check":
            res = check()
            print(json.dumps(res, ensure_ascii=False, indent=2) if as_json else _digest(res))
            return {"up_to_date": 0, "update_available": 10}.get(res["status"], 20)
        if action == "apply":
            res = apply()
            print(json.dumps(res, ensure_ascii=False, indent=2) if as_json
                  else f"AWKS UPDATE status={res['status']} method={res.get('method')} "
                       f"version={res.get('version')} commit={(res.get('commit') or '?')[:7]}"
                       + (f"\nerror: {res['error']}" if res.get("error") else ""))
            return 0 if res["status"] == "updated" else 2
        if action == "status":
            sha, src = local_head()
            res = {"version": local_version(), "commit": sha, "source": src,
                   "whats_new": awks_config.get(awks_config.load(), "whats_new")}
            print(json.dumps(res, ensure_ascii=False, indent=2) if as_json
                  else f"AWKS UPDATE local version={res['version']} commit={(sha or '?')[:7]} "
                       f"source={src} mode={res['whats_new']}")
            return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"awks update error: {exc}", file=sys.stderr)
        return 20
    print("usage: update.py check|apply|status [--json]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
