#!/usr/bin/env python3
"""从 GitHub API 生成全仓健康快照 repo-health.json，供管理员控制台展示。

中文根因说明由 REPO_NOTES / ISSUE_NOTES 提供，让不懂代码的人也能一眼看懂
「哪里坏了、为什么、修没修」。未收录的 Issue 原样列出标题与链接，不臆测根因。
"""
import json, subprocess, sys, datetime
from pathlib import Path

REPOS = [
    "moxsh-terminal", "moxsh-proot", "moxsh-plugins", "Fenestra",
    "mox-llm-studio", "agent-core", "moxwebgpu", "mox-id",
    "pdf-lib-plus", "moxsh-suite", "mox-site", "mox-edge",
]

REPO_NOTES = {
    "moxsh-terminal": "旗舰终端 APK，自研 Bootstrap + MFP 插件总线",
    "moxsh-proot": "副旗舰 PROOT 容器与 X11 显示",
    "moxsh-plugins": "MFP 插件协议与官方插件市场",
    "Fenestra": "浏览器与桌面壳（Tauri）",
    "mox-llm-studio": "纯 Rust 自研推理内核，CPU+GPU 异构",
    "agent-core": "Agent 分级自主护栏与审计",
    "moxwebgpu": "WebGPU 计算框架",
    "mox-id": "统一身份、登录与隐藏管理后台",
    "pdf-lib-plus": "PDF 解析增强库",
    "moxsh-suite": "全仓兼容矩阵与版本总表",
    "mox-site": "官网静态站与 CF Pages 边缘函数",
    "mox-edge": "自有服务器边缘网关（堡垒机主力）",
}

ISSUE_NOTES = {
    "moxsh-terminal#121": "点 + 创建 PTY 必崩：旧版 1.1.0 的 libmoxshcore.so 缺少 Java_* JNI 符号，触发 UnsatisfiedLinkError。当前 1.3.0.0100 已导出全部 38 个符号，并加入 CI 符号守卫防回归。",
    "moxsh-terminal#122": "#121 的补充设备信息（64 位、versionCode 67、官方包），与 #121 同源，随 #121 一并关闭。",
    "mox-site#28": "历史安全验证失败：边缘注入与 CSP 检查竞态导致检测到内联脚本。当前线上内联脚本 0、安全验证全绿，已关闭。",
    "mox-id#15": "历史部署告警：workers.dev 子域未注册（10405，需 Dashboard 手动点一次）+ 控制台内联脚本语法错误。已加 node --check 守卫，现役自定义域与 Pages 反代正常，已关闭。",
}

def gh(*args):
    try:
        p = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=20)
        return json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else None
    except Exception:
        return None

def main():
    out = {
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source": "GitHub API (codecloud-dev)",
        "repos": [], "openIssues": [],
    }
    for r in REPOS:
        issues = gh("issue", "list", "--repo", f"codecloud-dev/{r}", "--state", "open",
                    "--limit", "30", "--json", "number,title,createdAt,url,state") or []
        rel = gh("release", "view", "--repo", f"codecloud-dev/{r}", "--json", "tagName,publishedAt,url") or {}
        runs = gh("run", "list", "--repo", f"codecloud-dev/{r}", "--limit", "5",
                  "--json", "conclusion,name,createdAt,databaseId") or []
        out["repos"].append({
            "name": r, "note": REPO_NOTES.get(r, ""),
            "openIssueCount": len(issues),
            "latestRelease": rel.get("tagName") or "（无 Release）",
            "releaseUrl": rel.get("url") or "",
            "recentCi": [
                {"name": x.get("name"), "conclusion": x.get("conclusion"), "id": x.get("databaseId")}
                for x in runs[:4]
            ],
        })
        for it in issues:
            key = f"{r}#{it['number']}"
            out["openIssues"].append({
                "key": key, "repo": r, "number": it["number"], "title": it["title"],
                "url": it["url"], "createdAt": it["createdAt"],
                "rootCause": ISSUE_NOTES.get(key, "尚未归档根因说明，需人工核对 Actions / 复现日志。"),
            })
    p = Path(__file__).resolve().parent.parent / "repo-health.json"
    p.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"已生成 {p}：{len(out['repos'])} 仓，开放 Issue {len(out['openIssues'])} 条")

if __name__ == "__main__":
    main()
