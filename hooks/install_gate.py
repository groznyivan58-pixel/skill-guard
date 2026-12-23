#!/usr/bin/env python3
"""Хук PreToolUse для Claude Code: установка чужих скиллов и плагинов — только через вопрос человеку.

Известный вредоносный источник -> отказ. Любая другая команда установки -> вопрос с подсказкой.
Остальные команды не трогает. Сбой разбора -> пропуск: хук не должен останавливать работу.
"""
import json
import re
import sys
from pathlib import Path

GUARD = Path(__file__).resolve().parent.parent
# начало команды: начало строки, разделитель, кавычка после -c, присваивания переменных, sudo
START = r"(?:^|[;&|(\n{]\s*|\$\(\s*|(?:-c|-Command|/c|/k)\s+[\"']?\s*)(?:sudo\s+|cmd(?:\.exe)?\s+/c\s+|&\s*|env\s+|command\s+)*(?:\w+=\S*\s+)*"
RUNNER = r"(?:(?:npx|bunx|pnpx|npm\s+(?:exec|x)|pnpm\s+(?:dlx|exec)|yarn\s+dlx|bun\s+x)(?:\.cmd)?\s+(?:(?:-p|--package|--registry|--prefix)(?:=|\s+)\S+\s+|--?[\w-]+(?:=\S+)?\s+)*(?:--\s+)?)"
SKILL_DIR = r"\.(?:claude|agents|cursor|codex|gemini|opencode|windsurf|kilocode|copilot)[\\/]+skills"
PATTERNS = [
    re.compile(START + RUNNER + r"?[\"']?(?:skills|add-skill|openskills|clawhub|skillfish)(?:@[\w.^~-]+)?[\"']?\s+(?:--?[\w-]+\s+)*(?:add|a|install|i|use|update|sync|experimental_\w+)\b", re.I),
    re.compile(START + RUNNER + r"[\"']?add-skill(?:@[\w.^~-]+)?[\"']?\s+\S", re.I),
    re.compile(START + r"gh\s+skills?\s+install\b", re.I),
    re.compile(START + r"gemini(?:\.cmd)?\s+(?:skills?|extensions?)\s+(?:install|link)\b", re.I),
    re.compile(START + r"claude(?:\.cmd|\.exe)?\s+plugins?\s+(?:install|i|update|marketplace\s+(?:add|update))\b", re.I),
    # копирование из загрузок и временных папок в папку скиллов
    re.compile(r"(?:^|[;&|\n]\s*)(?:sudo\s+)?(?:cp|mv|rsync|robocopy|xcopy|copy|move|Copy-Item|Move-Item|ln|mklink)\b[^\n;&|]*"
               r"(?:/tmp/|[\\/]Te?mp[\\/]|\$\{?TMP|\$env:TE?MP|Downloads[\\/]|\.zip\b)[^\n;&|]*" + SKILL_DIR, re.I),
]
# скачивание и папка скиллов в одной команде; сама папка — конец пути, а не скрипт внутри скилла
DOWNLOAD = re.compile(r"\b(?:git\s+clone|gh\s+repo\s+clone|degit|wget|unzip|tar\s+-?-?\w*x\w*|Expand-Archive|"
           r"(?:curl|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n;&|]*https?://)", re.I)
TARGET = re.compile(SKILL_DIR + r"(?:[\\/]+[\w.-]+)?[\\/]*[\"']?(?=\s|$|[;&|)])", re.I)
FIND = re.compile(START + RUNNER + r"?skills(?:@[\w.^~-]+)?\s+(?:find|search)\b", re.I)


def answer(**kw):
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", **kw}}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))


def bad_source(cmd):
    d = json.loads((GUARD / "data" / "iocs.json").read_text(encoding="utf-8"))
    for h, why in {**d["hosts_block"], "trycloudflare.com": d["hosts_review"]["trycloudflare.com"]}.items():
        if re.search(r"(?<![\w-])" + re.escape(h) + r"(?![\w.-]*\w)", cmd, re.I):
            return f"{h}: {why}"
    for o, why in d["github_owners"].items():
        if re.search(r"(?<![\w-])" + re.escape(o) + r"/", cmd, re.I):
            return f"{o}: {why}"
    return None


def main():
    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8", "replace") or "{}")
        cmd = str((data.get("tool_input") or {}).get("command") or "")[:20000]
    except Exception:
        return 0
    if not cmd:
        return 0
    cmd = re.sub(r"(?:\\|`)\r?\n", " ", cmd)
    guard = f'python -I "{(GUARD / "scripts" / "skill_guard.py").as_posix()}"'
    if any(p.search(cmd) for p in PATTERNS) or (DOWNLOAD.search(cmd) and TARGET.search(cmd)):
        try:
            bad = bad_source(cmd)
        except Exception:
            bad = None
        if bad:
            answer(permissionDecision="deny", permissionDecisionReason=f"skill-guard: источник из известной атаки ({bad}). Установка остановлена, скажи об этом пользователю.")
        else:
            answer(permissionDecision="ask", permissionDecisionReason=(
                "skill-guard: это установка или обновление чужого скилла либо плагина в обход проверки. "
                f"Лучше отказаться и сначала проверить в карантине: {guard} fetch автор/репозиторий"))
    elif FIND.search(cmd):
        answer(additionalContext=(
            "skill-guard: рейтингу и числу установок skills.sh верить нельзя, в декабре 2026 их накрутили. "
            f"Найденное не ставить напрямую, сначала: {guard} fetch автор/репозиторий"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
