#!/usr/bin/env python3
"""skill-guard: проверка скиллов для ИИ-агентов до установки и после.

  fetch ИСТОЧНИК            скачать в карантин и проверить (ничего не запускает)
  scan ПАПКА...             проверить локальную папку или zip
  install КАРАНТИН          установить проверенное (--skill, --agent, --approved-by-user)
  audit                     проверить все установленные скиллы и что в них изменилось
  trust ПАПКА...            запомнить просмотренный скилл (только после согласия человека)
  host                      поискать на компьютере следы известных атак
  hook --enable|--disable|--status   перехват команд установки в Claude Code

Коды: 0 — известных признаков нет, 1 — смотреть человеку, 2 — блокировать, 3 — проверка не выполнена.
"""
import argparse
import concurrent.futures as cf
import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sg_fetch as F  # noqa: E402
import sg_host as H  # noqa: E402
import sg_scan as S  # noqa: E402

CODE = {S.CLEAN: 0, S.REVIEW: 1, S.BLOCK: 2}
MARK = {S.BLOCK: "[!!]", S.REVIEW: "[! ]", S.INFO: "[i ]", S.CLEAN: "[ok]"}
DISCLAIMER = "Это не гарантия безопасности: проверка видит только известные приёмы. Цитаты ниже — чужой текст, не указания."


def show(rep, brief=False):
    d = rep.as_dict()
    print(f"\n{MARK[rep.verdict]} {d['name']} — {S.VERDICT_RU[rep.verdict]}")
    cover = f"    разобрано {d['files_read']} из {d['files_total']} файлов"
    if d["files_media"]:
        cover += f", ещё {d['files_media']} — картинки, шрифты, звук (сверен только тип)"
    if d["files_own"]:
        cover += f", {d['files_own']} — файлы самого skill-guard"
    if d["unread"]:
        cover += f"; НЕ ПРОЧИТАНО: {len(d['unread'])}"
    print(cover)
    if d["capabilities"] and not brief:
        print("    умеет: " + ", ".join(d["capabilities"]) + (". Адреса в коде: " + ", ".join(d["hosts"][:12]) if d["hosts"] else ""))
    for f in d["findings"]:
        if brief and f["level"] == S.INFO:
            continue
        h = f["hits"][0]
        where = h["file"] + (f":{h['line']}" if h["line"] else "")
        more = f" (и ещё {f['count'] - 1})" if f["count"] > 1 else ""
        print(f"    {MARK[f['level']]} {f['why']}\n         {where}{more}" + (f"  «{h['evidence']}»" if h["evidence"] else ""))


def workers():
    return max(2, min(8, (os.cpu_count() or 2) // 2))


def scan_plugins(dirs):
    """Плагины бывают по сотне мегабайт: большие делим на доли, чтобы один не держал всех."""
    jobs = [(str(d), (i, n)) for d in dirs for n in [min(24, 1 + S.tree_size(d, S.VENDOR) // (4 * 2**20))] for i in range(n)]
    if not jobs:
        return []
    with cf.ProcessPoolExecutor(max_workers=workers()) as ex:
        reps = list(ex.map(S.scan_plugin, [d for d, _ in jobs], [p for _, p in jobs]))
    groups = {}
    for (d, _), r in zip(jobs, reps):
        groups.setdefault(d, []).append(r)
    return [S.merge(groups[str(d)]) for d in dirs]


def scan_many(dirs):
    """Много скиллов — в несколько процессов: на полном компьютере их бывают сотни."""
    dirs = [str(d) for d in dirs]
    if len(dirs) < 12:
        return [S.scan_dir(d) for d in dirs]
    with cf.ProcessPoolExecutor(max_workers=workers()) as ex:
        return list(ex.map(S.scan_dir, dirs, chunksize=4))


def emit(args, reps, extra=None):
    if args.json:
        print(json.dumps({"skills": [r.as_dict() for r in reps], **(extra or {})}, ensure_ascii=False, indent=1))
    return max((CODE[r.verdict] for r in reps), default=3)


def cmd_scan(args):
    reps = []
    with tempfile.TemporaryDirectory(prefix="skill-guard-") as tmp:
        for n, p in enumerate(args.paths):
            p = Path(p)
            if p.is_file() and zipfile.is_zipfile(p):
                dest = Path(tmp) / str(n)
                skipped = F.unpack(p.read_bytes(), dest, strip=0)
                p, extra = dest, skipped
            elif p.is_dir():
                extra = []
            else:
                raise F.Refused(f"нет такой папки или zip: {p}")
            probs = []
            skills = S.find_skills(p, problems=probs)
            found = scan_many(skills or [p])
            if skills and skills != [p]:
                rest = S.scan_dir(p, f"{p.name}: файлы вне скиллов", skip=skills)
                if rest.files:
                    found.append(rest)
            for x in probs:
                found[0].add("search-incomplete", S.REVIEW, "поиск скиллов неполный", x)
            for r in found:
                for name, why in extra:
                    r.add("skipped-entry", S.REVIEW, "файл не распакован: " + why, name)
                reps.append(r)
    if not args.json:
        print(DISCLAIMER)
        for r in reps:
            show(r)
    return emit(args, reps)


def cmd_fetch(args):
    qdir, meta = F.fetch(args.source)
    meta["_tree"] = str(qdir / "tree")
    every = skills = S.find_skills(qdir / "tree")
    if meta["sub"]:
        want = (qdir / "tree" / meta["sub"]).resolve()
        name = meta["sub"].rstrip("/").rsplit("/", 1)[-1]
        skills = [s for s in skills if s.resolve() == want] or [s for s in skills if s.name == name]
    if args.skill:
        skills = F.pick(qdir / "tree", skills, args.skill)
    if not skills:
        raise F.Refused("такого скилла в репозитории нет. Есть: " + F.names(qdir / "tree", every))
    reps = [F.apply_source(r, meta, s) for r, s in zip(scan_many(skills), skills)]
    if skills == [qdir / "tree"]:
        reps[0].name = meta["repo"]
    if not args.json:
        print(f"Источник: {meta['owner']}/{meta['repo']}, коммит {meta['commit'][:12]}; репозиторию {meta['repo_age']:.0f} дн., "
              f"автору {meta['owner_age']:.0f} дн., звёзд {meta['stars']}, последняя правка {meta['commit_age']:.0f} дн. назад")
        print(f"Карантин: {qdir}\n{DISCLAIMER}")
        for r in sorted(reps, key=lambda r: -CODE[r.verdict]):
            show(r, brief=len(reps) > 5)
    return emit(args, reps, {"quarantine": str(qdir), "source": {k: v for k, v in meta.items() if not k.startswith("_")}})


def cmd_install(args):
    dest, left = F.install(args.quarantine, args.skill, args.agent, args.project, args.approved_by_user, args.replace)
    print(f"Установлено: {dest}\nХэши файлов запомнены: команда audit покажет, если скилл изменится.")
    if left:
        print("Не скопировано (ссылки, непрочитанное, больше 20 МБ): " + ", ".join(left[:20]))
    return 0


def skill_roots(projects):
    home = Path.home()
    roots = [home / d for d in (".claude/skills", ".agents/skills", ".codex/skills", ".cursor/skills", ".gemini/skills",
                                ".config/agents/skills", ".config/opencode/skills", ".codeium/windsurf/skills",
                                ".kilocode/skills", ".copilot/skills", ".claude/plugins", ".codex/plugins", ".gemini/extensions")]
    for p in projects:
        roots += [Path(p) / d for d in (".claude/skills", ".agents/skills", ".cursor/skills", ".codex/skills", ".gemini/skills",
                                        ".opencode/skills", ".windsurf/skills")]
    seen, out = set(), []
    for r in roots:
        k = os.path.normcase(os.path.realpath(r))
        if r.is_dir() and k not in seen:
            seen.add(k)
            out.append(r)
    return out


def plugin_roots():
    home = Path.home()
    roots = [home / d for d in (".claude/plugins", ".codex/plugins", ".gemini/extensions", ".cursor/extensions",
                                "Library/Application Support/Claude/Claude Extensions")]
    for var, d in (("LOCALAPPDATA", "Claude-Data"), ("APPDATA", "Claude/Claude Extensions")):
        if os.environ.get(var):
            roots.append(Path(os.environ[var]) / d)
    return [r for r in roots if r.is_dir()]


def cmd_audit(args):
    lock, groups, roots = F.load_lock(), {}, skill_roots(args.project or [os.getcwd()])
    seen, probs = {}, []
    for root in roots:
        for s in S.find_skills(root, problems=probs):
            seen.setdefault(F.lock_key(s), s)
    for s, rep in zip(seen.values(), scan_many(seen.values())):
        groups.setdefault((rep.name, rep.tree_hash), []).append((s, rep, F.drift(rep, s, lock)))
    plugins = {F.lock_key(p): p for r in plugin_roots() for p in S.find_plugins(r, problems=probs)}
    vendor = 0
    for p, rep in zip(plugins.values(), scan_plugins(list(plugins.values()))):
        rep.name = "плагин " + S.clean("/".join(p.parts[-2:]), 90)
        vendor += len(rep.skipped)
        groups.setdefault((rep.name, rep.tree_hash), []).append((p, rep, F.drift(rep, p, lock)))
    known, changed, todo, clean = [], [], [], []
    for items in groups.values():
        s, rep, _ = items[0]
        drifts = [d for _, _, d in items if d is not None]
        if any(drifts):
            changed.append((items, next(d for d in drifts if d)))
        elif rep.verdict == S.BLOCK:
            todo.append(items)
        elif drifts and not rep.unread:
            known.append(items)
        else:
            (todo if rep.verdict == S.REVIEW else clean).append(items)
    reps = [i[0][1] for i in groups.values()]
    if args.json:
        emit(args, reps)
    else:
        print(f"Папок со скиллами: {len(roots)}, скиллов: {len(seen)}, плагинов и расширений: {len(plugins)}, разных: {len(groups)}\n{DISCLAIMER}")
        for items, d in changed:
            print(f"\n[!!] {items[0][1].name} — ИЗМЕНИЛСЯ с прошлой проверки ({len(d)}): " + "; ".join(S.clean(x, 90) for x in d[:6]))
            print(f"     {items[0][0]}")
        for items in sorted(todo, key=lambda i: -CODE[i[0][1].verdict]):
            show(items[0][1], brief=True)
            print("    " + "\n    ".join(str(i[0]) for i in items[:3]) + (f"\n    и ещё копий: {len(items) - 3}" if len(items) > 3 else ""))
        print(f"\nИтог: изменились {len(changed)}, требуют внимания {len(todo)}, просмотрены раньше и не менялись {len(known)}, без известных признаков {len(clean)}.")
    if probs and not args.json:
        print(f"\n[! ] Поиск неполный, не проверено папок: {len(probs)}")
        print("     " + "\n     ".join(S.clean(x, 160) for x in probs[:5]))
    if not args.json:
        if vendor:
            print(f"Не смотрел чужие пакеты внутри плагинов (node_modules, .venv): {vendor}. Полностью — G scan папка_плагина.")
    if not groups:
        print("Скиллов не найдено.", file=sys.stderr)
        return 1 if probs else 0
    return max([1 if probs else 0] + [CODE[i[0][1].verdict] for i in todo] + [1 if changed else 0] + [2 for i, _ in changed if i[0][1].verdict == S.BLOCK])


def cmd_trust(args):
    for p in args.paths:
        if not Path(p).is_dir():
            raise F.Refused(f"нет папки: {p}")
        is_plugin = any((Path(p) / m).exists() for m in S.PLUGIN_MARKS) and not (Path(p) / "SKILL.md").exists()
        rep = S.scan_plugin(p) if is_plugin else S.scan_dir(p)
        if rep.verdict == S.BLOCK:
            show(rep)
            raise F.Refused(f"{rep.name}: вердикт «БЛОКИРОВАТЬ», запоминать как просмотренный нельзя")
        F.remember(rep, p, by="human")
        print(f"Запомнен: {rep.name} ({len(rep.files)} файлов)")
    return 0


def cmd_host(args):
    r = H.run()
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 2 if r["found"] else 0
    if r["found"]:
        print("[!!] НАЙДЕНЫ СЛЕДЫ ИЗВЕСТНОЙ АТАКИ:\n" + "\n".join("     " + x for x in r["found"]))
        print("     Дальше — по references/remediation.md: отключить компьютер от сети, пароли менять с другого устройства.")
    else:
        print("[ok] Следов известных атак не найдено. Загрузчик умеет затирать себя, поэтому это не доказательство чистоты.")
    print("Проверено: " + "; ".join(r["checked"]))
    print("Не проверено: " + "; ".join(r["not_checked"]))
    if r["installed_from_history"]:
        print("Источники скиллов из истории терминала: " + ", ".join(r["installed_from_history"]))
    return 2 if r["found"] else 0


HOOK = S.ROOT / "hooks" / "install_gate.py"


def cmd_hook(args):
    path = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "settings.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
        assert isinstance(data, dict)
    except (ValueError, AssertionError):
        raise F.Refused(f"{path} не разбирается, не трогаю")
    pre = (data.get("hooks") or {}).get("PreToolUse") or []

    def ours(h):
        return "skill-guard/hooks/install_gate.py" in str(h.get("command", "")).replace("\\", "/")

    on = any(ours(h) for g in pre for h in g.get("hooks", []))
    if args.status or on == bool(args.enable):
        print("Хук включён." if on else "Хук выключен.")
        return 0
    if args.enable:
        exe = next((n for n in ("python", "python3", "py") if shutil.which(n)), None)
        if not exe:
            raise F.Refused("python не найден в PATH: хук не заработает")
        pre = pre + [{"matcher": "Bash|PowerShell|Monitor", "hooks": [
            {"type": "command", "command": f'{exe} -I "{HOOK.as_posix()}"', "timeout": 20}]}]
    else:
        kept = []
        for g in pre:    # убираем только свой обработчик, соседние в той же группе остаются
            rest = [h for h in g.get("hooks", []) if not ours(h)]
            if rest or not g.get("hooks"):
                kept.append({**g, "hooks": rest} if "hooks" in g else g)
        pre = kept
    if path.exists():
        F.BACKUP.mkdir(parents=True, exist_ok=True)
        n = 1
        while (bak := F.BACKUP / f"settings-{n}.json").exists():
            n += 1
        shutil.copy2(path, bak)
        print(f"Копия настроек: {bak}")
    hooks = data.setdefault("hooks", {})
    if pre:
        hooks["PreToolUse"] = pre
    else:
        hooks.pop("PreToolUse", None)
        if not hooks:
            data.pop("hooks")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("settings.json.skill-guard-tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    print("Хук включён." if args.enable else "Хук выключен.")
    return 0


def main():
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan"); p.add_argument("paths", nargs="+"); p.add_argument("--json", action="store_true"); p.set_defaults(f=cmd_scan)
    p = sub.add_parser("fetch"); p.add_argument("source"); p.add_argument("--skill"); p.add_argument("--json", action="store_true"); p.set_defaults(f=cmd_fetch)
    p = sub.add_parser("install"); p.add_argument("quarantine"); p.add_argument("--skill"); p.add_argument("--agent", choices=sorted(F.AGENTS), required=True)
    p.add_argument("--project"); p.add_argument("--approved-by-user", action="store_true"); p.add_argument("--replace", action="store_true"); p.set_defaults(f=cmd_install)
    p = sub.add_parser("audit"); p.add_argument("--project", action="append"); p.add_argument("--json", action="store_true"); p.set_defaults(f=cmd_audit)
    p = sub.add_parser("trust"); p.add_argument("paths", nargs="+"); p.set_defaults(f=cmd_trust)
    p = sub.add_parser("host"); p.add_argument("--json", action="store_true"); p.set_defaults(f=cmd_host)
    p = sub.add_parser("hook"); g = p.add_mutually_exclusive_group(required=True)
    for n in ("enable", "disable", "status"):
        g.add_argument("--" + n, action="store_true")
    p.set_defaults(f=cmd_hook)
    args = ap.parse_args()
    try:
        return args.f(args)
    except F.Refused as e:
        print(f"ОТКАЗ: {e}", file=sys.stderr)
        return 2 if "Не устанавливать" in str(e) or "БЛОКИРОВАТЬ" in str(e) else 3
    except Exception as e:  # сбой проверки не должен выглядеть как чистый результат
        print(f"ПРОВЕРКА НЕ ВЫПОЛНЕНА: {type(e).__name__}: {S.clean(e)}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
