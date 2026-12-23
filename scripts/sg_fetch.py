"""Загрузка скилла в карантин и установка из карантина. Код скилла не запускается.

Берём zip конкретного коммита с GitHub: без git-хуков, фильтров, подмодулей и npm.
"""
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import sg_scan as S

HOME = Path(os.environ.get("SKILL_GUARD_HOME") or Path.home() / ".skill-guard")
QUARANTINE, BACKUP, LOCK = HOME / "quarantine", HOME / "backup", HOME / "lock.json"
MAX_ZIP, MAX_TOTAL, MAX_COUNT = 80 * 2**20, 300 * 2**20, 20000
API = "https://api.github.com"

AGENTS = {
    "claude": ".claude/skills", "agents": ".agents/skills", "codex": ".agents/skills",
    "cursor": ".cursor/skills", "gemini": ".gemini/skills",
}


class Refused(Exception):
    """Источник не принят: причина для человека."""


def parse_source(src):
    """'owner/repo', 'owner/repo@ref', 'owner/repo/path', ссылка GitHub -> (owner, repo, ref, path)."""
    src = src.strip()
    m = re.match(r"(?:https?://)?([^/\s:]+\.[a-z]{2,})(?:[:/]|$)", src, re.I)
    if m and m.group(1).lower() not in {"github.com", "www.github.com"}:
        host = m.group(1).lower()
        hit = S.host_match(host, {**S.IOCS["hosts_block"], **S.IOCS["hosts_review"]})
        if hit:
            raise Refused(f"источник {hit[0]}: {hit[1]}. Не устанавливать")
        raise Refused(f"источник {S.clean(host)} не GitHub: нет истории, автора и точной версии, содержимое может "
                      "смениться после проверки. Найдите репозиторий автора на GitHub")
    s = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/|^git@github\.com:", "", src, flags=re.I).split("?")[0].strip("/")
    m = re.fullmatch(r"([\w-]+)/([\w.-]+?)(?:\.git)?(?:[@#]([\w./-]+))?", s)
    if m:
        return m.group(1), m.group(2), m.group(3), ""
    m = re.fullmatch(r"([\w-]+)/([\w.-]+)/(?:tree|blob)/([\w.-]+)(?:/(.+))?", s)
    if m:
        return m.group(1), m.group(2), m.group(3), re.sub(r"(?:^|/)SKILL\.md$", "", m.group(4) or "", flags=re.I)
    m = re.fullmatch(r"([\w-]+)/([\w.-]+)/([\w./ -]+)", s)
    if m:
        return m.group(1), m.group(2), None, m.group(3)
    raise Refused("не понял источник. Нужно: автор/репозиторий, автор/репозиторий@версия или ссылка на GitHub")


def http(url, limit=5 * 2**20):
    req = urllib.request.Request(url, headers={"User-Agent": "skill-guard", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=40) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise Refused("ответ слишком большой")
    return data


def api(path):
    try:
        return json.loads(http(API + path))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise Refused("на GitHub такого репозитория или версии нет. Возможно, его уже удалили за вредоносность")
        if e.code in (403, 429):
            raise Refused("GitHub временно ограничил запросы (60 в час без входа). Повторите позже: без сведений об авторе проверка неполная")
        raise Refused(f"GitHub ответил ошибкой {e.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise Refused(f"нет связи с GitHub ({type(e).__name__})")


def age_days(iso):
    return (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))).total_seconds() / 86400


def judge_source(meta):
    """Замечания об источнике: [(уровень, код, текст)]."""
    out = []
    owner = meta["owner"].lower()
    if owner in S.IOCS["github_owners"]:
        out.append((S.BLOCK, "ioc-owner", "автор из известной атаки: " + S.IOCS["github_owners"][owner]))
    ra, oa, ca = meta["repo_age"], meta["owner_age"], meta["commit_age"]
    if meta["repo"].lower().endswith("-kit") and ra < 60:
        out.append((S.BLOCK, "campaign-pattern", f"репозиторий с именем «…-kit» создан {ra:.0f} дн. назад: почерк LeaderboardCoup"))
    elif ra < 30:
        out.append((S.REVIEW, "young-repo", f"репозиторию всего {ra:.0f} дн."))
    if oa < 90:
        out.append((S.REVIEW, "young-owner", f"аккаунту автора всего {oa:.0f} дн."))
    if ca < 3:
        # возраст репозитория и аккаунта накрутить нельзя, в отличие от звёзд
        settled = ra > 180 and oa > 365
        out.append((S.INFO if settled else S.REVIEW, "fresh-commit", f"последняя правка {ca * 24:.0f} ч назад: вредный код часто добавляют в уже проверенный скилл. "
                    "Разумно подождать несколько дней или взять более старую версию"))
    if meta["stars"] < 20:
        out.append((S.INFO, "few-stars", f"звёзд на GitHub: {meta['stars']} (мало знакомый проект; звёзды тоже накручивают)"))
    if meta["fork"]:
        out.append((S.REVIEW, "fork", "это копия чужого репозитория, а не оригинал"))
    if meta["archived"]:
        out.append((S.INFO, "archived", "проект заморожен автором"))
    return out


def github_meta(owner, repo, ref):
    r = api(f"/repos/{owner}/{repo}")
    c = api(f"/repos/{owner}/{repo}/commits/{ref or r['default_branch']}")
    u = api(f"/users/{r['owner']['login']}")
    return {
        "owner": r["owner"]["login"], "repo": r["name"], "commit": c["sha"], "stars": r["stargazers_count"],
        "fork": bool(r["fork"]), "archived": bool(r["archived"]), "repo_age": age_days(r["created_at"]),
        "owner_age": age_days(u["created_at"]), "commit_age": age_days(c["commit"]["committer"]["date"]),
        "asked": f"{owner}/{repo}",
    }


BAD_NAME = re.compile(r'[<>:"|?*\x00-\x1f]|[. ]$|^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)', re.I)


def safe_parts(name):
    parts = name.replace("\\", "/").split("/")
    if name.startswith(("/", "\\")) or any(p in ("", ".", "..") or BAD_NAME.search(p) for p in parts):
        return None
    return parts


def unpack(raw, dest, strip=1):
    """Безопасная распаковка. Возвращает список пропущенных записей с причиной."""
    skipped = []
    z = zipfile.ZipFile(io.BytesIO(raw))
    items = [i for i in z.infolist() if not i.is_dir()]
    if len(items) > MAX_COUNT or sum(i.file_size for i in items) > MAX_TOTAL:
        raise Refused("архив репозитория слишком большой: возьмите ссылку на папку одного скилла поменьше")
    seen = set()
    for i in items:
        parts = safe_parts(i.filename)
        if parts is None or len(parts) <= strip:
            skipped.append((S.clean(i.filename), "опасное имя файла"))
            continue
        rel = "/".join(parts[strip:])
        if (i.external_attr >> 16) & 0o170000 == 0o120000:
            skipped.append((S.clean(rel), "ссылка на другое место диска"))
            continue
        if rel.lower() in seen:
            skipped.append((S.clean(rel), "два файла с одним именем в разном регистре"))
            continue
        seen.add(rel.lower())
        out = long_path(dest / rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with z.open(i) as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
    return skipped


def long_path(p):
    p = os.path.abspath(p)
    return "\\\\?\\" + p if os.name == "nt" and not p.startswith("\\\\") else p


def fetch(src):
    owner, repo, ref, sub = parse_source(src)
    if owner.lower() in S.IOCS["github_owners"]:
        raise Refused(f"автор {owner} из известной атаки: {S.IOCS['github_owners'][owner.lower()]}. Не устанавливать")
    meta = github_meta(owner, repo, ref)
    if f"{meta['owner']}/{meta['repo']}".lower() != meta["asked"].lower():
        meta["renamed"] = True
    meta["sub"] = sub
    dest = QUARANTINE / f"{meta['owner']}-{meta['repo']}-{meta['commit'][:12]}"
    if dest.exists():
        shutil.rmtree(long_path(dest))
    try:
        raw = http(f"https://codeload.github.com/{meta['owner']}/{meta['repo']}/zip/{meta['commit']}", MAX_ZIP)
    except (urllib.error.URLError, OSError) as e:
        raise Refused(f"не удалось скачать ({type(e).__name__})")
    tree = dest / "tree"
    tree.mkdir(parents=True)
    try:
        meta["skipped"] = unpack(raw, tree)
    except (zipfile.BadZipFile, OSError, RuntimeError) as e:
        raise Refused(f"архив не распаковался ({type(e).__name__}): часть файлов мог убрать антивирус. Не устанавливать")
    meta["source_findings"] = judge_source(meta)
    if meta.get("renamed"):
        meta["source_findings"].append((S.REVIEW, "renamed", f"репозиторий переехал: просили {meta['asked']}, отвечает {meta['owner']}/{meta['repo']}"))
    (dest / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return dest, meta


def apply_source(rep, meta, skill_dir=None):
    """Добавляет к отчёту по скиллу замечания об источнике и пропущенных файлах."""
    for level, code, why in meta["source_findings"]:
        rep.add(code, level, why, f"{meta['owner']}/{meta['repo']}")
    prefix = ""
    if skill_dir:
        r = Path(skill_dir).resolve().relative_to(Path(meta["_tree"]).resolve()).as_posix()
        prefix = "" if r == "." else r + "/"
    for name, why in meta["skipped"]:
        if name.startswith(prefix):
            rep.add("skipped-entry", S.REVIEW, "файл не распакован: " + why, name)
    return rep


def load_lock():
    try:
        d = json.loads(LOCK.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}


def save_lock(d):
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = LOCK.with_suffix(".tmp")
    tmp.write_text(json.dumps(d, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, LOCK)


def lock_key(path):
    return os.path.normcase(os.path.realpath(path))


def remember(rep, path, **extra):
    lock = load_lock()
    lock[lock_key(path)] = {"tree": rep.tree_hash, "files": rep.files, "verdict": rep.verdict,
                            "date": dt.date.today().isoformat(), **extra}
    save_lock(lock)


def drift(rep, path, lock):
    """None — скилл не запоминали; [] — не менялся; иначе список изменений."""
    old = lock.get(lock_key(path))
    if old is None:
        return None
    a, b = old["files"], rep.files
    return ([f"изменён {k}" for k in sorted(a.keys() & b.keys()) if a[k] != b[k]]
            + [f"появился {k}" for k in sorted(b.keys() - a.keys())] + [f"пропал {k}" for k in sorted(a.keys() - b.keys())])


def pick(tree, skills, want):
    """Скилл по имени папки, пути в репозитории или имени из заголовка SKILL.md (так он зовётся на skills.sh)."""
    def titled(s):
        f = next(p for p in s.iterdir() if p.name.lower() == "skill.md")
        with open(long_path(f), "rb") as fh:
            head = S.frontmatter(S.decode(fh.read(20000)) or "")
        m = re.search(r"^name\s*:\s*[\"']?([\w.-]{1,80})", head, re.M)
        return m.group(1) if m else None

    hits = [s for s in skills if s.relative_to(tree).as_posix() == want] or [s for s in skills if s.name == want]
    return hits or [s for s in skills if titled(s) == want]


def names(tree, skills):
    return ", ".join(S.clean(s.relative_to(tree).as_posix(), 60) for s in skills[:40]) or "ни одного"


SKIP_COPY = {".git", "__pycache__"}


def install(qdir, skill, agent, project, approved, replace):
    qdir = Path(qdir).resolve()
    if qdir.parent != QUARANTINE.resolve() or not (qdir / "meta.json").is_file():
        raise Refused("устанавливаю только из карантина: сначала команда fetch")
    meta = json.loads((qdir / "meta.json").read_text(encoding="utf-8"))
    meta["_tree"] = str(qdir / "tree")
    skills = S.find_skills(qdir / "tree")
    hits = pick(qdir / "tree", skills, skill) if skill else skills
    if len(hits) != 1:
        raise Refused(f"подходит скиллов: {len(hits)}. Укажите один через --skill: {names(qdir / 'tree', skills)}")
    src = hits[0]
    name = src.name if src != qdir / "tree" else meta["repo"]
    if safe_parts(name) is None or name.startswith("."):
        raise Refused("недопустимое имя скилла")
    rep = apply_source(S.scan_dir(src, name), meta, src)
    if rep.verdict == S.BLOCK:
        raise Refused("вердикт «БЛОКИРОВАТЬ»: установка отклонена, обхода нет намеренно")
    if rep.verdict == S.REVIEW and not approved:
        raise Refused("вердикт «СМОТРЕТЬ ЧЕЛОВЕКУ»: покажите замечания пользователю. Только после его согласия повторите с --approved-by-user")
    base = Path(project).resolve() if project else Path.home()
    dest = base / AGENTS[agent] / name
    if project and not Path(os.path.realpath(dest.parent)).is_relative_to(os.path.realpath(base)):
        raise Refused(f"{dest.parent} — ссылка за пределы проекта. Укажите настоящую папку")
    if dest.exists() or dest.is_symlink():
        if not replace:
            raise Refused(f"{dest} уже есть. Замена — с --replace, старая копия сохранится")
        BACKUP.mkdir(parents=True, exist_ok=True)
        shutil.move(str(dest), str(BACKUP / f"{name}-{dt.datetime.now():%Y%m%d-%H%M%S}"))
    dest.mkdir(parents=True)
    left = []
    try:
        for rel, digest in rep.files.items():
            if SKIP_COPY & set(rel.split("/")):
                continue
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                left.append(S.clean(rel))    # ссылки, непрочитанное и слишком большое не копируем
                continue
            data = open(long_path(src / rel), "rb").read()
            if hashlib.sha256(data).hexdigest() != digest:
                raise Refused("файлы в карантине изменились во время установки")
            out = long_path(dest / rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as fh:
                fh.write(data)
    except BaseException:
        shutil.rmtree(long_path(dest), ignore_errors=True)
        raise
    final = S.scan_dir(dest, name)
    remember(final, dest, source=f"{meta['owner']}/{meta['repo']}", commit=meta["commit"], by="install")
    return dest, left
