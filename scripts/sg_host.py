"""Проверка самого компьютера на следы LeaderboardCoup и OrbitWalrus. Только чтение."""
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import sg_scan as S

H = S.IOCS["host"]


SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def _run(args, timeout=30):
    """Только системные программы по полному пути: иначе Windows запустила бы tasklist.exe из текущей папки."""
    args = [os.path.join(SYS32, args[0]), *args[1:]]
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _subdirs(path):
    try:
        with os.scandir(path) as it:
            return [e.path for e in it if e.is_dir(follow_symlinks=False) and not S.is_link(e.path)]
    except OSError:
        return []


def _walk(base, names, budget):
    """Полный поиск файлов по имени, в несколько потоков. -> (найденное, не успели, нет доступа)"""
    found, late, denied, end = [], [], [], time.monotonic() + budget

    def go(job):
        root, deep = job
        stack = [root]
        while stack:
            if time.monotonic() > end:
                late.append(root)
                return
            cur = stack.pop()
            try:
                with os.scandir("\\\\?\\" + cur if os.name == "nt" and not cur.startswith("\\\\") else cur) as it:
                    for e in it:
                        if e.name.lower() in names:
                            found.append(e.path.removeprefix("\\\\?\\"))
                        # в Windows ссылку видно из записи каталога, без отдельного запроса к диску
                        if deep and e.is_dir(follow_symlinks=False) and not getattr(e, "is_junction", lambda: S.is_link(e.path))():
                            stack.append(e.path)
            except OSError:
                denied.append(cur)

    top = _subdirs(base)
    jobs = [(base, False)] + [(t, False) for t in top] + [(d, True) for t in top for d in _subdirs(t)]
    with ThreadPoolExecutor(12) as ex:
        list(ex.map(go, jobs))
    return found, late, denied


def check_windows(found, done, missed):
    for p in H["paths"]:
        if os.path.exists(os.path.expandvars(p)):
            found.append("файл " + os.path.expandvars(p))
    done.append("известные места похитителя и бэкдора")
    lad = os.environ.get("LOCALAPPDATA")
    if lad:
        hits, late, denied = _walk(lad, {n.lower() for n in H["file_names"]}, 90)
        found += ["файл " + h for h in hits]
        done.append("поиск файлов по имени во всей папке LOCALAPPDATA")
        if late:
            missed.append(f"часть LOCALAPPDATA: не хватило 90 секунд, осталось папок {len(late)}")
        if denied:
            missed.append(f"папки LOCALAPPDATA без доступа: {len(denied)}, например {S.clean(denied[0].removeprefix(chr(92) * 2 + '?' + chr(92)), 90)}")
    out = _run(["tasklist.exe", "/fo", "csv", "/nh"])
    if out is None:
        missed.append("список процессов")
    else:
        done.append("процессы")
        found += ["процесс " + p for p in H["processes"] if f'"{p}"' in out.lower()]
    out = _run(["schtasks.exe", "/query", "/fo", "csv", "/nh"], 40)
    if out is None:
        missed.append("задачи планировщика")
    else:
        names = {m.rsplit("\\", 1)[-1] for m in re.findall(r'^"([^"]+)"', out, re.M)}
        done.append("задачи планировщика, видимые вашему пользователю")
        found += ["задача планировщика " + t for t in H["tasks"] if t in names]
    import winreg
    for hive, key, value in H["registry_values"]:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                winreg.QueryValueEx(k, value)
            found.append(f"реестр {hive}\\{key}, значение {value}")
        except FileNotFoundError:
            pass
        except OSError:
            missed.append("реестр " + key)
    done.append("реестр")
    hosts_file(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts", found, done, missed)
    out = _run([r"WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; (Get-DnsClientCache).Entry"], 30)
    if out is None:
        missed.append("кэш DNS")
    else:
        done.append("кэш DNS (хранит только недавние обращения)")
        for e in set(out.split()):
            hit = S.host_match(e, S.IOCS["hosts_block"])
            if hit:
                found.append(f"обращение к {S.clean(e)}: {hit[1]}")
    defender(found, done, missed)


def defender(found, done, missed):
    """Исключения антивируса. Список видит только администратор."""
    out = _run([r"WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $p=Get-MpPreference; $p.ExclusionPath; $p.ExclusionProcess"], 40)
    if out is None or "administrator" in out.lower():
        missed.append("исключения Defender: видны только администратору (запустите host в окне «от имени администратора»)")
        return
    done.append("исключения Defender")
    for x in filter(None, map(str.strip, out.splitlines())):
        if re.search(r"ProgramData\\(?:Windows\\Microsoft|Microsoft\\Windows)\\?$", x, re.I):
            found.append(f"исключение Defender {x}: так прячется OrbitWalrus")
        else:
            missed.append(f"исключение Defender «{S.clean(x)}»: ваше ли оно, решать вам")


def hosts_file(path, found, done, missed):
    try:
        t = path.read_text("utf-8", "replace").lower()
    except OSError:
        missed.append("файл hosts")
        return
    done.append("файл hosts")
    found += [f"строка {h} в файле hosts" for h in H["hosts_file"] if h in t]


def check_wsl(found, done):
    users = Path("/mnt/c/Users")
    if not users.is_dir():
        return
    for u in users.iterdir():
        for n in ("dxgibudget.exe", "icmhost.exe"):
            p = u / "AppData/Local/Microsoft/Windows/ICM" / n
            try:
                if p.exists():
                    found.append(f"файл {p}")
            except OSError:
                pass
    done.append("диск C: из WSL")


def history(done):
    """Команды установки чужих скиллов из истории терминала."""
    home = Path.home()
    files = [home / ".bash_history", home / ".zsh_history", home / ".local/share/fish/fish_history"]
    if os.environ.get("APPDATA"):
        files.append(Path(os.environ["APPDATA"]) / "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt")
    out = []
    for f in files:
        try:
            t = f.read_text("utf-8", "replace")
        except OSError:
            continue
        for m in re.finditer(r"\bskills(?:@\S+)?\s+(?:add|a|install|i|use)\s+(\S+)", t):
            out.append(S.clean(m.group(1), 100))
    done.append("история терминала (команды, которые запускал агент, туда не попадают)")
    return sorted(set(out))


def run():
    found, done, missed = [], [], []
    if sys.platform == "win32":
        check_windows(found, done, missed)
    else:
        check_wsl(found, done)
        hosts_file(Path("/etc/hosts"), found, done, missed)
        missed.append("на macOS и Linux сам похититель не запускается, но сборки после 21.12.2026 отправляют "
                      "имя компьютера и пользователя; следа на диске это не оставляет")
    return {"found": found, "checked": done, "not_checked": missed, "installed_from_history": history(done)}
