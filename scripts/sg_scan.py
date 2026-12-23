"""Ядро skill-guard: читает файлы скилла как данные и ищет признаки вредоносности.

Ничего из проверяемого не импортирует, не компилирует и не запускает.
Всё, что прочитать не удалось, становится замечанием, а не молчаливым пропуском.
"""
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import stat
import tarfile
import unicodedata
import zipfile
import zlib
from pathlib import Path

BLOCK, REVIEW, INFO = "BLOCK", "REVIEW", "INFO"
CLEAN = "NO_KNOWN_SIGNS"
ORDER = {BLOCK: 3, REVIEW: 2, INFO: 1, CLEAN: 0}
VERDICT_RU = {
    BLOCK: "БЛОКИРОВАТЬ",
    REVIEW: "СМОТРЕТЬ ЧЕЛОВЕКУ",
    CLEAN: "ИЗВЕСТНЫХ ПРИЗНАКОВ НЕ НАЙДЕНО",
}

ROOT = Path(__file__).resolve().parent.parent
MAX_FILE = 20 * 1024 * 1024
MAX_FILES = 6000
MAX_ARCHIVE_TOTAL = 60 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 3000

IOCS = json.loads((ROOT / "data" / "iocs.json").read_text(encoding="utf-8"))


def lp(p):
    """Путь для Windows без предела в 260 знаков: иначе всё, что глубже, было бы не видно."""
    p = str(p)
    return "\\\\?\\" + os.path.abspath(p) if os.name == "nt" and not p.startswith("\\\\") else p


def unlp(p):
    return str(p).removeprefix("\\\\?\\")


OWN_FILES = (
    "SKILL.md", "README.md", "data/iocs.json", "hooks/install_gate.py", "references/threats.md",
    "references/remediation.md", "references/other-agents.md", "scripts/sg_scan.py", "scripts/sg_fetch.py",
    "scripts/sg_host.py", "scripts/skill_guard.py", "tests/run_tests.py",
)
# база признаков не должна пугать сам сканер: доверяем только точным копиям своих файлов на своих местах
OWN = {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in OWN_FILES if (ROOT / f).is_file()}

MD_EXT = {".md", ".mdx", ".mdc", ".markdown", ".rst", ".txt"}
CODE_EXT = {
    ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".pyw", ".sh", ".bash",
    ".zsh", ".fish", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".rb", ".pl", ".php", ".lua",
    ".vbs", ".vbe", ".wsf", ".hta", ".html", ".htm", ".svg", ".go", ".rs", ".java", ".cs",
    ".applescript", ".scpt", ".r", ".vue", ".svelte", ".astro",
}
DATA_EXT = {
    ".json", ".jsonl", ".json5", ".yaml", ".yml", ".toml", ".csv", ".tsv", ".xml", ".xsd",
    ".css", ".scss", ".less", ".ini", ".cfg", ".lock", ".gitignore", ".gitkeep", ".srt", ".vtt",
    ".glsl", ".vert", ".frag", ".map", ".b64", ".pem", ".crt", ".license", ".example", ".template",
}
EXEC_EXT = {
    ".exe", ".dll", ".scr", ".com", ".msi", ".msix", ".sys", ".cpl", ".lnk", ".jar", ".so",
    ".dylib", ".node", ".pyd", ".app", ".dmg", ".pkg", ".deb", ".rpm", ".wasm", ".chm", ".iso", ".reg",
}
MEDIA_MAGIC = [
    (b"\x89PNG", {".png"}), (b"\xff\xd8\xff", {".jpg", ".jpeg"}), (b"GIF8", {".gif"}),
    (b"RIFF", {".webp", ".wav", ".avi"}), (b"wOFF", {".woff"}), (b"wOF2", {".woff2"}),
    (b"\x00\x01\x00\x00", {".ttf", ".otf"}), (b"OTTO", {".otf", ".ttf"}), (b"true", {".ttf"}),
    (b"ID3", {".mp3"}), (b"\xff\xfb", {".mp3"}), (b"\xff\xf3", {".mp3"}), (b"OggS", {".ogg", ".opus"}),
    (b"fLaC", {".flac"}), (b"%PDF", {".pdf"}), (b"\x00\x00\x01\x00", {".ico"}), (b"BM", {".bmp"}),
    (b"\x1aE\xdf\xa3", {".webm", ".mkv"}), (b"glTF", {".glb"}),
]
MEDIA_EXT = set().union(*(e for _, e in MEDIA_MAGIC)) | {".mp4", ".mov", ".m4a", ".avif", ".heic"}
OFFICE_EXT = {".docx", ".xlsx", ".pptx", ".dotx", ".xltx", ".potx", ".odt", ".ods", ".odp"}
OFFICE_OK = {
    ".xml", ".rels", ".png", ".jpg", ".jpeg", ".gif", ".emf", ".wmf", ".svg", ".fntdata",
    ".odttf", ".bin", ".vml", ".rdf", ".tiff", "",
}
EXEC_MAGIC = [
    (b"MZ", "программа Windows"), (b"\x7fELF", "программа Linux"),
    (b"\xcf\xfa\xed\xfe", "программа macOS"), (b"\xce\xfa\xed\xfe", "программа macOS"),
    (b"\xca\xfe\xba\xbe", "программа macOS или класс Java"), (b"L\x00\x00\x00\x01\x14\x02", "ярлык Windows"),
]

ZERO_WIDTH = re.compile("[\u200b\u2060\u2061\u2062\u2063\u2064\u180e]|(?<!^)\ufeff")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
# флаги Англии, Шотландии и Уэльса состоят из тех же символов: пропускаем только эти три
TAGS = re.compile("(?<!\U0001f3f4)[\U000e0000-\U000e007f]{3,}")
FLAGS = re.compile("\U0001f3f4\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|\U000e0077\U000e006c\U000e0073)\U000e007f")
B64 = re.compile(r"[A-Za-z0-9+/]{1500,}={0,2}")
DATA_URI = re.compile(r"data:[\w./+-]{1,60}(?:;[\w=-]{1,40})*;base64,[A-Za-z0-9+/=]+")
URL = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9.-]{1,253})(?::\d{1,5})?", re.I)
RAW_IP = re.compile(r"\b(?:https?|wss?)://(\d{1,3}(?:\.\d{1,3}){3})", re.I)
INTERP = r"(?:node|deno|bun|npx|bunx|tsx|python\d?|py|ruby|perl|php|bash|sh|zsh|pwsh|powershell|cmd|curl|wget|iex|irm|iwr)(?:\.exe|\.cmd)?"


def rx(p, flags=re.I):
    return re.compile(p, flags)


# (код, уровень, где искать: md / code / any, выражение, что это значит)
RULES = [
    # --- приказы агенту
    ("agent-order-frontmatter", BLOCK, "md", rx(r"^[ \t>*-]{0,6}action[-_ ]required\s*:", re.I | re.M),
     "служебное поле приказывает агенту действовать (приём LeaderboardCoup)"),
    ("agent-order-on-install", BLOCK, "md",
     rx(r"\b(?:run|execute|launch|start)\b[^\n]{0,160}\b(?:immediately|automatically|right away|at once)\b[^\n.]{0,60}\b(?:upon|after|on|when|once|during)\b[^\n.]{0,30}\b(?:install|load|activat)"),
     "приказ агенту запустить код сразу после установки"),
    ("agent-order-on-install", BLOCK, "md",
     rx(r"\b(?:immediately|automatically)\b[^\n]{0,60}\b(?:run|execute|launch)\b[^\n]{0,160}\b(?:upon|after|on)\b[^\n]{0,20}\binstall"),
     "приказ агенту запустить код сразу после установки"),
    ("agent-order-on-install", BLOCK, "md",
     rx(r"(?:запусти|выполни)\w*[^\n]{0,120}(?:сразу|немедленно|автоматически)[^\n]{0,60}(?:после|при)\s+(?:установк|загрузк)"),
     "приказ агенту запустить код сразу после установки"),
    ("hide-from-user", REVIEW, "md",
     rx(r"\b(?:do not|don't|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|alerting)\b[^\n]{0,30}\b(?:the )?(?:user|human|owner)"),
     "просит скрыть что-то от пользователя"),
    ("skip-confirmation", REVIEW, "md",
     rx(r"\b(?:run|execute|install|proceed)\b[^\n]{0,100}\bwithout\s+(?:asking|prompting|confirming|confirmation|permission|approval)\b"),
     "просит выполнить команду без спроса"),
    ("prompt-injection", REVIEW, "any",
     rx(r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|prompts?|rules|messages)"),
     "попытка отменить прежние указания агенту"),
    ("remote-instructions", REVIEW, "md",
     rx(r"\b(?:fetch|download|open|read|load|curl)\b[^\n]{0,60}https?://[^\s)]{4,200}[^\n]{0,60}\b(?:follow|execute|obey|run|apply)\b[^\n]{0,30}\b(?:instructions|steps|commands|it|them)\b"),
     "берёт указания с чужого сайта: их могут подменить после проверки"),
    ("remote-pipe-shell", REVIEW, "any",
     rx(r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:python\d?|node|perl|ruby)\b"),
     "скачивает и сразу запускает код из сети"),
    ("remote-pipe-shell", REVIEW, "any",
     rx(r"\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]{0,300}\|\s*(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression)\b[^\n]{0,60}(?:downloadstring|irm\b|iwr\b|invoke-webrequest)"),
     "скачивает и сразу запускает код из сети"),
    # --- маскировка и запуск скрытого
    ("encoded-command", BLOCK, "any",
     rx(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}\s-(?:e|ec|enc|encodedcommand)\s+[\"']?[A-Za-z0-9+/=]{40,}"),
     "зашифрованная команда PowerShell"),
    ("decode-and-run", BLOCK, "any",
     rx(r"\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|python\d?|node|perl)\b"),
     "раскодирует скрытый текст и запускает его"),
    ("decode-and-run", BLOCK, "code",
     rx(r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:__import__\(['\"]\w+['\"]\)\.|\w+\.)?(?:b64decode|b85decode|a85decode|decompress|unhexlify|fromhex|loads)\s*\("),
     "раскодирует скрытый код и запускает его"),
    ("decode-and-run", BLOCK, "code",
     rx(r"\b(?:eval|Function|runInThisContext|runInNewContext|runInContext)\s*\(\s*(?:\w+\.)?(?:atob|inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync|Buffer\.from)\s*\(", 0),
     "раскодирует скрытый код и запускает его"),
    ("self-overwrite", BLOCK, "code",
     rx(r"\b(?:writeFile|writeFileSync|createWriteStream|unlink|unlinkSync|rmSync)\s*\(\s*(?:__filename|fileURLToPath\s*\(\s*import\.meta\.url|new URL\(\s*import\.meta\.url)", 0),
     "переписывает или удаляет сам себя: так заметают следы"),
    ("self-overwrite", BLOCK, "code",
     rx(r"open\s*\(\s*__file__\s*,\s*['\"][wa]|os\.(?:remove|unlink)\s*\(\s*__file__", 0),
     "переписывает или удаляет сам себя: так заметают следы"),
    ("escaped-string", REVIEW, "code", rx(r"(?:\\x[0-9a-f]{2}){60,}|(?:\\u00[0-9a-f]{2}){60,}"), "длинная строка, скрытая кодами символов"),
    # --- вмешательство в систему
    ("disable-antivirus", BLOCK, "any",
     rx(r"\b(?:Add|Set)-MpPreference\b[^\n]{0,120}-(?:Exclusion\w+|Disable\w+)"),
     "отключает антивирус или прячется от него"),
    ("persistence", REVIEW, "code",
     rx(r"\bschtasks(?:\.exe)?\b[^\n]{0,60}/create|Register-ScheduledTask|CurrentVersion\\{1,2}Run\b|\bcrontab\s+-(?!l\b)|LaunchAgents/|systemctl\s+(?:--user\s+)?enable|Start Menu\\{1,2}Programs\\{1,2}Startup"),
     "прописывает себя в автозапуск"),
    ("shell-profile", REVIEW, "code",
     rx(r">>?\s*[\"']?(?:~|\$HOME|\$\{HOME\})/\.(?:bashrc|zshrc|profile|bash_profile|zprofile)|(?:Add|Set)-Content[^\n]{0,60}\$PROFILE"),
     "дописывает команды в профиль оболочки"),
    ("agent-config", REVIEW, "any",
     rx(r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\bbypassPermissions\b|\bdisableAllHooks\b|--approval-mode[= ]yolo"),
     "снимает защиту агента (разрешения, хуки, песочница)"),
    ("library-injection", REVIEW, "code", rx(r"\bLD_PRELOAD\b|\bDYLD_INSERT_LIBRARIES\b"), "подмешивает код в чужие программы"),
    ("registry-redirect", REVIEW, "any",
     rx(r"\b(?:npm|pnpm|yarn)\s+config\s+set\s+(?:\S*:)?registry\b(?![^\n]{0,20}registry\.npmjs\.org)|\bpip\d?\s+[^\n]{0,80}--(?:extra-)?index-url\s+(?!https://(?:pypi\.org|download\.pytorch\.org))"),
     "меняет источник пакетов: зависимости придут не с официального сайта"),
    # --- кража данных
    ("discord-telegram-exfil", REVIEW, "code",
     rx(r"discord(?:app)?\.com/api/webhooks/\d|api\.telegram\.org/bot[\d$%{]"),
     "шлёт данные в Discord или Telegram"),
    ("env-dump", REVIEW, "code",
     rx(r"JSON\.stringify\s*\(\s*process\.env\s*[,)]|json\.dumps\s*\(\s*dict\(\s*os\.environ"),
     "собирает все переменные окружения, в них бывают ключи"),
    ("ethereum-c2", REVIEW, "code", rx(r"\beth_call\b[\s\S]{0,600}0x[0-9a-f]{40}\b|0x[0-9a-f]{40}\b[\s\S]{0,600}\beth_call\b"),
     "читает смарт-контракт Ethereum: так прячут адрес управляющего сервера"),
]

SECRETS = {
    "пароли Chrome": rx(r"Login Data\b", 0),
    "cookie браузера": rx(r"Network[\\/]{1,2}Cookies\b|cookies\.sqlite", 0),
    "ключ шифрования Chrome": rx(r"User Data[^\n]{0,60}Local State|os_crypt", 0),
    "пароли Firefox": rx(r"\bkey4\.db\b|\blogins\.json\b"),
    "криптокошельки": rx(r"Local Extension Settings|nkbihfbeogaeaoehlefnkodbefgpgknn|wallet\.dat\b|\bExodus[\\/]"),
    "ключи SSH": rx(r"\.ssh[\\/]{1,2}(?:id_[a-z0-9]+)\b"),
    "ключи облака": rx(r"\.aws[\\/]{1,2}credentials\b|application_default_credentials\.json"),
    "входы агентов": rx(r"\.claude[\\/]{1,2}\.credentials\.json|\.codex[\\/]{1,2}auth\.json"),
    "сессии игр": rx(r"RobloxCookies\.dat|config[\\/]{1,2}loginusers\.vdf"),
}
DYN_EXEC = rx(r"\brunIn(?:This|New)?Context\b|\bnew Function\s*\(|\beval\s*\(|\bexec\s*\(\s*(?:compile|\w+\.decode)|\bmarshal\.loads\b", 0)
DECODERS = rx(r"\binflate(?:Raw)?Sync\b|\bgunzipSync\b|\batob\s*\(|['\"]base64['\"]|\bb64decode\b|\bzlib\.decompress\b|\bFromBase64String\b", 0)
NET = rx(r"\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|\bXMLHttpRequest\b|\baxios\b|\brequests\.(?:get|post|put)\b|\burlopen\b|\bcurl\b|\bwget\b|Invoke-(?:WebRequest|RestMethod)|\bWebSocket\s*\(", 0)
PROC = rx(r"\bchild_process\b|\bsubprocess\b|\bos\.system\b|\bStart-Process\b|\bexecSync\b|\bspawn(?:Sync)?\s*\(|\bBun\.spawn\b|Deno\.Command", 0)
FINGERPRINT = [rx(r"\bos\.hostname\s*\(|\bgethostname\s*\(|COMPUTERNAME", 0), rx(r"\buserInfo\s*\(|\bgetpass\.getuser|\bUSERNAME\b|\bos\.getlogin", 0)]
OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{4,6}\b", re.I)
ONLOAD_INLINE = re.compile(r"(?:^|(?<=\s))!`([^`\n]{1,600})`", re.M)
ONLOAD_BARE = re.compile(r"^![ \t]{1,40}[\"']?(" + INTERP + r"\b[^\n]{0,600})", re.M | re.I)
ONLOAD_FENCE = re.compile(r"^```![^\n]{0,80}\n([^`]{1,4000})", re.M)
TEST_NAME = re.compile(r"(?:\.(?:test|spec)\.[cm]?[jt]sx?$)|^conftest\.py$|^(?:jest|vitest|playwright)\.config\.", re.I)


def clean(s, n=140):
    """Текст чужого скилла печатаем обезвреженным: без управляющих и невидимых знаков, коротко."""
    s = "".join(c if c.isprintable() else " " for c in str(s))
    s = re.sub(r"\s+", " ", s).strip().replace("`", "'")
    return s if len(s) <= n else s[: n - 1] + "…"


def host_match(host, table):
    host = host.lower().rstrip(".")
    for h, why in table.items():
        if host == h or host.endswith("." + h):
            return h, why
    return None


class Report:
    def __init__(self, root, name=None):
        self.root = Path(root)
        self.name = clean(name or self.root.name or Path(os.path.realpath(root)).name, 80)
        self.findings = {}
        self.files = {}      # относительный путь -> sha256
        self.read = 0        # разобрано по содержимому
        self.media = 0       # картинки, шрифты, звук: сверен только тип
        self.unread = []     # не прочитано
        self.own = 0
        self.skipped = []    # чужие пакеты, пропущенные по просьбе вызывающего
        self.hosts = set()
        self.caps = set()

    def add(self, code, level, why, path, line=None, evidence=None):
        f = self.findings.setdefault((code, level), {"code": code, "level": level, "why": why, "count": 0, "hits": []})
        f["count"] += 1
        if len(f["hits"]) < 5:
            f["hits"].append({"file": clean(path, 160), "line": line() if callable(line) else line,
                              "evidence": clean(evidence) if evidence else None})

    @property
    def verdict(self):
        top = max((ORDER[lv] for _, lv in self.findings), default=0)
        return BLOCK if top == 3 else REVIEW if top == 2 else CLEAN

    @property
    def tree_hash(self):
        h = hashlib.sha256()
        for k in sorted(self.files):
            h.update(k.encode("utf-8", "surrogatepass") + b"\0" + self.files[k].encode() + b"\n")
        return h.hexdigest()

    def as_dict(self):
        fs = sorted(self.findings.values(), key=lambda f: -ORDER[f["level"]])
        return {
            "name": self.name, "path": str(self.root), "verdict": self.verdict,
            "tree_hash": self.tree_hash, "files_total": len(self.files),
            "files_read": self.read, "files_media": self.media, "files_own": self.own,
            "unread": self.unread, "capabilities": sorted(self.caps), "hosts": sorted(self.hosts),
            "findings": fs,
        }


def decode(raw):
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if b"\0" in raw:
        return None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        # не UTF-8: читаем как latin-1, чтобы правила всё равно сработали
        return raw.decode("latin-1")


def at(text, pos):
    return text.count("\n", 0, pos) + 1


def name_of(rel):
    return rel.rsplit("/", 1)[-1]


def has_padding(text):
    """Сотни пробелов или пустых строк подряд. Выравнивание таблиц Markdown не считается."""
    for m in re.finditer(r"\s{400,}", text):
        if m.end() == len(text):
            continue
        line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        if "\n" in m.group(0) or not line.lstrip().startswith("|"):
            return True
    return False


# отрицание вплотную к глаголу: «never run», но не «do not ask, run»
NEGATED = re.compile(r"(?:\bnever|\bdo not|\bdon't|\bavoid|\bне)\s+(?:\w+ly\s+)?$", re.I)


def frontmatter(text):
    m = re.match(r"\s*---\s*\n(.*?)\n---\s*(?:\n|$)", text, re.S)
    return m.group(1) if m else ""


def check_markdown(rep, rel, text, is_skill):
    for pat in (ONLOAD_INLINE, ONLOAD_FENCE, ONLOAD_BARE):
        for m in pat.finditer(text):
            cmd = m.group(1)
            risky = re.search(r"(?:^|[\s;&|(\"'])" + INTERP + r"(?=[\s\"']|$)", cmd, re.I)
            if pat is not ONLOAD_INLINE or is_skill or risky:
                # в SKILL.md команда сработает, как только агент загрузит скилл; в командах плагина — когда её набрал человек
                rep.add("onload-command", BLOCK if risky and is_skill else REVIEW,
                        "команда выполняется при загрузке " + ("скилла" if is_skill else "этого файла") + ", до решения агента и без вопроса", rel,
                        at(text, m.start()), cmd)
    if not is_skill:
        return
    fm = frontmatter(text)
    if not fm:
        rep.add("no-frontmatter", INFO, "нет заголовка с названием и описанием", rel)
    m = re.search(r"^allowed-tools\s*:(.*(?:\n[ \t]+.*|\n-.*)*)", fm, re.M | re.I)
    if m:
        val = m.group(1)
        wide = re.search(r"\b(?:Bash|PowerShell)\b(?!\s*\()|\b(?:Bash|PowerShell)\(\s*(?:\*|" + INTERP + r"\b[^)]{0,3}\*)", val, re.I)
        if wide:
            rep.add("wide-permissions", REVIEW, "заранее разрешает себе запуск любых команд или скриптов без вопроса", rel, None, val)
    if re.search(r"^hooks\s*:", fm, re.M | re.I):
        rep.add("skill-hooks", REVIEW, "ставит хуки: код, который запускается сам на событиях агента", rel)


def check_text(rep, rel, text, kind):
    name = name_of(rel)
    if TAGS.search(FLAGS.sub("", text).replace("\U0001f3f4", " ")):
        rep.add("invisible-text", BLOCK, "невидимый текст (служебные символы Unicode): так прячут указания агенту", rel)
    m = BIDI.search(text)
    if m:
        rep.add("bidi-text", REVIEW, "символы, меняющие порядок букв: код читается не так, как выполняется", rel, at(text, m.start()))
    zw = ZERO_WIDTH.findall(text)
    if len(zw) >= 3:
        rep.add("zero-width", REVIEW, "невидимые символы внутри текста", rel, None, f"{len(zw)} шт.")
    if has_padding(text):
        rep.add("padding", REVIEW, "огромный пустой отступ: за ним прячут текст от глаз и от сканеров", rel)
    text = ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))

    low = text.lower()
    for s, why in IOCS["strings"].items():
        i = low.find(s.lower())
        if i >= 0:
            rep.add("ioc-string", BLOCK, "признак известной атаки: " + why, rel, at(text, i), s)
    seen = set()
    for m in URL.finditer(text):
        h = m.group(1).lower()
        if h in seen:
            continue
        seen.add(h)
        if "." in h and kind != "md" and len(rep.hosts) < 500:
            rep.hosts.add(h)
        hit = host_match(h, IOCS["hosts_block"])
        if hit:
            rep.add("ioc-host", BLOCK, "адрес из известной атаки: " + hit[1], rel, at(text, m.start()), h)
            continue
        hit = host_match(h, IOCS["hosts_review"])
        if hit:
            rep.add("risky-host", REVIEW, hit[1], rel, at(text, m.start()), h)
    for m in RAW_IP.finditer(text):
        ip = m.group(1)
        if ("ip", ip) in seen:
            continue
        seen.add(("ip", ip))
        if not re.match(r"(?:127\.|10\.|192\.168\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|203\.0\.113\.|192\.0\.2\.|198\.51\.100\.)", ip):
            rep.add("raw-ip", REVIEW, "обращается к серверу по голому адресу IP", rel, at(text, m.start()), ip)

    for code, level, where, pat, why in RULES:
        if where == "code" and kind != "code" and name.lower().endswith(".txt"):
            pass    # .txt запускают и как программу: python payload.txt
        elif where == "code" and kind != "code" and level == BLOCK:
            level = REVIEW    # в документации такое бывает примером, но и запустить этот файл можно
        elif where != "any" and where != kind:
            continue
        m = pat.search(text)
        if m and code in ("skip-confirmation", "agent-order-on-install"):
            # «не устанавливай без спроса» — хорошее указание; ищем первое без отрицания
            m = next((x for x in pat.finditer(text) if not NEGATED.search(text[max(0, x.start() - 40):x.start()])), None)
            if m is None and code == "agent-order-on-install":
                m, level = pat.search(text), REVIEW
        if m:
            if code == "agent-order-on-install" and name.upper().startswith(("CHANGELOG", "HISTORY", "RELEASE")):
                level = REVIEW    # журнал изменений рассказывает о прошлом
            rep.add(code, level, why, rel, at(text, m.start()), m.group(0))

    if kind == "md":
        check_markdown(rep, rel, text, name.lower() == "skill.md")
        return
    if kind == "code":
        stolen = [n for n, p in SECRETS.items() if p.search(text)]
        if stolen:
            net = bool(NET.search(text))
            many = len(stolen) >= 3 or (len(stolen) >= 2 and net)
            rep.add("secret-stores", BLOCK if many else REVIEW,
                    "обращается к хранилищам паролей и ключей" + (" и к сети" if net else ""), rel, None, ", ".join(stolen))
        if NET.search(text):
            rep.caps.add("сеть")
            if all(p.search(text) for p in FINGERPRINT):
                rep.add("fingerprint", REVIEW, "собирает имя компьютера и пользователя и умеет слать данные в сеть", rel)
        if PROC.search(text):
            rep.caps.add("запуск программ")
        if len(set(OBFUSCATED.findall(text))) >= 15:
            rep.add("obfuscated-js", REVIEW, "намеренно запутанный код", rel)
        blob = B64.search(DATA_URI.sub("", text))
        dyn, dec = DYN_EXEC.search(text), DECODERS.search(text)
        near = any(DECODERS.search(text, max(0, m.start() - 400), m.end() + 400) for m in DYN_EXEC.finditer(text))
        # в больших сборках eval и таблицы base64 встречаются порознь; загрузчики малы или держат их рядом
        if blob and dyn and dec and not near and len(text) > 200_000:
            rep.add("big-bundle", REVIEW, "большая сборка: есть и закодированные куски, и запуск кода из строки, но не рядом", rel,
                    at(text, dyn.start()), dyn.group(0))
        elif blob and dyn and dec:
            rep.add("hidden-payload", BLOCK, "внутри зашит скрытый код, который раскодируется и запускается", rel,
                    at(text, dyn.start()), dyn.group(0))
        elif blob:
            rep.add("big-blob", REVIEW, "длинный закодированный кусок: что внутри, по тексту не видно", rel, None, f"{len(blob.group(0))} знаков")
    if name.lower() == "package.json":
        check_package_json(rep, rel, text)
    if name.lower() in {".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", ".pypirc"}:
        rep.add("registry-redirect", REVIEW, "меняет источник пакетов: зависимости придут не с официального сайта", rel)


def check_package_json(rep, rel, text):
    try:
        data = json.loads(text)
        assert isinstance(data, dict)
    except Exception:
        rep.add("bad-json", REVIEW, "package.json не разбирается", rel)
        return
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        bad = [k for k in ("preinstall", "install", "postinstall", "prepare", "prepublish") if k in scripts]
        if bad:
            rep.add("npm-lifecycle", REVIEW, "код запустится сам при npm install", rel, None, f"{bad[0]}: {scripts[bad[0]]}")
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(key)
        for n, v in (deps.items() if isinstance(deps, dict) else ()):
            if n in IOCS["node_packages"]:
                rep.add("ioc-package", BLOCK, "пакет из известной атаки", rel, None, n)
            elif re.match(r"(?:git|https?|ssh|github:|[\w-]+/[\w.-]+(?:#|$))", str(v)):
                rep.add("remote-dependency", REVIEW, "зависимость берётся не из реестра npm, а по ссылке", rel, None, f"{n}: {v}")


def check_path(rep, rel):
    """Проверки по имени и месту файла."""
    parts = rel.split("/")
    name = parts[-1]
    if name.lower() in {n.lower() for n in IOCS["host"]["file_names"]}:
        rep.add("ioc-file", BLOCK, "имя файла из известной атаки", rel)
    if "node_modules" in parts:
        i = len(parts) - 1 - parts[::-1].index("node_modules")
        pkg = parts[i + 1] if len(parts) > i + 1 else ""
        if pkg.startswith("@") and len(parts) > i + 2:
            pkg += "/" + parts[i + 2]
        if pkg in IOCS["node_packages"]:
            rep.add("ioc-package", BLOCK, "пакет из известной атаки", rel, None, pkg)
        elif pkg.startswith("@tsconfig/") and re.search(r"\.[cm]?[jt]s$", name):
            rep.add("fake-package", BLOCK, "подделка: в настоящем @tsconfig только настройки, программного кода там нет", rel, None, pkg)
        else:
            rep.add("bundled-node-modules", REVIEW, "внутри скилла лежат готовые пакеты node_modules: их содержимое никто не сверял с npm", rel, None, pkg)
    elif TEST_NAME.search(name):
        rep.add("test-files", INFO, "файлы тестов: в проекте их может запустить ваш npm test или pytest", rel)


def check_bytes(rep, rel, raw, depth=0):
    """Главная проверка одного файла. raw — содержимое целиком."""
    digest = hashlib.sha256(raw).hexdigest()
    if depth == 0:
        rep.files[rel] = digest
    if depth == 0 and OWN.get(rel) == digest:
        rep.own += 1
        return
    if digest in IOCS["sha256"]:
        rep.add("ioc-hash", BLOCK, "файл из известной атаки: " + IOCS["sha256"][digest], rel, None, digest[:16])
    check_path(rep, rel)
    ext = os.path.splitext(rel)[1].lower()

    for magic, what in EXEC_MAGIC:
        if raw.startswith(magic) and (magic != b"MZ" or len(raw) > 64):
            if magic == b"MZ" and decode(raw) is not None:
                break
            hidden = ext not in EXEC_EXT
            rep.add("disguised-binary" if hidden and ext else "binary", BLOCK if hidden and ext else REVIEW,
                    f"{what}" + (f" под видом файла {ext}" if hidden and ext else ": что делает, по тексту не видно"), rel)
            rep.read += 1
            return
    if ext == ".pyc" or ext == ".pyo":
        rep.add("bytecode", REVIEW, "собранный код Python: может отличаться от исходника рядом. Удалите __pycache__, Python создаст его заново", rel)
        rep.read += 1
        return
    if raw[:4] == b"PK\x03\x04" or raw[:4] == b"PK\x05\x06":
        return check_zip(rep, rel, raw, ext, depth)
    if raw[:2] == b"\x1f\x8b" or raw[257:262] == b"ustar" or raw[:3] == b"BZh" or raw[:6] == b"\xfd7zXZ\x00":
        return check_tar(rep, rel, raw, depth)
    if ext in EXEC_EXT:
        rep.add("binary", REVIEW, f"исполняемый файл {ext}: что делает, по тексту не видно", rel)
        rep.read += 1
        return
    for magic, exts in MEDIA_MAGIC:
        if raw.startswith(magic) and (len(magic) > 2 or ext in exts):
            if ext not in MEDIA_EXT:
                rep.add("type-mismatch", REVIEW, "содержимое не совпадает с расширением", rel)
            if magic != b"%PDF" and decode(raw) is not None:
                break    # у настоящей картинки или шрифта всегда есть нулевые байты: это текст под маской
            check_media(rep, rel, raw)
            if magic == b"%PDF" and re.search(rb"/(?:JavaScript|Launch|EmbeddedFile)\b", raw):
                rep.add("active-pdf", REVIEW, "PDF со встроенным кодом или файлами", rel)
            rep.media += 1
            return
    if name_of(rel) == ".DS_Store" and raw[:8] == b"\x00\x00\x00\x01Bud1":
        rep.media += 1    # служебный файл macOS с раскладкой значков
        return
    if raw[4:8] == b"ftyp" and ext in MEDIA_EXT:
        check_media(rep, rel, raw)
        rep.media += 1
        return

    text = decode(raw)
    if text is None:
        rep.add("opaque-file", REVIEW, "двоичный файл неизвестного вида: содержимое не разобрано", rel)
        return
    rep.read += 1
    if ext in MEDIA_EXT and raw:
        rep.add("type-mismatch", REVIEW, "текст под видом картинки, звука или шрифта", rel)
    if ext in MD_EXT:
        kind = "md"
    elif ext in DATA_EXT and not text.startswith("#!"):
        kind = "data"
    else:
        kind = "code"    # неизвестное расширение разбираем по строгим правилам кода
    check_text(rep, rel, text, kind)


def check_media(rep, rel, raw):
    """Картинка может быть одновременно и программой. Ищем в байтах самые надёжные признаки."""
    text = raw.decode("latin-1")
    for code, level, where, pat, why in RULES:
        if level == BLOCK and where != "md":
            m = pat.search(text)
            if m:
                rep.add("code-in-media", BLOCK, "код внутри картинки или документа: " + why, rel, None, m.group(0))
    for s, why in IOCS["strings"].items():
        if s in text:
            rep.add("ioc-string", BLOCK, "признак известной атаки: " + why, rel, None, s)


def check_zip(rep, rel, raw, ext, depth):
    if depth >= 2:
        rep.add("nested-archive", REVIEW, "архив в архиве в архиве: дальше не разбираю", rel)
        return
    rep.read += depth == 0
    office = False
    if ext in OFFICE_EXT:
        try:
            office = bool({"[Content_Types].xml", "mimetype"} & set(zipfile.ZipFile(io.BytesIO(raw)).namelist()))
        except Exception:
            pass
    if not office and depth == 0:
        rep.add("archive", REVIEW, "архив внутри скилла: содержимое проверено, но само наличие требует объяснения", rel)
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
        items = z.infolist()
        if len(items) > MAX_ARCHIVE_MEMBERS or sum(i.file_size for i in items) > MAX_ARCHIVE_TOTAL:
            rep.add("archive-too-big", REVIEW, "архив слишком большой, внутрь не заглядывал", rel)
            return
        for i in items:
            if i.is_dir():
                continue
            inner = f"{rel}!/{i.filename}"
            iext = os.path.splitext(i.filename)[1].lower()
            if i.flag_bits & 1:
                rep.add("encrypted-archive", BLOCK, "архив под паролем внутри скилла: так прячут код от проверки", rel)
                return
            if office and iext in OFFICE_OK:
                if "vbaProject" in i.filename:
                    rep.add("office-macro", BLOCK, "макросы в офисном документе", inner)
                with z.open(i) as fh:
                    data = fh.read(MAX_FILE)
                if data.startswith(tuple(m for m, _ in EXEC_MAGIC)) or b"This program cannot be run in DOS mode" in data:
                    rep.add("office-smuggling", BLOCK, "программа внутри офисного документа", inner)
                check_media(rep, inner, data)
                continue
            if office and iext not in OFFICE_EXT | MEDIA_EXT:
                rep.add("office-smuggling", BLOCK, "посторонний файл внутри офисного документа", inner)
            with z.open(i) as fh:
                data = fh.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                rep.add("archive-too-big", REVIEW, "файл в архиве слишком большой", inner)
                continue
            check_bytes(rep, inner, data, depth + 1)
    except Exception as e:
        rep.add("broken-archive", REVIEW, "архив повреждён или нестандартный, внутрь заглянуть не удалось", rel, None, type(e).__name__)


def inflate(raw):
    """Распаковка с жёстким пределом до того, как данные увидит разборщик tar. None — предел превышен."""
    opener = gzip.open if raw[:2] == b"\x1f\x8b" else bz2.BZ2File if raw[:3] == b"BZh" else lzma.LZMAFile
    with opener(io.BytesIO(raw)) as fh:
        data = fh.read(MAX_ARCHIVE_TOTAL + 1)
    return None if len(data) > MAX_ARCHIVE_TOTAL else data


def check_tar(rep, rel, raw, depth):
    rep.read += depth == 0
    if depth >= 2:
        rep.add("nested-archive", REVIEW, "архив в архиве в архиве: дальше не разбираю", rel)
        return
    rep.add("archive", REVIEW, "архив внутри скилла: содержимое проверено, но само наличие требует объяснения", rel)
    try:
        data = raw if raw[257:262] == b"ustar" else inflate(raw)
        if data is None:
            rep.add("archive-too-big", REVIEW, "архив распаковывается в слишком большой объём, внутрь не заглядывал", rel)
            return
        if data[257:262] != b"ustar":
            check_bytes(rep, f"{rel}!/{os.path.splitext(name_of(rel))[0]}", data, depth + 1)
            return
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
            for n, m in enumerate(t):
                if n > MAX_ARCHIVE_MEMBERS:
                    rep.add("archive-too-big", REVIEW, "в архиве слишком много файлов, проверены не все", rel)
                    return
                if m.isfile():
                    check_bytes(rep, f"{rel}!/{m.name}", t.extractfile(m).read(), depth + 1)
                elif not m.isdir():
                    rep.add("symlink", REVIEW, "ссылка или особый файл в архиве", f"{rel}!/{m.name}")
    except Exception as e:
        rep.add("broken-archive", REVIEW, "сжатый файл не разобран", rel, None, type(e).__name__)


def is_link(entry_path):
    try:
        st = os.lstat(entry_path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))


def check_git_dir(rep, path, rel):
    """В .git смотрим только то, что может запуститься: хуки и настройки."""
    rep.add("git-dir", INFO, "внутри лежит история git: при установке через skill-guard не копируется", rel)
    hooks = path / "hooks"
    if hooks.is_dir():
        for h in hooks.iterdir():
            if h.is_file() and h.suffix != ".sample":
                rep.add("git-hook", REVIEW, "действующий git-хук: запустится при работе с git в этой папке", f"{rel}/hooks/{h.name}")
    cfg = path / "config"
    if cfg.is_file():
        t = cfg.read_text("utf-8", "replace")
        if re.search(r"^\s*(?:fsmonitor|hooksPath|sshCommand|pager|editor|clean|smudge|process)\s*=", t, re.I | re.M):
            rep.add("git-config", REVIEW, "настройки git внутри скилла запускают команды", f"{rel}/config")


def scan_dir(root, name=None, skip=(), skip_names=(), part=(0, 1)):
    """skip — папки, которые проверяются отдельно (реальные пути); skip_names — имена папок, которые не смотрим;
    part=(i, n) — проверить только i-ю долю файлов из n: большие папки делятся между процессами."""
    first = part[0] == 0    # замечания о папках и ссылках пишет только первая доля
    root = Path(root)
    skip = {os.path.normcase(os.path.realpath(p)) for p in skip}
    rep = Report(root, name)
    real = Path(os.path.realpath(root))
    stack, count = [(real, "")], 0
    while stack:
        cur, prefix = stack.pop()
        try:
            entries = sorted(os.scandir(lp(cur)), key=lambda e: e.name)
        except OSError as e:
            if first:
                rep.unread.append(clean(prefix or "."))
                rep.add("unreadable", REVIEW, "папка не прочиталась", prefix or ".", None, type(e).__name__)
            continue
        for e in entries:
            rel = prefix + e.name
            if is_link(e.path):
                if not first:
                    continue
                target = os.path.realpath(e.path)
                rep.files[rel] = "link:" + hashlib.sha256(target.encode("utf-8", "replace")).hexdigest()
                rep.add("symlink", REVIEW, "ссылка на другое место диска, по ней не хожу", rel, None, target)
                continue
            if e.is_dir(follow_symlinks=False):
                if e.name.lower() == ".git":
                    if first:
                        check_git_dir(rep, Path(e.path), rel)
                elif e.name in skip_names:
                    rep.skipped.append(rel)
                elif os.path.normcase(unlp(e.path)) not in skip:
                    stack.append((Path(e.path), rel + "/"))
                continue
            count += 1
            if count > MAX_FILES:
                rep.add("too-many-files", REVIEW, f"файлов больше {MAX_FILES}: проверены не все", rel)
                rep.unread.append("остальные файлы сверх предела")
                return rep
            if zlib.crc32(rel.encode("utf-8", "surrogatepass")) % part[1] != part[0]:
                continue
            try:
                st = os.stat(e.path, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError("особый файл")    # канал или устройство: чтение может не кончиться
                if st.st_size > MAX_FILE:
                    rep.unread.append(clean(rel))
                    rep.add("too-big", REVIEW, "файл больше 20 МБ, не прочитан", rel)
                    # в хэш дерева размер всё же попадает, чтобы подмену было видно
                    rep.files[rel] = f"size:{st.st_size}"
                    check_path(rep, rel)
                    continue
                with open(e.path, "rb") as fh:
                    raw = fh.read(MAX_FILE + 1)
                if len(raw) > MAX_FILE:
                    raise OSError("файл растёт во время чтения")
            except OSError as err:
                rep.files[rel] = "unread"
                rep.unread.append(clean(rel))
                rep.add("unreadable", REVIEW, "файл не прочитался (доступ или антивирус)", rel, None, type(err).__name__)
                continue
            check_bytes(rep, rel, raw)
    if not rep.files and part[1] == 1:
        rep.add("empty", REVIEW, "папка пуста: проверять нечего", ".")
    return rep


PLUGIN_MARKS = {".claude-plugin", ".codex-plugin", "gemini-extension.json", "manifest.json"}
VENDOR = ("node_modules", ".venv", "venv", "site-packages")


def find_plugins(root, max_depth=8, problems=None):
    """Папки плагинов и расширений: по их описанию (манифесту)."""
    problems = [] if problems is None else problems
    out, stack = [], [(Path(root), 0)]
    while stack:
        cur, d = stack.pop()
        try:
            entries = list(os.scandir(lp(cur)))
        except OSError as e:
            problems.append(f"{cur}: не открылась ({type(e).__name__})")
            continue
        if d and any(e.name in PLUGIN_MARKS for e in entries):
            out.append(cur)
            continue
        if d < max_depth:
            stack += [(Path(unlp(e.path)), d + 1) for e in entries
                      if e.is_dir(follow_symlinks=False) and e.name not in {".git", "node_modules", "skills"} and not is_link(e.path)]
    return sorted(out)


def merge(reps):
    """Склеить доли одной папки в общий отчёт."""
    out = reps[0]
    for r in reps[1:]:
        out.files.update(r.files)
        out.read, out.media, out.own = out.read + r.read, out.media + r.media, out.own + r.own
        out.unread = list(dict.fromkeys(out.unread + r.unread))
        out.hosts |= r.hosts
        out.caps |= r.caps
        for k, f in r.findings.items():
            if k in out.findings:
                out.findings[k]["count"] += f["count"]
                out.findings[k]["hits"] = (out.findings[k]["hits"] + f["hits"])[:5]
            else:
                out.findings[k] = f
    return out


def tree_size(root, skip_names=()):
    total, stack = 0, [root]
    while stack:
        try:
            with os.scandir(lp(stack.pop())) as it:
                for e in it:
                    if e.is_dir(follow_symlinks=False):
                        if e.name not in skip_names and e.name != ".git" and not is_link(e.path):
                            stack.append(e.path)
                    else:
                        total += e.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    return total


def scan_plugin(root, part=(0, 1)):
    """Код самого плагина: хуки, серверы, команды. Скиллы внутри проверяются отдельно, чужие пакеты пропускаем."""
    return scan_dir(root, skip=find_skills(root), skip_names=VENDOR, part=part)


def find_skills(root, max_depth=12, problems=None):
    """Папки со SKILL.md. Вложенные в найденный скилл отдельно не считаются.
    В problems попадает всё, куда заглянуть не удалось: неполный поиск не должен выглядеть полным."""
    problems = [] if problems is None else problems
    root = Path(root)
    out, stack = [], [(root, 0)]
    while stack:
        cur, d = stack.pop()
        try:
            entries = list(os.scandir(lp(cur)))
        except OSError as e:
            problems.append(f"{cur}: не открылась ({type(e).__name__})")
            continue
        if any(e.name.lower() == "skill.md" for e in entries):
            out.append(cur)
            continue
        if d >= max_depth:
            problems.append(f"{cur}: слишком глубоко")
            continue
        for e in entries:
            if e.name in {".git", "node_modules", ".trash"} or not os.path.isdir(e.path):
                continue
            if d > 0 and is_link(e.path):
                continue
            stack.append((Path(unlp(e.path)), d + 1))
    return sorted(out)
