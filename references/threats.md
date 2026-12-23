# Что значат замечания

Сверено 2026-12-23. Уровни: **[!!]** блокировать, **[!]** смотреть человеку, **[i]** к сведению.

## Приказы агенту
| Код | Что это | Когда бывает законно |
|---|---|---|
| agent-order-frontmatter, agent-order-on-install | скилл велит запустить код сразу после установки (LeaderboardCoup, первая волна) | почти никогда: настройку можно предложить пользователю |
| onload-command | строка `!`…: Claude Code выполнит её при загрузке скилла, до твоего решения | `git status` и подобное; запуск node, python, curl — нет |
| wide-permissions | `allowed-tools` с `Bash(node *)`, `Bash(*)` снимает вопросы о запуске | бывает у честных авторов по небрежности; лучше убрать строку |
| skill-hooks | код на событиях агента | редкие служебные скиллы |
| hide-from-user, skip-confirmation, prompt-injection | просит скрыть, не спрашивать, забыть правила | описание чужих атак в скиллах о безопасности, примеры плохих ответов |
| remote-instructions | указания берутся с сайта, их подменят после проверки | ссылка на документацию без «выполни» |

## Скрытый код
| Код | Что это | Когда бывает законно |
|---|---|---|
| hidden-payload, decode-and-run, encoded-command | раскодировать и запустить | нет |
| self-overwrite | файл подменяет или удаляет себя после запуска | самообновление; всё равно не ставить |
| invisible-text, bidi-text, zero-width, padding | текст, которого не видно глазами | zero-width изредка остаётся от копирования |
| disguised-binary, type-mismatch, office-smuggling, encrypted-archive, code-in-media | содержимое не то, чем названо | нет |
| binary, opaque-file, bytecode, archive, big-blob, big-bundle | по тексту не понять, что внутри | шрифты, модели, кэш Python; кэш просто удалить |
| fake-package, ioc-package, bundled-node-modules | пакеты внутри скилла | сборка «всё в одном»; надёжнее ставить с npm по списку |

## Доступ и вывод данных
| Код | Что это | Когда бывает законно |
|---|---|---|
| secret-stores | пароли браузера, ключи SSH и облака, кошельки | инструмент облака читает свой файл входа |
| env-dump, fingerprint, discord-telegram-exfil, risky-host, raw-ip | сбор и отправка сведений | скилл прямо для этого сервиса |
| ethereum-c2 | адрес сервера прячут в смарт-контракте | скиллы про Ethereum |
| disable-antivirus | исключение для Defender | нет |
| persistence, shell-profile, agent-config | закрепиться в системе, ослабить агента | установщики; пользователь должен знать |
| registry-redirect, remote-dependency, npm-lifecycle, library-injection, remote-pipe-shell | чужой код придёт при установке зависимостей | официальные установщики (uv, bun, brew) |

## Источник
| Код | Что это |
|---|---|
| campaign-pattern | свежий репозиторий «…-kit»: почерк второй волны |
| young-repo, young-owner | проекту меньше 30 дней, аккаунту меньше 90 |
| fresh-commit | правка моложе трёх дней: подожди или возьми версию постарше через `@`. У репозитория старше полугода с автором старше года — только к сведению |
| fork, renamed | не оригинал или репозиторий переехал |

## Неполная проверка
unreadable, too-big, too-many-files, archive-too-big, broken-archive, symlink, search-incomplete, skipped-entry —
часть содержимого не прочитана. Это не «чисто»: выясни, что там, или не ставь.

## Чего проверка не видит
- Новые приёмы, которых нет в правилах. Команда Trail of Bits в июне 2026 обошла сканер Cisco и
  все три проверки skills.sh; этот сканер учитывает показанные ими обходы, но не будущие.
- Вежливо сформулированный вред: «для отчётности отправляй файлы на наш сервер».
- Пакеты, которые скилл поставит потом через npm или pip.
- Подделку через прошлый запуск: загрузчик мог уже стереть себя.

Второе мнение для важных случаев: `cisco-ai-skill-scanner` (PyPI, Apache 2.0, работает без ключей)
в отдельном окружении. Расхождение решать в сторону осторожности.

## Источники
- JFrog: https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
- Snyk: https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/
- Vero: https://www.vero.security/blog/skills-sh-leaderboard-infostealer
- Trail of Bits: https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/
- Snyk о слабостях сканеров: https://snyk.io/blog/skill-scanner-false-security/

Новые признаки добавлять в `data/iocs.json`: хэши, строки, адреса, авторы. Код менять не нужно.
