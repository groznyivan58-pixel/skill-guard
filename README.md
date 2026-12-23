# skill-guard — защита от вредных скиллов для ИИ

В декабре 2026 на главный сайт скиллов skills.sh залили около 10 000 поддельных скиллов для Claude, Codex, Cursor и других
агентов. Часть прошла все проверки сайта. На Windows такой скилл крадёт пароли из браузера, куки и криптокошельки
([отчёт JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)).

**skill-guard** проверяет чужой скилл до установки: скачивает его в карантин, читает каждый файл, ничего не запуская, и
показывает, что внутри. Ещё он проверяет скиллы и плагины, которые у вас уже стоят, и ищет следы атаки на компьютере.

## Установка

Нужен Python 3.10 или новее. Больше ничего ставить не надо.

1. Нажмите на этой странице зелёную кнопку **Code → Download ZIP** и распакуйте архив.
2. Папку `skill-guard-main` переименуйте в `skill-guard` и положите в папку скиллов своего агента:

| Агент | Папка |
|---|---|
| Claude Code | `~/.claude/skills/` |
| Codex, Gemini CLI | `~/.agents/skills/` |
| Cursor | `~/.cursor/skills/` |

В Windows `~` — это `C:\Users\ваше_имя`.

3. Перезапустите агента и напишите ему: **«проверь мои скиллы»**.

## Что можно просить

- «проверь мои скиллы» — все скиллы и плагины на компьютере;
- «проверь компьютер на следы атаки»;
- «поставь скилл такой-то» — сначала проверит, потом поставит;
- «включи хук skill-guard» — Claude Code будет спрашивать вас при попытке поставить скилл в обход проверки.

То же вручную, из папки скилла:

    python -I scripts/skill_guard.py host                      следы атаки на компьютере
    python -I scripts/skill_guard.py audit                     установленные скиллы и плагины
    python -I scripts/skill_guard.py fetch автор/репозиторий   проверить до установки
    python -I scripts/skill_guard.py hook --enable             перехват установок в Claude Code

## Честно о пределах

- «Известных признаков не найдено» — не «безопасно». Проверка видит известные приёмы, новые может пропустить.
- Готовые программы (`.exe` и подобные) он отмечает, но что они делают, сказать не может.
- В сеть обращается только к GitHub, за проверяемым репозиторием. Телеметрии нет.
- Не верьте на слово и мне: код открыт, проверка самого инструмента — `python -I tests/run_tests.py`.

Если нашлось заражение, порядок действий — в [references/remediation.md](references/remediation.md). Пароли меняйте с
другого, чистого устройства.

## In English

skill-guard vets third-party AI agent skills before you install them. It downloads a skill into quarantine, reads every file
without running anything, and reports what it found. It also audits the skills and plugins you already have and looks for traces
of the December 2026 LeaderboardCoup campaign. Python 3.10+, no dependencies, no telemetry. Messages are in Russian; your agent
will translate them. "No known signs found" does not mean "safe".

## Лицензия

[MIT](LICENSE): пользуйтесь и меняйте свободно, без гарантий.
