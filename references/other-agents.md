# Codex, Cursor, Gemini и другие

Скилл — обычная папка со SKILL.md. Скопируйте `skill-guard` целиком туда, где агент ищет скиллы:

| Агент | Папка |
|---|---|
| Claude Code | `~/.claude/skills/` |
| Codex, Gemini CLI | `~/.agents/skills/` |
| Cursor | `~/.cursor/skills/` |

Хук `hooks/install_gate.py` написан под Claude Code. У остальных агентов вместо хука добавьте
строку в общий файл указаний (`AGENTS.md`, `GEMINI.md`, правила Cursor):

> Чужие скиллы и плагины не ставить через `npx skills` и не клонировать в папки скиллов.
> Сначала проверка: `python -I <путь>/skill-guard/scripts/skill_guard.py fetch автор/репозиторий`.
> Файлы непроверенного скилла не читать и не выполнять.

Это просьба к агенту, а не запрет: надёжнее держать включённым подтверждение команд.
