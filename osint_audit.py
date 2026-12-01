#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OSINT-Audit 1.0 — консольная утилита легального аудита публичного цифрового следа по никнейму.

Назначение
----------
Утилита проверяет наличие ОТКРЫТЫХ профилей с указанным никнеймом на публичных
веб-ресурсах (GitHub, Habr, Telegram (t.me), VK, Pikabu и др.) исключительно
официальными HTTP-запросами к публичным страницам:

    * без обхода авторизации, капчи и иных средств защиты;
    * без обращения к закрытым API и утечкам;
    * с соблюдением User-Agent, таймаутов и ограничения частоты запросов.

Результаты проверки можно сохранить в структурированный отчёт JSON и/или HTML.

Юридическое уведомление
------------------------
Сбор и обработка персональных данных регулируются, в частности,
Федеральным законом № 152-ФЗ «О персональных данных». Утилита предназначена
для аудита СОБСТВЕННОГО цифрового следа либо для проверок с письменного
согласия субъекта данных / в рамках законных полномочий. Запуская утилиту,
пользователь подтверждает, что берёт на себя ответственность за законность
использования полученных сведений.

Лицензия: MIT. Использование на свой страх и риск.
"""

from __future__ import annotations

import argparse
import asyncio
import html
import json
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable
from urllib.parse import quote

try:
    import aiohttp
except ImportError:  # pragma: no cover
    print("[ОШИБКА] Не установлена библиотека aiohttp. Выполните: pip install -r requirements.txt")
    sys.exit(1)

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import (
        BarColumn,
        MofNCompleteColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
        TimeRemainingColumn,
    )
    from rich.table import Table
    from rich.text import Text
except ImportError:  # pragma: no cover
    print("[ОШИБКА] Не установлена библиотека rich. Выполните: pip install -r requirements.txt")
    sys.exit(1)


__version__ = "1.0.0"
TOOL_NAME = "OSINT-Audit"
DEFAULT_USER_AGENT = (
    f"{TOOL_NAME}/{__version__} (public digital footprint audit; +https://github.com/kornety/-)"
)

# ---------------------------------------------------------------------------
# 1. Правила проверки площадок
# ---------------------------------------------------------------------------
# check_type = "status_code" : профиль существует, если HTTP-статус равен 200.
# check_type = "message"     : профиль существует, если в теле страницы есть
#                              маркеры presence и нет маркеров absence;
#                              error_markers — маркеры блокировок/капчи/входа.
# Правила проверки сверены с открытыми проектами сообщества (Sherlock, Maigret).


@dataclass(frozen=True)
class SiteSpec:
    """Описание одной публичной площадки и способа проверки профиля."""

    name: str
    category: str
    url: str                       # шаблон ссылки, {username} подставляется программой
    check_type: str = "status_code"
    absence: tuple[str, ...] = ()  # маркеры, доказывающие отсутствие профиля
    presence: tuple[str, ...] = ()  # маркеры, доказывающие наличие профиля
    error_markers: tuple[tuple[str, str], ...] = ()  # (маркер -> описание блокировки)
    username_regex: str | None = None  # ограничение формата ника площадкой
    reliability: str = "высокая"   # оценка надёжности эвристики
    note: str = ""                 # примечание для отчёта


SITES: tuple[SiteSpec, ...] = (
    SiteSpec(
        name="GitHub",
        category="Код/разработка",
        url="https://github.com/{username}",
        username_regex=r"^[a-zA-Z0-9](?:[a-zA-Z0-9]|-(?=[a-zA-Z0-9])){0,38}$",
    ),
    SiteSpec(
        name="GitLab",
        category="Код/разработка",
        url="https://gitlab.com/{username}",
    ),
    SiteSpec(
        name="Telegram",
        category="Мессенджеры",
        url="https://t.me/{username}",
        check_type="message",
        absence=(
            '<meta name="robots" content="noindex, nofollow">',
            '<meta property="twitter:title" content="Telegram: Contact',
        ),
        presence=("tgme_page_title",),
        username_regex=r"^[a-zA-Z0-9_]{5,32}$",
    ),
    SiteSpec(
        name="VK",
        category="Соцсети",
        url="https://vk.com/{username}",
        note="Проверяется только короткий адрес страницы vk.com/<ник>.",
    ),
    SiteSpec(
        name="Habr",
        category="Блоги/медиа",
        url="https://habr.com/ru/users/{username}/",
    ),
    SiteSpec(
        name="Pikabu",
        category="Блоги/медиа",
        url="https://pikabu.ru/@{username}",
    ),
    SiteSpec(
        name="Instagram",
        category="Фото/соцсети",
        url="https://www.instagram.com/{username}/",
        check_type="message",
        absence=("Sorry, this page isn&#39;t available.", "dialog-404"),
        presence=('"biography"',),
        error_markers=(
            ("Login • Instagram", "требуется вход в аккаунт"),
            ("Please wait a few minutes before you try again.", "rate limit"),
        ),
        reliability="средняя",
        note="Площадка может требовать вход или показывать капчу автоматическим клиентам.",
    ),
    SiteSpec(
        name="TikTok",
        category="Видео",
        url="https://www.tiktok.com/@{username}",
        check_type="message",
        absence=('serverCode":404',),
        presence=('"nickname":',),
        error_markers=(("tiktok-verify-page", "капча"),),
        reliability="средняя",
        note="Площадка может показывать капчу автоматическим клиентам.",
    ),
    SiteSpec(
        name="YouTube",
        category="Видео",
        url="https://www.youtube.com/@{username}/about",
        check_type="message",
        absence=("404 Not Found",),
        presence=("visitorData", "userAgent"),
    ),
    SiteSpec(
        name="Twitter/X",
        category="Соцсети/микроблоги",
        url="https://x.com/{username}",
        check_type="message",
        absence=(" not found",),
        presence=('"legacy"',),
        error_markers=(("Bad guest token", "требуется токен гостя"),),
        reliability="средняя",
        note="Площадка ограничивает автоматические запросы.",
    ),
    SiteSpec(
        name="Reddit",
        category="Форумы",
        url="https://www.reddit.com/user/{username}",
        check_type="message",
        absence=("Not Found",),
        presence=('"name":',),
        reliability="средняя",
    ),
    SiteSpec(
        name="Medium",
        category="Блоги/медиа",
        url="https://medium.com/@{username}",
    ),
    SiteSpec(
        name="Twitch",
        category="Стриминг",
        url="https://twitchtracker.com/{username}",
        note="Проверка через публичный трекер twitchtracker.com (twitch.tv отдаёт одинаковый HTML).",
    ),
    SiteSpec(
        name="SoundCloud",
        category="Музыка",
        url="https://soundcloud.com/{username}",
        check_type="message",
        absence=("SoundCloud - Hear the world",),
        presence=('"hydratable":"user"',),
    ),
    SiteSpec(
        name="LinkedIn",
        category="Карьера/бизнес",
        url="https://www.linkedin.com/in/{username}",
        username_regex=r"^[a-zA-Z0-9]{3,100}$",
        reliability="средняя",
        note="Площадка активно блокирует автоматические запросы (HTTP 999/403).",
    ),
    SiteSpec(
        name="Roblox",
        category="Игры",
        url="https://www.roblox.com/user.aspx?username={username}",
        check_type="message",
        absence=("request-error",),
        presence=('data-profile-type="User"',),
    ),
    SiteSpec(
        name="Steam",
        category="Игры",
        url="https://steamcommunity.com/id/{username}",
        check_type="message",
        absence=("The specified profile could not be found",),
        note="Проверяется только персональный (vanity) адрес steamcommunity.com/id/<ник>.",
    ),
    SiteSpec(
        name="Facebook",
        category="Соцсети",
        url="https://www.facebook.com/{username}",
        check_type="message",
        absence=("rsrcTags",),
        presence=('"first_name"',),
        reliability="средняя",
        note="Площадка активно блокирует автоматические запросы.",
    ),
)

# Универсальные маркеры защитных страниц (Cloudflare и т.п.) — запрос не считается успешным.
GLOBAL_BLOCK_MARKERS: tuple[str, ...] = (
    "Just a moment...",
    "cf-browser-verification",
    "Attention Required",
    "Enable JavaScript and cookies to continue",
)

LEGAL_WARNING = """\
Утилита проверяет только [bold]публично доступные[/] страницы официальными HTTP-запросами:
авторизация, капча и иные средства защиты [bold]не обходятся[/].
Сбор и обработка персональных данных регулируются Федеральным законом № 152-ФЗ
«О персональных данных». Используйте утилиту [bold]только[/] для аудита собственного
цифрового следа либо с письменного согласия субъекта данных / в рамках законных полномочий.
Запуская утилиту, вы подтверждаете согласие с этими условиями и берёте ответственность
за законность использования полученных сведений."""

OUTCOME_LABELS: dict[str, tuple[str, str]] = {
    "found": ("НАЙДЕН", "bold green"),
    "not_found": ("не найден", "red"),
    "unknown": ("неизвестно", "cyan"),
    "blocked": ("блокировка", "magenta"),
    "error": ("ошибка", "yellow"),
    "skipped": ("пропущен", "dim"),
}

OUTCOME_ORDER: dict[str, int] = {
    "found": 0, "unknown": 1, "blocked": 2, "error": 3, "skipped": 4, "not_found": 5,
}


# ---------------------------------------------------------------------------
# 2. Модель результата и ограничитель частоты запросов
# ---------------------------------------------------------------------------

@dataclass
class CheckResult:
    """Результат проверки одной площадки."""

    site: str
    category: str
    url: str
    outcome: str                      # ключ из OUTCOME_LABELS
    http_status: int | None = None
    final_url: str = ""
    message: str = ""
    elapsed_sec: float = 0.0
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def as_dict(self) -> dict:
        label, _ = OUTCOME_LABELS[self.outcome]
        return {
            "site": self.site,
            "category": self.category,
            "url": self.url,
            "final_url": self.final_url or self.url,
            "outcome": self.outcome,
            "outcome_label": label,
            "http_status": self.http_status,
            "message": self.message,
            "elapsed_sec": round(self.elapsed_sec, 3),
            "checked_at": self.checked_at,
        }


class RateLimiter:
    """Глобальный ограничитель частоты: не чаще одного запроса в `min_interval` сек."""

    def __init__(self, min_interval: float) -> None:
        self._min_interval = max(0.0, min_interval)
        self._lock = asyncio.Lock()
        self._next_time = 0.0

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if now < self._next_time:
                await asyncio.sleep(self._next_time - now)
            self._next_time = time.monotonic() + self._min_interval


# ---------------------------------------------------------------------------
# 3. Проверка площадок
# ---------------------------------------------------------------------------

def classify(spec: SiteSpec, status: int, body: str) -> tuple[str, str]:
    """Определяет исход проверки по HTTP-статусу и телу ответа."""
    if status in (401, 403, 407, 429, 999):
        return "blocked", f"HTTP {status}: площадка ограничивает автоматические запросы"
    if status in (404, 410):
        return "not_found", f"HTTP {status}: страница не существует"
    if status >= 500:
        return "error", f"HTTP {status}: ошибка сервера площадки"

    body = body or ""
    for marker in GLOBAL_BLOCK_MARKERS:
        if marker in body:
            return "blocked", "защитная страница (капча/проверка браузера)"

    if spec.check_type == "message":
        for marker, description in spec.error_markers:
            if marker in body:
                return "blocked", f"площадка ограничивает доступ: {description}"
        for marker in spec.absence:
            if marker in body:
                return "not_found", "страница подтверждает отсутствие профиля"
        if spec.presence:
            if all(marker in body for marker in spec.presence):
                return "found", "маркеры профиля обнаружены в публичной странице"
            return "unknown", "маркеры профиля не обнаружены (проверьте вручную)"
        return ("found", "страница профиля открыта") if status == 200 else ("unknown", f"HTTP {status}")

    # check_type == "status_code"
    if status == 200:
        return "found", "HTTP 200: публичная страница профиля доступна"
    return "unknown", f"HTTP {status}: неоднозначный ответ"


async def check_site(
    session: aiohttp.ClientSession,
    spec: SiteSpec,
    username: str,
    limiter: RateLimiter,
    semaphore: asyncio.Semaphore,
) -> CheckResult:
    """Выполняет одну проверку: официальный GET-запрос к публичной странице профиля."""
    base_url = spec.url.format(username=quote(username, safe=""))

    if spec.username_regex and not re.match(spec.username_regex, username):
        return CheckResult(
            site=spec.name, category=spec.category, url=base_url,
            outcome="skipped",
            message=f"имя не соответствует формату площадки (/{spec.username_regex}/)",
        )

    started = time.monotonic()
    async with semaphore:
        await limiter.wait()
        try:
            async with session.get(base_url, allow_redirects=True) as response:
                raw = await response.content.read(512_000)
                charset = response.charset or "utf-8"
                body = raw.decode(charset, errors="replace")
                outcome, message = classify(spec, response.status, body)
                return CheckResult(
                    site=spec.name,
                    category=spec.category,
                    url=base_url,
                    final_url=str(response.url),
                    outcome=outcome,
                    http_status=response.status,
                    message=message,
                    elapsed_sec=time.monotonic() - started,
                )
        except asyncio.TimeoutError:
            outcome, message = "error", f"таймаут (>{session.timeout.total} с)"
        except aiohttp.ClientConnectorError as exc:
            outcome, message = "error", f"нет соединения: {exc.os_error or exc}"
        except aiohttp.ClientError as exc:
            outcome, message = "error", f"ошибка HTTP-клиента: {type(exc).__name__}"

    return CheckResult(
        site=spec.name, category=spec.category, url=base_url,
        outcome=outcome, message=message,
        elapsed_sec=time.monotonic() - started,
    )


async def run_scan(
    sites: Iterable[SiteSpec],
    username: str,
    timeout_sec: float,
    delay_sec: float,
    concurrency: int,
    user_agent: str,
    progress: Progress,
    task_id: int,
) -> list[CheckResult]:
    """Асинхронная проверка всех площадок с rate limiting и ограничением параллельности."""
    client_timeout = aiohttp.ClientTimeout(total=timeout_sec)
    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "ru,en;q=0.8",
    }
    limiter = RateLimiter(delay_sec)
    semaphore = asyncio.Semaphore(max(1, concurrency))
    results: list[CheckResult] = []

    async with aiohttp.ClientSession(timeout=client_timeout, headers=headers) as session:
        async def worker(spec: SiteSpec) -> None:
            result = await check_site(session, spec, username, limiter, semaphore)
            results.append(result)
            progress.advance(task_id)

        await asyncio.gather(*(worker(site) for site in sites))

    return results


# ---------------------------------------------------------------------------
# 4. Консольный интерфейс (rich)
# ---------------------------------------------------------------------------

def print_banner(console: Console) -> None:
    title = Text(f"{TOOL_NAME} v{__version__} — аудит публичного цифрового следа по никнейму",
                 style="bold white")
    console.print(Panel(title, border_style="blue", expand=False))
    console.print(
        "[dim]Проверка открытых профилей официальными HTTP-запросами. "
        "Авторизация и защита не обходятся.[/dim]\n"
    )


def print_legal_warning(console: Console, auto_accept: bool) -> int:
    """Показывает предупреждение; возвращает 0 при согласии, 2 при отказе."""
    console.print(Panel(LEGAL_WARNING, title="[yellow]⚠ ЮРИДИЧЕСКОЕ ПРЕДУПРЕЖДЕНИЕ[/yellow]",
                        border_style="yellow", expand=True))
    if auto_accept:
        console.print("[green]✓ Условия приняты (флаг --accept).[/green]\n")
        return 0
    if not sys.stdin.isatty():
        console.print("[red]Неинтерактивный запуск без --accept запрещён. "
                      "Добавьте флаг --accept для подтверждения условий.[/red]")
        return 2
    try:
        input("Для продолжения нажмите Enter (Ctrl+C — выход) > ")
    except (EOFError, KeyboardInterrupt):
        console.print("\n[yellow]Запуск отменён пользователем.[/yellow]")
        return 2
    return 0


def print_sites_table(console: Console) -> None:
    table = Table(title="Поддерживаемые площадки", box=box.HEAVY_HEAD, border_style="blue")
    table.add_column("№", justify="right", style="dim")
    table.add_column("Площадка", style="bold")
    table.add_column("Категория")
    table.add_column("Шаблон ссылки")
    table.add_column("Надёжность")
    for index, spec in enumerate(SITES, start=1):
        table.add_row(str(index), spec.name, spec.category, spec.url, spec.reliability)
    console.print(table)


def print_results_table(console: Console, results: list[CheckResult]) -> None:
    table = Table(
        title="Результаты проверки публичных ссылок",
        box=box.HEAVY_HEAD,
        border_style="blue",
        title_justify="left",
    )
    table.add_column("№", justify="right", style="dim", width=3)
    table.add_column("Площадка", style="bold", min_width=10)
    table.add_column("Публичная ссылка", overflow="fold", min_width=28)
    table.add_column("Статус", min_width=10)
    table.add_column("HTTP", justify="center", width=5)
    table.add_column("Время, с", justify="right", width=8)
    table.add_column("Примечание", overflow="fold", max_width=36)

    ordered = sorted(results, key=lambda r: (OUTCOME_ORDER.get(r.outcome, 9), r.site.lower()))
    for index, result in enumerate(ordered, start=1):
        label, style = OUTCOME_LABELS[result.outcome]
        table.add_row(
            str(index),
            result.site,
            result.url,
            Text(label, style=style),
            str(result.http_status) if result.http_status is not None else "—",
            f"{result.elapsed_sec:.2f}",
            result.message,
        )
    console.print(table)


def print_summary(console: Console, results: list[CheckResult], username: str,
                  duration: float, reports: list[str]) -> None:
    counts: dict[str, int] = {}
    for result in results:
        counts[result.outcome] = counts.get(result.outcome, 0) + 1

    parts = []
    for outcome in ("found", "not_found", "unknown", "blocked", "error", "skipped"):
        if outcome in counts:
            label, style = OUTCOME_LABELS[outcome]
            parts.append(f"[{style}]{counts[outcome]} × {label}[/{style}]")

    body = (
        f"Целевой никнейм: [bold]{html.escape(username)}[/bold]\n"
        f"Площадок проверено: [bold]{len(results)}[/bold] · "
        f"Итоги: {' · '.join(parts)}\n"
        f"Длительность сканирования: [bold]{duration:.1f} с[/bold]"
    )
    if reports:
        body += f"\nОтчёты сохранены: [green]{', '.join(reports)}[/green]"
    else:
        body += "\n[dim]Сохранить отчёт: запустите с флагом --json и/или --html[/dim]"
    console.print(Panel(body, title="[bold blue]СВОДКА[/bold blue]", border_style="blue"))


# ---------------------------------------------------------------------------
# 5. Экспорт отчётов (JSON / HTML)
# ---------------------------------------------------------------------------

def build_report_dict(username: str, results: list[CheckResult], duration: float,
                      timeout_sec: float, delay_sec: float, concurrency: int) -> dict:
    counts: dict[str, int] = {}
    for result in results:
        counts[result.outcome] = counts.get(result.outcome, 0) + 1
    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "target": {"username": username},
        "scan": {
            "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "duration_sec": round(duration, 2),
            "sites_total": len(results),
            "settings": {
                "timeout_sec": timeout_sec,
                "delay_sec": delay_sec,
                "concurrency": concurrency,
            },
        },
        "summary": {
            "found": counts.get("found", 0),
            "not_found": counts.get("not_found", 0),
            "unknown": counts.get("unknown", 0),
            "blocked": counts.get("blocked", 0),
            "error": counts.get("error", 0),
            "skipped": counts.get("skipped", 0),
        },
        "results": [r.as_dict() for r in sorted(
            results, key=lambda r: (OUTCOME_ORDER.get(r.outcome, 9), r.site.lower())
        )],
        "disclaimer": (
            "Отчёт содержит сведения о публично доступных страницах, полученные "
            "официальными HTTP-запросами без обхода авторизации и защиты. "
            "Использование регулируется ФЗ-152 «О персональных данных»."
        ),
    }


def export_json(path: str, report: dict) -> None:
    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)


_HTML_CSS = """
:root { --green:#1a7f37; --red:#cf222e; --yellow:#9a6700; --purple:#8250df;
        --grey:#57606a; --border:#d0d7de; --navy:#0f2740; }
* { box-sizing: border-box; }
body { margin:0; font-family:'Segoe UI', Roboto, Arial, sans-serif; color:#1f2328;
       background:#f6f8fa; }
header { background:var(--navy); color:#fff; padding:28px 40px; }
header h1 { margin:0 0 6px; font-size:24px; letter-spacing:.4px; }
header p { margin:0; opacity:.85; font-size:14px; }
main { max-width:1080px; margin:0 auto; padding:28px 40px 48px; }
h2 { font-size:16px; text-transform:uppercase; letter-spacing:1.2px;
     color:var(--navy); border-bottom:2px solid var(--border); padding-bottom:8px; }
.meta, .results { background:#fff; border:1px solid var(--border); border-radius:8px;
                  padding:18px 22px; margin-bottom:22px; }
.meta table { border-collapse:collapse; font-size:14px; }
.meta td { padding:4px 16px 4px 0; }
.meta td:first-child { color:var(--grey); }
.badges { display:flex; gap:10px; flex-wrap:wrap; margin:10px 0 4px; }
.badge { padding:5px 14px; border-radius:20px; font-size:13px; font-weight:600; color:#fff; }
.b-found{background:var(--green);} .b-not_found{background:var(--red);}
.b-unknown{background:var(--grey);} .b-blocked{background:var(--purple);}
.b-error{background:var(--yellow);} .b-skipped{background:#6e7781;}
table.results-table { width:100%; border-collapse:collapse; font-size:14px; background:#fff; }
.results-table th { text-align:left; background:var(--navy); color:#fff; padding:10px 12px;
                    font-size:12px; text-transform:uppercase; letter-spacing:.6px; }
.results-table td { padding:9px 12px; border-top:1px solid var(--border); vertical-align:top; }
.results-table tr:nth-child(even) { background:#f6f8fa; }
.status { font-weight:700; white-space:nowrap; }
.s-found{color:var(--green);} .s-not_found{color:var(--red);} .s-unknown{color:var(--grey);}
.s-blocked{color:var(--purple);} .s-error{color:var(--yellow);} .s-skipped{color:#6e7781;}
.url { word-break:break-all; }
footer { color:var(--grey); font-size:12px; line-height:1.6; border-top:1px solid var(--border);
         padding:18px 40px; background:#fff; }
"""


def export_html(path: str, report: dict) -> None:
    esc = html.escape
    summary = report["summary"]
    badges = "".join(
        f'<span class="badge b-{key}">{count} × {esc(OUTCOME_LABELS[key][0])}</span>'
        for key, count in summary.items() if count
    )
    rows = []
    for item in report["results"]:
        rows.append(
            "<tr>"
            f"<td><b>{esc(item['site'])}</b><br><span style='color:#57606a;font-size:12px'>"
            f"{esc(item['category'])}</span></td>"
            f"<td class='url'><a href='{esc(item['final_url'])}'>{esc(item['url'])}</a></td>"
            f"<td class='status s-{item['outcome']}'>{esc(item['outcome_label'])}</td>"
            f"<td>{item['http_status'] if item['http_status'] is not None else '—'}</td>"
            f"<td>{item['elapsed_sec']:.2f}</td>"
            f"<td>{esc(item['message'])}</td>"
            "</tr>"
        )
    doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(TOOL_NAME)} — отчёт по никнейму {esc(report['target']['username'])}</title>
<style>{_HTML_CSS}</style>
</head>
<body>
<header>
  <h1>{esc(TOOL_NAME)} · Отчёт о проверке публичного цифрового следа</h1>
  <p>Структурированный отчёт по официальным HTTP-запросам к публичным страницам</p>
</header>
<main>
  <section class="meta">
    <h2>Параметры проверки</h2>
    <table>
      <tr><td>Целевой никнейм</td><td><b>{esc(report['target']['username'])}</b></td></tr>
      <tr><td>Дата и время (UTC)</td><td>{esc(report['scan']['finished_at'])}</td></tr>
      <tr><td>Площадок проверено</td><td>{report['scan']['sites_total']}</td></tr>
      <tr><td>Длительность</td><td>{report['scan']['duration_sec']} с</td></tr>
      <tr><td>Инструмент</td><td>{esc(report['tool'])} v{esc(report['version'])}</td></tr>
    </table>
    <div class="badges">{badges}</div>
  </section>
  <section class="results">
    <h2>Результаты</h2>
    <table class="results-table">
      <thead><tr>
        <th>Площадка</th><th>Публичная ссылка</th><th>Статус</th>
        <th>HTTP</th><th>Время, с</th><th>Примечание</th>
      </tr></thead>
      <tbody>
        {''.join(rows)}
      </tbody>
    </table>
  </section>
</main>
<footer>
  {esc(report['disclaimer'])}<br>
  Сформировано: {esc(report['scan']['finished_at'])} · {esc(report['tool'])} v{esc(report['version'])}
</footer>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as file:
        file.write(doc)


# ---------------------------------------------------------------------------
# 6. Самоаудит номера телефона (легальный режим)
# ---------------------------------------------------------------------------
# Режим НЕ «пробивает» номер по чужим базам и не собирает данные о человеке.
# Он помогает владельцу номера увидеть собственный публичный след:
# нормализует номер, показывает справочные данные нумерации, формирует
# официальные ссылки мессенджеров и готовые поисковые запросы, которые
# пользователь открывает в браузере ВРУЧНУЮ.

PHONE_ATTESTATION = (
    "ПОДТВЕРЖДЕНИЕ: проверяемый номер принадлежит мне либо я получил "
    "письменное согласие владельца. Автоматизированный сбор персональных "
    "данных о третьих лицах не производится и не поддерживается."
)

# Справочная таблица соответствия префиксов стран (открытые данные планов нумерации).
COUNTRY_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("+375", "Беларусь"),
    ("+373", "Молдова"),
    ("+374", "Армения"),
    ("+380", "Украина"),
    ("+77", "Казахстан"),
    ("+7", "Россия / Казахстан"),
    ("+1", "США / Канада"),
    ("+33", "Франция"),
    ("+44", "Великобритания"),
    ("+49", "Германия"),
    ("+90", "Турция"),
    ("+995", "Грузия"),
    ("+992", "Таджикистан"),
    ("+993", "Туркменистан"),
    ("+996", "Киргизия"),
    ("+998", "Узбекистан"),
    ("+86", "Китай"),
)

# Справочная таблица диапазонов DEF-кодов РФ (открытые данные планов нумерации).
# Из-за MNP (переносимости номеров) реальный оператор может отличаться.
RU_OPERATOR_BY_DEF: tuple[tuple[int, int, str], ...] = (
    (910, 919, "МТС"),
    (980, 989, "МТС"),
    (920, 929, "МегаФон"),
    (930, 939, "МегаФон"),
    (900, 909, "Билайн"),
    (960, 969, "Билайн"),
    (950, 959, "Tele2 / ЮТМобиль / другие"),
    (970, 979, "Tele2 / другие"),
    (990, 999, "Tele2 / другие"),
)


def normalize_phone(raw: str) -> str:
    """Нормализует номер к формату E.164 (+<код><номер>). Бросает ValueError."""
    cleaned = re.sub(r"[\s()\-.]", "", raw.strip())
    if re.fullmatch(r"8\d{10}", cleaned) and cleaned[1] in "79":
        # Российский формат 8 (9xx) ... -> +7...
        cleaned = "+7" + cleaned[1:]
    elif cleaned.startswith("8") and len(cleaned) == 11:
        cleaned = "+7" + cleaned[1:]
    elif cleaned.isdigit():
        cleaned = "+" + cleaned
    if not re.fullmatch(r"\+\d{8,15}", cleaned):
        raise ValueError(
            "номер не распознан: ожидается 8–15 цифр, допускается префикс + / 8"
        )
    return cleaned


def describe_number(e164: str) -> dict[str, str]:
    """Возвращает справочные сведения о номере (открытые планы нумерации)."""
    country = "неизвестно"
    for prefix, name in COUNTRY_BY_PREFIX:
        if e164.startswith(prefix):
            country = name
            break
    info = {"Страна/регион": country, "Формат E.164": e164}
    if e164.startswith("+77"):
        info["Формат РФ/КЗ"] = "международный формат Казахстана"
        return info
    if e164.startswith("+7") and len(e164) == 12 and e164[2] == "9":
        def_code = int(e164[2:5])
        info["Формат РФ"] = f"8 {e164[2:5]} {e164[5:8]}-{e164[8:10]}-{e164[10:12]}"
        for start, end, operator in RU_OPERATOR_BY_DEF:
            if start <= def_code <= end:
                info["Оператор (справочно)"] = f"{operator} — по диапазону DEF {def_code}"
                info["Важно"] = "из-за MNP номер мог быть перенесён к другому оператору"
                break
    return info


def phone_link_suggestions(e164: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Готовые официальные ссылки мессенджеров и поисковые запросы (для ручного открытия)."""
    digits = e164.lstrip("+")
    variants = [digits]
    if e164.startswith("+7") and len(e164) == 12:
        variants.append("8" + digits[1:])  # привычный российский формат

    messengers = [
        ("WhatsApp — официальная ссылка wa.me", f"https://wa.me/{digits}"),
        ("Viber — открыть чат по номеру", f"viber://chat?number=%2B{digits}"),
        ("Telegram — проверка вручную: приложение → Контакты → «Найти по контактам»",
         "https://telegram.org/faq"),
    ]
    queries: list[tuple[str, str]] = []
    for variant in variants:
        encoded = quote(f'"{variant}"')
        queries.extend([
            (f'Google: "{variant}"', f"https://www.google.com/search?q={encoded}"),
            (f'Яндекс: "{variant}"', f"https://yandex.ru/search/?text={encoded}"),
            (f'DuckDuckGo: "{variant}"', f"https://html.duckduckgo.com/html/?q={encoded}"),
        ])
    return messengers, queries


def run_phone_mode(console: Console, args: argparse.Namespace) -> int:
    """Легальный режим самоаудита номера телефона (только собственный номер / с согласием)."""
    try:
        e164 = normalize_phone(args.phone)
    except ValueError as exc:
        console.print(f"[red][ОШИБКА] {exc}[/red]")
        return 2

    print_banner(console)
    if print_legal_warning(console, args.accept) != 0:
        return 2

    # Подтверждение права проверять номер.
    console.print(Panel(PHONE_ATTESTATION, title="[yellow]⚠ ПОДТВЕРЖДЕНИЕ ЛИЧНОГО ПРИМЕНЕНИЯ[/yellow]",
                        border_style="yellow"))
    if args.confirm_own_number:
        console.print("[green]✓ Подтверждение принято (флаг --confirm-own-number).[/green]\n")
    else:
        if not sys.stdin.isatty():
            console.print("[red]Неинтерактивный запуск требует флага --confirm-own-number.[/red]")
            return 2
        try:
            answer = input("Номер принадлежит вам или есть письменное согласие владельца? (да/нет): ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() not in ("да", "д", "y", "yes", "+"):
            console.print("[yellow]Без подтверждения проверка не выполняется.[/yellow]")
            return 2

    info = describe_number(e164)
    meta_lines = "\n".join(f"[bold]{key}:[/bold] {value}" for key, value in info.items())
    console.print(Panel(meta_lines, title="[bold blue]НОРМАЛИЗАЦИЯ И СПРАВОЧНЫЕ ДАННЫЕ[/bold blue]",
                        border_style="blue"))
    console.print("[dim]Справочные данные носят информационный характер "
                  "(открытые планы нумерации); юридически значимые сведения "
                  "предоставляет только оператор связи по запросу правоохранительных органов.[/dim]\n")

    messengers, queries = phone_link_suggestions(e164)

    links_text = "\n".join(f"• [bold]{label}[/bold]\n  [link={url}]{url}[/link]" for label, url in messengers)
    console.print(Panel(links_text, title="[bold blue]ОФИЦИАЛЬНЫЕ ССЫЛКИ (ручная проверка)[/bold blue]",
                        border_style="blue"))
    console.print("[dim]Программа не автоматизирует проверку мессенджеров: их правила это "
                  "запрещают. Откройте ссылки вручную — интерфейс мессенджера сам покажет, "
                  "зарегистрирован ли номер.[/dim]\n")

    query_text = "\n".join(
        f"• [bold]{label}[/bold]\n  [link={url}]{url}[/link]" for label, url in queries
    )
    console.print(Panel(query_text, title="[bold blue]ПОИСКОВЫЕ ЗАПРОСЫ (откройте в браузере)[/bold blue]",
                        border_style="blue"))
    console.print("[dim]Это готовые поисковые запросы по публичным страницам. Просмотр — "
                  "за вами; автоматический сбор и агрегация найденных персональных данных "
                  "не выполняются.[/dim]\n")

    report = {
        "tool": TOOL_NAME,
        "version": __version__,
        "mode": "phone_self_audit",
        "target": {"phone_e164": e164, **info},
        "links": {
            "messengers": [{"label": label, "url": url} for label, url in messengers],
            "search_queries": [{"label": label, "url": url} for label, url in queries],
        },
        "attestation": PHONE_ATTESTATION,
        "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "disclaimer": (
            "Отчёт сформирован в режиме самоаудита номера телефона. Данные о третьих "
            "лицах не собирались. Использование регулируется ФЗ-152 «О персональных "
            "данных»; ответственность за законность использования несёт пользователь."
        ),
    }
    reports: list[str] = []
    if args.json:
        export_json(args.json, report)
        reports.append(args.json)
    if args.html:
        export_phone_html(args.html, report)
        reports.append(args.html)

    summary = f"Номер: [bold]{e164}[/bold] · Ссылок подготовлено: [bold]{len(messengers) + len(queries)}[/bold]"
    if reports:
        summary += f"\nОтчёты сохранены: [green]{', '.join(reports)}[/green]"
    else:
        summary += "\n[dim]Сохранить отчёт: запустите с флагом --json и/или --html[/dim]"
    console.print(Panel(summary, title="[bold blue]СВОДКА[/bold blue]", border_style="blue"))
    return 0


def export_phone_html(path: str, report: dict) -> None:
    """HTML-отчёт режима самоаудита номера (официальный стиль)."""
    esc = html.escape
    info_rows = "".join(
        f"<tr><td>{esc(key)}</td><td><b>{esc(value)}</b></td></tr>"
        for key, value in report["target"].items()
    )
    link_items = "".join(
        f"<li><a href='{esc(item['url'])}'>{esc(item['label'])}</a> "
        f"<span class='url'>{esc(item['url'])}</span></li>"
        for item in report["links"]["messengers"] + report["links"]["search_queries"]
    )
    doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(TOOL_NAME)} — самоаудит номера {esc(report['target']['phone_e164'])}</title>
<style>{_HTML_CSS} li {{ margin:8px 0; }}</style>
</head>
<body>
<header>
  <h1>{esc(TOOL_NAME)} · Самоаудит номера телефона</h1>
  <p>Проверка собственного публичного следа · без сбора данных о третьих лицах</p>
</header>
<main>
  <section class="meta">
    <h2>Параметры</h2>
    <table>{info_rows}</table>
  </section>
  <section class="results">
    <h2>Ссылки для ручной проверки</h2>
    <ol>{link_items}</ol>
    <p style="color:#57606a;font-size:13px">Ссылки открываются вручную. Автоматизация
    проверки мессенджеров и агрегация персональных данных не выполняются.</p>
  </section>
</main>
<footer>
  {esc(report['disclaimer'])}<br>
  {esc(report['attestation'])}<br>
  Сформировано: {esc(report['finished_at'])} · {esc(report['tool'])} v{esc(report['version'])}
</footer>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as file:
        file.write(doc)


# ---------------------------------------------------------------------------
# 7. Точка входа и разбор аргументов командной строки
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osint_audit.py",
        description=(
            f"{TOOL_NAME} v{__version__} — легальный аудит публичного цифрового следа "
            "по никнейму (только открытые страницы, без обхода авторизации и защиты)."
        ),
        epilog=(
            "Примеры:\n"
            "  python osint_audit.py johndoe --accept --json --html\n"
            "  python osint_audit.py @johndoe --sites github,telegram --delay 1.0\n"
            "  python osint_audit.py --phone +79001234567 --accept --confirm-own-number\n"
            "  python osint_audit.py --list-sites\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("username", nargs="?",
                       help="никнейм для проверки (префикс @ необязателен)")
    parser.add_argument("--phone", metavar="NUMBER",
                       help="режим самоаудита номера телефона (только свой номер "
                            "или с письменным согласием владельца): нормализация, "
                            "справочные данные нумерации, официальные ссылки и "
                            "поисковые запросы для ручной проверки")
    parser.add_argument("--confirm-own-number", action="store_true",
                       help="подтвердить, что проверяемый номер принадлежит вам "
                            "или на него есть письменное согласие владельца")
    parser.add_argument("--timeout", type=float, default=12.0, metavar="SEC",
                       help="таймаут одного HTTP-запроса, сек (по умолчанию 12)")
    parser.add_argument("--delay", type=float, default=0.5, metavar="SEC",
                       help="минимальная пауза между запросами, сек (по умолчанию 0.5)")
    parser.add_argument("--concurrency", type=int, default=5, metavar="N",
                       help="число параллельных запросов (по умолчанию 5)")
    parser.add_argument("--sites", metavar="SPISOK",
                       help="проверить только указанные площадки через запятую "
                            "(например: github,telegram,vk)")
    parser.add_argument("--json", nargs="?", const="osint_report.json", default=None,
                       metavar="PATH", help="сохранить отчёт в JSON (по умолчанию osint_report.json)")
    parser.add_argument("--html", nargs="?", const="osint_report.html", default=None,
                       metavar="PATH", help="сохранить отчёт в HTML (по умолчанию osint_report.html)")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT, metavar="UA",
                       help="значение заголовка User-Agent")
    parser.add_argument("--accept", action="store_true",
                       help="подтвердить юридическое предупреждение (для неинтерактивного запуска)")
    parser.add_argument("--list-sites", action="store_true",
                       help="показать список поддерживаемых площадок и выйти")
    parser.add_argument("--no-color", action="store_true", help="отключить цветной вывод")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    return parser


def select_sites(filter_text: str | None) -> list[SiteSpec]:
    if not filter_text:
        return list(SITES)
    wanted = {name.strip().lower() for name in filter_text.split(",") if name.strip()}
    selected = [spec for spec in SITES if spec.name.lower() in wanted]
    unknown = wanted - {spec.name.lower() for spec in selected}
    if unknown:
        raise SystemExit(f"[ОШИБКА] Неизвестные площадки: {', '.join(sorted(unknown))}. "
                         f"Список поддерживаемых: --list-sites")
    return selected


def sanitize_username(raw: str) -> str:
    username = raw.strip().lstrip("@")
    if not username:
        raise SystemExit("[ОШИБКА] Пустой никнейм.")
    if len(username) > 64:
        raise SystemExit("[ОШИБКА] Слишком длинный никнейм (максимум 64 символа).")
    if re.search(r"[\s/\\?#]", username):
        raise SystemExit("[ОШИБКА] Никнейм содержит недопустимые символы.")
    return username


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_sites:
        print_sites_table(Console(no_color=args.no_color))
        return 0
    if args.phone and args.username:
        print("[ОШИБКА] Укажите либо никнейм, либо --phone, но не одновременно.", file=sys.stderr)
        return 2
    if args.phone:
        return run_phone_mode(Console(no_color=args.no_color), args)
    if not args.username:
        parser.print_help()
        return 2

    try:
        username = sanitize_username(args.username)
    except SystemExit as exc:
        print(exc, file=sys.stderr)
        return 2

    sites = select_sites(args.sites)
    console = Console(no_color=args.no_color)

    print_banner(console)
    if print_legal_warning(console, args.accept) != 0:
        return 2

    console.print(
        f"[bold]Цель:[/bold] {username} · [bold]Площадок:[/bold] {len(sites)} · "
        f"[bold]Лимит:[/bold] 1 запрос / {args.delay:g} с, до {args.concurrency} параллельно\n"
    )

    started = time.monotonic()
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        MofNCompleteColumn(),
        TimeRemainingColumn(),
        console=console,
    ) as progress:
        task_id = progress.add_task("Проверка публичных страниц", total=len(sites))
        results = asyncio.run(
            run_scan(sites, username, args.timeout, args.delay,
                     args.concurrency, args.user_agent, progress, task_id)
        )
    duration = time.monotonic() - started

    print_results_table(console, results)

    reports: list[str] = []
    report = build_report_dict(username, results, duration,
                               args.timeout, args.delay, args.concurrency)
    if args.json:
        export_json(args.json, report)
        reports.append(args.json)
    if args.html:
        export_html(args.html, report)
        reports.append(args.html)

    print_summary(console, results, username, duration, reports)

    has_errors = any(r.outcome == "error" for r in results)
    return 1 if has_errors else 0


if __name__ == "__main__":
    try:
        code = main()
        # Защита от «мигающего» окна при запуске двойным кликом:
        # если программа завершилась с ошибкой/справкой — ждём Enter.
        if code != 0 and sys.stdin.isatty():
            try:
                input("\nНажмите Enter для выхода...")
            except (EOFError, KeyboardInterrupt):
                pass
        sys.exit(code)
    except KeyboardInterrupt:
        print("\n[!] Работа прервана пользователем.")
        sys.exit(130)
