from __future__ import annotations

import re
from dataclasses import dataclass

from .llm_client import LLMClient


MUTATING_WORDS = re.compile(
    r"\b(добавь|добавить|удали|удалить|открой|открыть|закрой|закрыть|"
    r"перезапусти|перезапустить|рестарт|reload|restart|включи|включить|"
    r"выключи|выключить|измени|изменить|переключи|переключить|заблокируй|"
    r"смени|сменить|поменяй|поменять|замени|заменить|настрой|настроить|"
    r"разблокируй|восстанови|откати|rollback|установи|обнови|создай|"
    r"add|delete|remove|open|close|enable|disable|change|switch|apply)\b",
    re.IGNORECASE,
)

COMPLEX_WORDS = re.compile(
    r"\b(почему|объясни|объяснить|разберись|разобраться|проанализируй|анализ|"
    r"сравни|сравнить|причина|причины|логика|спроектируй|исследуй|"
    r"why|explain|analyze|compare|design|investigate)\b",
    re.IGNORECASE,
)

DIAGNOSTIC_WORDS = re.compile(
    r"\b(почему|разберись|разобраться|проанализируй|анализ|причина|причины|"
    r"исследуй|why|analyze|investigate)\b",
    re.IGNORECASE,
)

READ_ONLY_HINTS = re.compile(
    r"(покажи|проверь|какая|какой|какие|что работает|статус|состояние|"
    r"нагрузк|температур|правил|файрвол|firewall|nft|соединени|conntrack|"
    r"маршрут|routing|нод|node|интерфейс|interface|dns|telegram|телеграм|"
    r"discord|youtube|chatgpt|claude|github|zapret|nfqws|adguard|sing-box|"
    r"netshift|процесс|памят|диск|порт|слушает|кто ты|помощ|привет|/start|"
    r"аудит|audit|менялось|что мы дела|нормальн|обычн|аномал|baseline)",
    re.IGNORECASE,
)

NETWORK_QUESTION = re.compile(
    r"^(?:како[йе]|какая|какие|что|как|где|через что|покажи|проверь|статус|состояние)\b",
    re.IGNORECASE,
)
NETWORK_TOPIC = re.compile(
    r"wg_apt2|wg_awg|wireguard|handshake|щ[её]кино|ai_section|urltest|через что|проверь dns",
    re.IGNORECASE,
)

# Flash получает только самостоятельные запросы на чтение с известным инструментом.
# Поиск отдельных слов здесь захватывал уточнения и запросы с несколькими задачами.
SIMPLE_REQUESTS = (
    (r"какая нода активна в (?:ai_section|main)", ("singbox_active_proxies", "netshift_config_show")),
    (r"(?:какой handshake у|что с|проверь|статус) (?:wg_awg2?|wg_apt2|туннелем до щ[её]кино|r3s)", ("tunnel_health",)),
    (r"(?:проверь dns|через что ид[её]т|проверь маршрут) [a-z0-9.-]+[.][a-z]+", ("dns_chain_health", "routing_explain")),

    (r"(?:/start|привет|здравствуй(?:те)?|кто ты)", ()),
    (
        r"(?:(?:покажи|проверь) )?(?:текущая )?(?:загрузку|загрузка|нагрузку|нагрузка) (?:cpu|процессора)"
        r"|(?:какая )?(?:температура|температуру) (?:cpu|процессора|роутера)"
        r"|(?:покажи )?(?:свободную память|сколько свободной памяти|сколько свободного места на диске|uptime)",
        ("sys_resource_usage",),
    ),
    (
        r"(?:покажи |проверь )?(?:статус|состояние) (?:сетевых )?интерфейсов",
        ("net_interfaces_status",),
    ),
    (
        r"(?:(?:покажи|проверь) )?статус adguard(?:home)?|(?:запущен ли|работает ли) adguard(?:home)?",
        ("agh_service_status",),
    ),
)


@dataclass(frozen=True)
class ModelRoute:
    client: LLMClient
    route: str
    reason: str
    tool_names: tuple[str, ...] | None = None


def read_only_tools_for(message: str, limit: int = 5) -> tuple[str, ...]:
    """Return a small topic-specific schema set for the inexpensive model."""
    text = str(message).casefold()
    tools: list[str] = []

    def add(*names: str) -> None:
        for name in names:
            if name not in tools:
                tools.append(name)

    if re.search(r"wg_apt2|wg_awg|wireguard|awg|handshake|туннел|тоннел|щ[её]кино|труб[аыу]|r3s", text):
        add("tunnel_health", "sys_inspect", "net_interfaces_status")
    if re.search(r"ai_section|main-out|urltest|selector", text):
        add("singbox_active_proxies", "netshift_config_show")
    if re.search(r"маршрут|через что|routing|telegram|телеграм|youtube|discord|chatgpt|claude|github", text):
        add("routing_explain", "netshift_service_health", "netshift_check_domain_routing")
    if re.search(r"температур|нагрузк|cpu|памят|memory|uptime|диск", text):
        add("sys_resource_usage")
    if re.search(r"нормальн|обычн|аномал|baseline|много ли|мало ли|это много|это мало", text):
        add("sys_baseline_compare")
    if re.search(r"файрвол|firewall|nft|маршрут|routing|route|policy|процесс|порт|слуша|conntrack|соединени", text):
        add("sys_inspect")
    if re.search(r"интерфейс|interface|rx|tx|сетев", text):
        add("net_interfaces_status", "net_device_stats", "sys_inspect")
    if re.search(r"dns|домен|резолв|adguard|agh", text):
        add("dns_chain_health", "agh_diagnose_domain", "agh_service_status", "agh_check_domain_blocked", "net_dns_check")
    if re.search(r"telegram|телеграм|discord|youtube|chatgpt|claude|github", text):
        add("netshift_service_health", "netshift_check_domain_routing", "net_dns_check", "singbox_connections")
    if re.search(r"netshift|sing.box|vpn|прокс|нод|node|стран[ауеы]", text):
        add("netshift_service_health", "netshift_config_show", "netshift_check_domain_routing", "singbox_active_proxies", "singbox_connections")
    if re.search(r"zapret|nfqws|dpi", text):
        add("zapret_service_status", "zapret_config_show", "zapret_dpi_check", "zapret_logs_tail")
    if re.search(r"лог|log", text):
        add("sys_logread")
    if re.search(r"backup|резервн", text):
        add("backup_list")
    if re.search(r"аудит|audit|что мен[яи]|истори[яи] измен|что дела(л|ли)|что мы дела", text):
        add("agent_audit_log")
    return tuple(tools[:limit])


def complex_read_only_tools_for(message: str) -> tuple[str, ...]:
    """Allow the complex model enough diagnostics without resending every mutating schema."""
    tools = read_only_tools_for(message, limit=8)
    if not DIAGNOSTIC_WORDS.search(message):
        return tools

    # Reserve the first slot for logs even when the topic already fills the limit.
    diagnostics = tuple(name for name in tools if name != "sys_logread")
    if not diagnostics:
        diagnostics = ("sys_inspect", "net_interfaces_status", "net_dns_check", "netshift_service_health")
    return ("sys_logread", *diagnostics[:7])


class ModelRouter:
    """Conservative router: unknown or potentially mutating requests use the complex model."""

    def __init__(self, simple_client: LLMClient, complex_client: LLMClient, max_simple_chars: int = 420):
        self.simple_client = simple_client
        self.complex_client = complex_client
        self.max_simple_chars = max_simple_chars

    def select(self, message: str) -> ModelRoute:
        normalized = " ".join(str(message).strip().split())
        if MUTATING_WORDS.search(normalized):
            return ModelRoute(self.complex_client, "complex", "mutation_marker")
        if COMPLEX_WORDS.search(normalized):
            return ModelRoute(
                self.complex_client, "complex_read_only", "analysis_marker",
                complex_read_only_tools_for(normalized),
            )
        if len(normalized) > self.max_simple_chars or "\n" in str(message):
            if READ_ONLY_HINTS.search(normalized):
                return ModelRoute(
                    self.complex_client, "complex_read_only", "long_read_only",
                    complex_read_only_tools_for(normalized),
                )
            return ModelRoute(self.complex_client, "complex", "long_or_multiline")
        simple_text = normalized.rstrip("?.!").rstrip()
        for pattern, tools in SIMPLE_REQUESTS:
            if re.fullmatch(pattern, simple_text, re.IGNORECASE):
                return ModelRoute(self.simple_client, "simple_read_only", "recognized_read_only", tools)
        # A network identifier alone says nothing about the requested operation.
        if NETWORK_QUESTION.match(simple_text) and NETWORK_TOPIC.search(simple_text):
            return ModelRoute(self.complex_client, "complex_read_only", "network_topic", complex_read_only_tools_for(normalized))
        return ModelRoute(self.complex_client, "complex", "conservative_default")
