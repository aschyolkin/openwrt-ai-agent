from __future__ import annotations

from typing import Any

import requests

from .errors import AgentError


class VictoriaMetricsClient:
    """Thin client for the instant-query endpoint of the home VictoriaMetrics
    (TrueNAS, 10.110.111.2:8428, see monitoring/README.md). Only instant queries
    are used — baselines are computed server-side with quantile_over_time/
    count_over_time subqueries instead of pulling raw samples over the WAN-to-WAN
    site-to-site tunnel."""

    def __init__(self, base_url: str, session: requests.Session, timeout: int = 10):
        self.base_url = base_url.rstrip("/")
        self.session = session
        self.timeout = timeout

    def instant_query(self, query: str) -> float | None:
        try:
            response = self.session.get(
                f"{self.base_url}/api/v1/query",
                params={"query": query},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise AgentError(
                "victoriametrics_unavailable",
                "VictoriaMetrics недоступна (проверь site-to-site WireGuard-тоннель до TrueNAS)",
                retryable=True,
            ) from exc
        if response.status_code >= 400:
            raise AgentError(
                "victoriametrics_api_error", f"VictoriaMetrics вернула HTTP {response.status_code}",
                {"status": response.status_code}, retryable=response.status_code >= 500,
            )
        try:
            payload: Any = response.json()
            result = payload["data"]["result"]
        except (ValueError, KeyError, TypeError) as exc:
            raise AgentError("victoriametrics_invalid_response", "VictoriaMetrics вернула неожиданный формат") from exc
        if not result:
            return None
        try:
            return float(result[0]["value"][1])
        except (KeyError, IndexError, TypeError, ValueError):
            return None
