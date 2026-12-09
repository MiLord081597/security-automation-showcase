import os
from dataclasses import dataclass, field
from pathlib import Path

import hvac


class GuardrailTripped(RuntimeError):
    """Raised when a safety kill switch or circuit breaker halts execution."""


@dataclass
class TradingGuardrails:
    kill_switch_path: Path = field(default_factory=lambda: Path.home() / "projects/baxter_trading/KILL_SWITCH")
    max_consecutive_errors: int = 3
    max_orders_per_run: int = 5
    live_enabled: bool = False
    consecutive_errors: int = 0
    orders_placed: int = 0

    @classmethod
    def from_env_and_args(cls, live_flag: bool = False) -> "TradingGuardrails":
        env_live = os.environ.get("BAXTER_LIVE_TRADING", "").strip().lower() in {"1", "true", "yes"}
        kill_file = Path(os.environ.get("BAXTER_KILL_SWITCH_FILE", str(Path.home() / "projects/baxter_trading/KILL_SWITCH")))
        max_err = int(os.environ.get("BAXTER_MAX_CONSECUTIVE_ERRORS", "3"))
        max_ord = int(os.environ.get("BAXTER_MAX_ORDERS_PER_RUN", "5"))
        return cls(
            kill_switch_path=kill_file,
            max_consecutive_errors=max_err,
            max_orders_per_run=max_ord,
            live_enabled=bool(live_flag or env_live),
        )

    def check_ready(self) -> None:
        if self.kill_switch_path.exists():
            reason = self.kill_switch_path.read_text(errors="replace").strip() or "KILL_SWITCH file present"
            raise GuardrailTripped(f"Trading halted: {reason}")
        if self.consecutive_errors >= self.max_consecutive_errors:
            raise GuardrailTripped(
                f"Trading halted: reached {self.consecutive_errors} consecutive errors."
            )

    def can_place_order(self) -> bool:
        self.check_ready()
        if not self.live_enabled:
            return False
        if self.orders_placed >= self.max_orders_per_run:
            raise GuardrailTripped(
                f"Trading halted: reached max_orders_per_run ({self.max_orders_per_run})."
            )
        return True

    def record_order_placed(self) -> None:
        self.orders_placed += 1
        self.consecutive_errors = 0

    def record_error(self) -> None:
        self.consecutive_errors += 1


def load_vault_portfolio_secrets(
    vault_url: str | None = None,
    token_path: str | None = None,
    mount_point: str = "secret",
    secret_path: str = "portfolio",
) -> dict:
    url = vault_url or os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200")
    token = os.environ.get("VAULT_TOKEN", "").strip()
    if not token:
        resolved_token_file = Path(token_path or os.path.expanduser("~/.vault-token"))
        if not resolved_token_file.exists():
            raise FileNotFoundError(f"Vault token file not found: {resolved_token_file}")
        token = resolved_token_file.read_text().strip()

    client = hvac.Client(url=url, token=token)
    if not client.is_authenticated():
        raise PermissionError(f"Failed to authenticate with HashiCorp Vault at {url}")

    resp = client.secrets.kv.v2.read_secret_version(mount_point=mount_point, path=secret_path)
    data = resp.get("data", {}).get("data")
    if not isinstance(data, dict) or not data:
        raise ValueError(f"No secret dictionary found at {mount_point}/data/{secret_path}")
    return data
