"""Channel-agnostic adapter protocol for Phase 2 chat bridges.

Lark (or a custom self-built channel) implements this Protocol and calls into
MuseAccountService.send_message(...) without coupling channel concepts into core.
"""

from __future__ import annotations

from typing import Any, Protocol


class ChannelAdapter(Protocol):
    channel_type: str

    async def start(self) -> None:
        """Start background channel workers (e.g. WebSocket long-connections)."""
        ...

    async def stop(self) -> None:
        """Gracefully shut down channel connections."""
        ...

    async def handle_webhook(self, account_id: str, headers: dict[str, str], body: bytes) -> dict[str, Any]:
        """Handle inbound channel webhook request after verifying channel signature."""
        ...
