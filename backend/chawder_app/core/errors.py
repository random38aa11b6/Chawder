"""Exceptions shared across the package."""


class ProviderUnavailable(Exception):
    """An external service timed out, refused, or ran out of quota."""

    def __init__(self, provider: str, reason: str = "") -> None:
        super().__init__(f"{provider} unavailable{': ' + reason if reason else ''}")
        self.provider = provider


class InputError(ValueError):
    """The user's input cannot be scanned. ``message_key`` is translated by the front end."""

    def __init__(self, message_key: str, detail: str = "") -> None:
        super().__init__(detail or message_key)
        self.message_key = message_key
