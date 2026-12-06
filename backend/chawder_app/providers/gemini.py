"""Google Gemini over plain REST. The key stays on the server."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..core import ProviderUnavailable

ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


class LanguageModel(ABC):
    @abstractmethod
    def generate(self, system: str, contents: list[dict[str, Any]]) -> str:
        """Return the model's reply text, or raise ProviderUnavailable."""


class GeminiModel(LanguageModel):
    def __init__(self, http: Any, api_key: str, model: str) -> None:
        self.http = http
        self.api_key = api_key
        self.model = model

    def generate(self, system: str, contents: list[dict[str, Any]]) -> str:
        body = {"systemInstruction": {"parts": [{"text": system}]}, "contents": contents,
                "generationConfig": {"temperature": 0.3, "maxOutputTokens": 600}}
        data = self.http.post_json(ENDPOINT.format(model=self.model), json=body,
                                   headers={"x-goog-api-key": self.api_key})
        try:
            parts = data["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts).strip()
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderUnavailable("gemini", "empty response") from exc
        if not text:
            raise ProviderUnavailable("gemini", "empty response")
        return text
