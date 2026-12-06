import threading
import unittest
from types import SimpleNamespace
from typing import Any, Callable, List, Optional, Union, cast

from ardoq_sync.utils.azure_auth import (
    TOKEN_REFRESH_MARGIN_SECONDS,
    EntraTokenCache,
    TokenCredential,
)
from ardoq_sync.utils.exceptions import APIError

SCOPE = "api://service/.default"


class CountingCredential:
    """Issues token-1, token-2, ... and records how many were requested."""

    def __init__(
        self,
        lifetime: float = 3600.0,
        clock: Callable[..., Any] = lambda: 0.0,
        gate: Optional[threading.Event] = None,
    ):
        self.calls = 0
        self._lifetime = lifetime
        self._clock = clock
        self._gate = gate
        self._lock = threading.Lock()

    def get_token(self, *scopes: str):
        if self._gate is not None:
            self._gate.wait(timeout=5)
        with self._lock:
            self.calls += 1
            number = self.calls
        return SimpleNamespace(token=f"token-{number}", expires_on=self._clock() + self._lifetime)


class TestEntraTokenCache(unittest.TestCase):
    def setUp(self):
        self.now = 1_000.0

    def _cache(self, credential: Union[CountingCredential, SimpleNamespace]) -> EntraTokenCache:
        return EntraTokenCache(
            cast(TokenCredential, credential), SCOPE, "Test Service", clock=lambda: self.now
        )

    def test_a_fresh_token_is_reused(self):
        credential = CountingCredential(clock=lambda: self.now)
        cache = self._cache(credential)
        self.assertEqual(cache.bearer_token(), "token-1")
        self.assertEqual(cache.bearer_token(), "token-1")
        self.assertEqual(credential.calls, 1)

    def test_the_token_is_refreshed_inside_the_expiry_margin(self):
        credential = CountingCredential(clock=lambda: self.now)
        cache = self._cache(credential)
        cache.bearer_token()
        self.now += 3600 - TOKEN_REFRESH_MARGIN_SECONDS
        self.assertEqual(cache.bearer_token(), "token-2")

    def test_a_credential_failure_is_an_api_error_and_caches_nothing(self):
        credential = CountingCredential(clock=lambda: self.now)

        def unavailable(*scopes: str) -> SimpleNamespace:
            raise OSError("down")

        failing = SimpleNamespace(get_token=unavailable)
        cache = self._cache(failing)
        with (
            self.assertLogs("ardoq_sync.utils.azure_auth.EntraTokenCache", "ERROR"),
            self.assertRaisesRegex(APIError, "Test Service"),
        ):
            cache.bearer_token()
        cache._credential = credential
        self.assertEqual(cache.bearer_token(), "token-1")

    def test_concurrent_callers_share_one_refresh(self) -> None:
        # Without the lock every waiting thread would request its own token.
        gate = threading.Event()
        credential = CountingCredential(clock=lambda: self.now, gate=gate)
        cache = self._cache(credential)
        tokens: List[str] = []
        threads = [
            threading.Thread(target=lambda: tokens.append(cache.bearer_token())) for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        gate.set()
        for thread in threads:
            thread.join(timeout=5)
        self.assertEqual(tokens, ["token-1"] * 8)
        self.assertEqual(credential.calls, 1)


if __name__ == "__main__":
    unittest.main()
