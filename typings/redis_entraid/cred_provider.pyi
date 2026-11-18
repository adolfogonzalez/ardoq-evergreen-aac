# redis-entraid ships no type information. This covers the one entry point the
# API uses (ardoq_sync.api.app) and the class it returns; the signatures match
# redis-entraid 1.2.
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple, Union

from redis.auth.token_manager import TokenManagerConfig
from redis.credentials import StreamingCredentialProvider

class EntraIdCredentialsProvider(StreamingCredentialProvider):
    def get_credentials(self) -> Union[Tuple[str], Tuple[str, str]]: ...
    async def get_credentials_async(self) -> Union[Tuple[str], Tuple[str, str]]: ...
    def on_next(self, callback: Union[Callable[[Any], None], Awaitable[Any]]) -> None: ...
    def on_error(self, callback: Union[Callable[[Exception], None], Awaitable[Any]]) -> None: ...
    def is_streaming(self) -> bool: ...

def create_from_default_azure_credential(
    scopes: Tuple[str],
    tenant_id: Optional[str] = ...,
    authority: Optional[str] = ...,
    token_kwargs: Optional[Dict[str, Any]] = ...,
    app_kwargs: Optional[Dict[str, Any]] = ...,
    token_manager_config: Optional[TokenManagerConfig] = ...,
) -> EntraIdCredentialsProvider: ...
