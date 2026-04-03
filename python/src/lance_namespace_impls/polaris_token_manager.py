"""
OAuth2 token manager for Polaris authentication with automatic token refresh.

This module provides a thread-safe token manager that handles OAuth2 client
credentials flow for Polaris Catalog authentication. It automatically refreshes
tokens before they expire to ensure uninterrupted service.
"""

import logging
import threading
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlencode

import urllib3

logger = logging.getLogger(__name__)


class PolarisTokenException(Exception):
    """Exception raised when token management operations fail."""

    pass


@dataclass
class TokenData:
    """Internal data class to hold token information."""

    access_token: str
    token_type: str
    expires_in: Optional[int] = None
    obtained_at: float = 0.0

    def __post_init__(self):
        if self.obtained_at == 0.0:
            self.obtained_at = time.time()


class PolarisTokenManager:
    """
    Thread-safe OAuth2 token manager for Polaris authentication.

    This manager handles automatic token acquisition and refresh using the OAuth2
    client credentials flow. It maintains a valid access token and proactively
    refreshes it before expiration to ensure uninterrupted service.

    Key features:
    - Thread-safe token access and refresh using read-write lock pattern
    - Automatic token refresh with configurable buffer time before expiration
    - Exponential backoff on token fetch failures
    - Support for custom token scopes

    Usage example:
        token_manager = PolarisTokenManager(
            base_url="https://polaris.example.com",
            client_id="client-id",
            client_secret="client-secret",
            scope="PRINCIPAL_ROLE:ALL",
            connect_timeout=10000,
            read_timeout=30000,
        )

        token = token_manager.get_token()
    """

    TOKEN_ENDPOINT_PATH = "/api/catalog/v1/oauth/tokens"
    GRANT_TYPE = "client_credentials"
    DEFAULT_REFRESH_BUFFER_SECONDS = 60
    MIN_REFRESH_BUFFER_SECONDS = 10
    MAX_RETRY_ATTEMPTS = 3
    INITIAL_RETRY_DELAY_MS = 1000

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        scope: Optional[str] = None,
        connect_timeout: int = 10000,
        read_timeout: int = 30000,
        refresh_buffer_seconds: Optional[int] = None,
    ):
        """
        Initialize the token manager.

        Args:
            base_url: The Polaris server base URL (e.g., "https://polaris.example.com")
            client_id: The OAuth2 client ID
            client_secret: The OAuth2 client secret
            scope: The OAuth2 scope (default: "PRINCIPAL_ROLE:ALL")
            connect_timeout: Connection timeout in milliseconds
            read_timeout: Read timeout in milliseconds
            refresh_buffer_seconds: Seconds before expiration to trigger refresh
                                   (minimum 10s, default 60s)
        """
        self.base_url = base_url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.scope = scope if scope else "PRINCIPAL_ROLE:ALL"
        self.refresh_buffer_seconds = max(
            refresh_buffer_seconds or self.DEFAULT_REFRESH_BUFFER_SECONDS,
            self.MIN_REFRESH_BUFFER_SECONDS,
        )
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout

        # Thread-safe lock for token access
        self._lock = threading.RLock()
        self._current_token: Optional[TokenData] = None

        # HTTP client for token requests
        timeout = urllib3.Timeout(
            connect=connect_timeout / 1000, read=read_timeout / 1000
        )
        self._http = urllib3.PoolManager(timeout=timeout)

        logger.debug(
            "Initialized PolarisTokenManager for endpoint: %s", self.base_url
        )

    def get_token(self) -> str:
        """
        Get a valid access token, refreshing if necessary.

        This method is thread-safe and will automatically refresh the token if
        it's expired or about to expire (within the configured buffer time).

        Returns:
            A valid access token

        Raises:
            PolarisTokenException: If unable to obtain a valid token
        """
        # Fast path: check if current token is still valid
        with self._lock:
            if self._is_token_valid():
                return self._current_token.access_token

        # Need to refresh
        with self._lock:
            # Double-check after acquiring lock
            if self._is_token_valid():
                return self._current_token.access_token

            self._refresh_token()
            return self._current_token.access_token

    def _is_token_valid(self) -> bool:
        """
        Check if the current token is valid and not about to expire.

        Returns:
            True if the token is valid for at least refresh_buffer_seconds
        """
        if self._current_token is None:
            return False

        if not self._current_token.expires_in:
            # If no expiry, assume valid for 1 hour from obtained time
            expires_at = self._current_token.obtained_at + 3600
        else:
            expires_at = self._current_token.obtained_at + self._current_token.expires_in

        # Check if token is still valid with buffer time
        refresh_threshold = time.time() + self.refresh_buffer_seconds
        return refresh_threshold < expires_at

    def _refresh_token(self) -> None:
        """
        Refresh the access token using the OAuth2 client credentials flow.

        Raises:
            PolarisTokenException: If token refresh fails after all retries
        """
        attempt = 0
        last_exception: Optional[Exception] = None

        while attempt < self.MAX_RETRY_ATTEMPTS:
            try:
                token_data = self._fetch_token()
                self._current_token = token_data

                logger.debug(
                    "Successfully refreshed access token, expires in %s seconds",
                    token_data.expires_in or "unknown",
                )
                return

            except Exception as e:
                last_exception = e
                attempt += 1

                if attempt < self.MAX_RETRY_ATTEMPTS:
                    delay = self.INITIAL_RETRY_DELAY_MS * (2 ** (attempt - 1))
                    logger.warning(
                        "Token refresh failed (attempt %d/%d), retrying in %dms: %s",
                        attempt,
                        self.MAX_RETRY_ATTEMPTS,
                        delay,
                        str(e),
                    )
                    time.sleep(delay / 1000)

        raise PolarisTokenException(
            f"Failed to refresh token after {self.MAX_RETRY_ATTEMPTS} attempts"
        ) from last_exception

    def _fetch_token(self) -> TokenData:
        """
        Fetch a new token from the OAuth2 token endpoint.

        Returns:
            TokenData containing the new access token

        Raises:
            PolarisTokenException: If the token request fails
        """
        token_url = f"{self.base_url}{self.TOKEN_ENDPOINT_PATH}"

        request_body = urlencode(
            {
                "grant_type": self.GRANT_TYPE,
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": self.scope,
            }
        )

        try:
            response = self._http.request(
                "POST",
                token_url,
                body=request_body.encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            if response.status < 200 or response.status >= 300:
                raise PolarisTokenException(
                    f"Token request failed with status {response.status}: "
                    f"{response.data.decode('utf-8')}"
                )

            import json

            data = json.loads(response.data.decode("utf-8"))

            access_token = data.get("access_token")
            if not access_token:
                raise PolarisTokenException(
                    "Token response missing access_token field"
                )

            return TokenData(
                access_token=access_token,
                token_type=data.get("token_type", "Bearer"),
                expires_in=data.get("expires_in"),
            )

        except urllib3.exceptions.HTTPError as e:
            raise PolarisTokenException(f"HTTP error during token request: {e}") from e
        except json.JSONDecodeError as e:
            raise PolarisTokenException(f"Failed to parse token response: {e}") from e

    def close(self) -> None:
        """Close the HTTP connection pool."""
        self._http.clear()

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
        return False
