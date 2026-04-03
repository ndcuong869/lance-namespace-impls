"""
Tests for Polaris OAuth2 token manager.
"""

import json
import time
import unittest
from unittest.mock import MagicMock, patch

from lance_namespace_impls.polaris_token_manager import (
    PolarisTokenManager,
    PolarisTokenException,
    TokenData,
)


class TestTokenData(unittest.TestCase):
    """Test TokenData dataclass."""

    def test_token_data_creation(self):
        """Test creating TokenData."""
        token = TokenData(
            access_token="test-token",
            token_type="Bearer",
            expires_in=3600,
        )

        self.assertEqual(token.access_token, "test-token")
        self.assertEqual(token.token_type, "Bearer")
        self.assertEqual(token.expires_in, 3600)
        self.assertGreater(token.obtained_at, 0)

    def test_token_data_default_obtained_at(self):
        """Test that obtained_at defaults to current time."""
        before = time.time()
        token = TokenData(access_token="test", token_type="Bearer")
        after = time.time()

        self.assertGreaterEqual(token.obtained_at, before)
        self.assertLessEqual(token.obtained_at, after)


class TestPolarisTokenManager(unittest.TestCase):
    """Test PolarisTokenManager."""

    def setUp(self):
        """Set up test fixtures."""
        self.base_url = "https://polaris.example.com"
        self.client_id = "test-client-id"
        self.client_secret = "test-client-secret"

    def test_initialization(self):
        """Test token manager initialization."""
        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        self.assertEqual(manager.base_url, self.base_url)
        self.assertEqual(manager.client_id, self.client_id)
        self.assertEqual(manager.client_secret, self.client_secret)
        self.assertEqual(manager.scope, "PRINCIPAL_ROLE:ALL")  # default
        self.assertEqual(
            manager.refresh_buffer_seconds,
            PolarisTokenManager.DEFAULT_REFRESH_BUFFER_SECONDS,
        )

        manager.close()

    def test_initialization_with_custom_scope(self):
        """Test initialization with custom scope."""
        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
            scope="CUSTOM_SCOPE",
        )

        self.assertEqual(manager.scope, "CUSTOM_SCOPE")
        manager.close()

    def test_initialization_with_custom_refresh_buffer(self):
        """Test initialization with custom refresh buffer."""
        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
            refresh_buffer_seconds=120,
        )

        self.assertEqual(manager.refresh_buffer_seconds, 120)
        manager.close()

    def test_initialization_refresh_buffer_minimum(self):
        """Test that refresh buffer respects minimum value."""
        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
            refresh_buffer_seconds=5,  # below minimum
        )

        self.assertGreaterEqual(
            manager.refresh_buffer_seconds,
            PolarisTokenManager.MIN_REFRESH_BUFFER_SECONDS,
        )
        manager.close()

    def test_base_url_trailing_slash_removed(self):
        """Test that trailing slash is removed from base URL."""
        manager = PolarisTokenManager(
            base_url="https://polaris.example.com/",
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        self.assertEqual(manager.base_url, "https://polaris.example.com")
        manager.close()

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_get_token_success(self, mock_pool_manager_class):
        """Test successful token retrieval."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps(
            {
                "access_token": "test-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
            }
        ).encode("utf-8")
        mock_http.request.return_value = mock_response

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        token = manager.get_token()

        self.assertEqual(token, "test-access-token")
        mock_http.request.assert_called_once()

        # Verify the request was made to the correct endpoint
        call_args = mock_http.request.call_args
        self.assertEqual(call_args[0][0], "POST")
        self.assertIn("/api/catalog/v1/oauth/tokens", call_args[0][1])

        manager.close()

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_get_token_caches_valid_token(self, mock_pool_manager_class):
        """Test that valid tokens are cached and reused."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps(
            {
                "access_token": "test-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
            }
        ).encode("utf-8")
        mock_http.request.return_value = mock_response

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        # First call should fetch token
        token1 = manager.get_token()
        # Second call should use cached token
        token2 = manager.get_token()

        self.assertEqual(token1, token2)
        # Should only make one HTTP request
        mock_http.request.assert_called_once()

        manager.close()

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_get_token_refreshes_expired_token(self, mock_pool_manager_class):
        """Test that expired tokens are refreshed."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        mock_response = MagicMock()
        mock_response.status = 200
        # Token expires in 0 seconds (already expired)
        mock_response.data = json.dumps(
            {
                "access_token": "new-access-token",
                "token_type": "Bearer",
                "expires_in": 0,
            }
        ).encode("utf-8")
        mock_http.request.return_value = mock_response

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        # First call
        token1 = manager.get_token()
        # Wait a tiny bit to ensure token is expired
        time.sleep(0.1)
        # Second call should refresh token
        token2 = manager.get_token()

        # Should have made two requests
        self.assertEqual(mock_http.request.call_count, 2)

        manager.close()

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_get_token_http_error(self, mock_pool_manager_class):
        """Test handling of HTTP errors."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        mock_response = MagicMock()
        mock_response.status = 401
        mock_response.data = b"Unauthorized"
        mock_http.request.return_value = mock_response

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        with self.assertRaises(PolarisTokenException) as context:
            manager.get_token()

        self.assertIn("401", str(context.exception))
        manager.close()

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_get_token_missing_access_token(self, mock_pool_manager_class):
        """Test handling of response missing access_token."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps(
            {"token_type": "Bearer"}  # missing access_token
        ).encode("utf-8")
        mock_http.request.return_value = mock_response

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        with self.assertRaises(PolarisTokenException) as context:
            manager.get_token()

        self.assertIn("access_token", str(context.exception))
        manager.close()

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_get_token_retry_on_failure(self, mock_pool_manager_class):
        """Test retry logic on token fetch failure."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        # First two calls fail, third succeeds
        mock_http.request.side_effect = [
            Exception("Network error"),
            Exception("Network error"),
            MagicMock(
                status=200,
                data=json.dumps(
                    {
                        "access_token": "test-token",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }
                ).encode("utf-8"),
            ),
        ]

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        token = manager.get_token()

        self.assertEqual(token, "test-token")
        self.assertEqual(mock_http.request.call_count, 3)

        manager.close()

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_get_token_exhausts_retries(self, mock_pool_manager_class):
        """Test that exception is raised after exhausting retries."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        # All calls fail
        mock_http.request.side_effect = Exception("Persistent network error")

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )

        with self.assertRaises(PolarisTokenException) as context:
            manager.get_token()

        self.assertIn("Failed to refresh token", str(context.exception))
        # Should have retried MAX_RETRY_ATTEMPTS times
        self.assertEqual(
            mock_http.request.call_count,
            PolarisTokenManager.MAX_RETRY_ATTEMPTS,
        )

        manager.close()

    def test_context_manager(self):
        """Test that token manager works as context manager."""
        with PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
        ) as manager:
            self.assertIsNotNone(manager)

    @patch("lance_namespace_impls.polaris_token_manager.urllib3.PoolManager")
    def test_request_body_contains_required_params(self, mock_pool_manager_class):
        """Test that token request includes all required OAuth2 parameters."""
        mock_http = MagicMock()
        mock_pool_manager_class.return_value = mock_http

        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps(
            {
                "access_token": "test-token",
                "token_type": "Bearer",
                "expires_in": 3600,
            }
        ).encode("utf-8")
        mock_http.request.return_value = mock_response

        manager = PolarisTokenManager(
            base_url=self.base_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
            scope="CUSTOM_SCOPE",
        )

        manager.get_token()

        call_args = mock_http.request.call_args
        body = call_args[1]["body"].decode("utf-8")

        # Verify all OAuth2 parameters are present
        self.assertIn("grant_type=client_credentials", body)
        self.assertIn(f"client_id={self.client_id}", body)
        self.assertIn(f"client_secret={self.client_secret}", body)
        self.assertIn("scope=CUSTOM_SCOPE", body)

        manager.close()


if __name__ == "__main__":
    unittest.main()
