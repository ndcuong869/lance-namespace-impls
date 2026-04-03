"""
Tests for Polaris Catalog namespace implementation.
"""

import unittest
from unittest.mock import MagicMock, patch

from lance_namespace_impls.polaris import (
    PolarisNamespace,
    PolarisNamespaceConfig,
)
from lance_namespace_impls.rest_client import (
    RestClientException,
    NamespaceNotFoundException,
    NamespaceAlreadyExistsException,
    TableNotFoundException,
    TableAlreadyExistsException,
    InvalidInputException,
)
from lance_namespace_urllib3_client.models import (
    ListNamespacesRequest,
    CreateNamespaceRequest,
    DescribeNamespaceRequest,
    DropNamespaceRequest,
    ListTablesRequest,
    DeclareTableRequest,
    DescribeTableRequest,
    DeregisterTableRequest,
)


class TestPolarisNamespaceConfig(unittest.TestCase):
    """Test Polaris namespace configuration."""

    def test_config_initialization(self):
        """Test configuration initialization with required properties."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.root": "/data/lance",
            "polaris.auth_token": "test_token",
        }

        config = PolarisNamespaceConfig(properties)

        self.assertEqual(config.endpoint, "https://polaris.example.com")
        self.assertEqual(config.root, "/data/lance")
        self.assertEqual(config.auth_token, "test_token")

    def test_config_defaults(self):
        """Test configuration with default values."""
        properties = {"polaris.endpoint": "https://polaris.example.com"}

        config = PolarisNamespaceConfig(properties)

        self.assertEqual(config.root, "/tmp/lance")
        self.assertIsNone(config.auth_token)
        self.assertIsNone(config.realm)
        self.assertEqual(config.realm_header, "Polaris-Realm")
        self.assertEqual(config.connect_timeout, 10000)
        self.assertEqual(config.read_timeout, 30000)
        self.assertEqual(config.max_retries, 3)

    def test_config_with_realm(self):
        """Test configuration with realm."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.realm": "realm-external",
        }

        config = PolarisNamespaceConfig(properties)

        self.assertEqual(config.realm, "realm-external")
        self.assertEqual(config.realm_header, "Polaris-Realm")

    def test_config_with_custom_realm_header(self):
        """Test configuration with custom realm header."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.realm": "realm-mixed",
            "polaris.realm_header": "X-Custom-Realm",
        }

        config = PolarisNamespaceConfig(properties)

        self.assertEqual(config.realm, "realm-mixed")
        self.assertEqual(config.realm_header, "X-Custom-Realm")

    def test_config_missing_endpoint(self):
        """Test configuration fails without endpoint."""
        properties = {}

        with self.assertRaises(ValueError) as context:
            PolarisNamespaceConfig(properties)

        self.assertIn("polaris.endpoint", str(context.exception))

    def test_get_full_api_url(self):
        """Test API URL generation."""
        properties = {"polaris.endpoint": "https://polaris.example.com/"}
        config = PolarisNamespaceConfig(properties)

        self.assertEqual(
            config.get_full_api_url(), "https://polaris.example.com/api/catalog"
        )

    def test_config_with_client_credentials(self):
        """Test configuration with client credentials."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.client_id": "test-client-id",
            "polaris.client_secret": "test-client-secret",
        }

        config = PolarisNamespaceConfig(properties)

        self.assertEqual(config.client_id, "test-client-id")
        self.assertEqual(config.client_secret, "test-client-secret")
        self.assertEqual(config.scope, "PRINCIPAL_ROLE:ALL")  # default scope
        self.assertTrue(config.use_client_credentials())

    def test_config_with_client_credentials_and_custom_scope(self):
        """Test configuration with client credentials and custom scope."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.client_id": "test-client-id",
            "polaris.client_secret": "test-client-secret",
            "polaris.scope": "CUSTOM_SCOPE",
        }

        config = PolarisNamespaceConfig(properties)

        self.assertEqual(config.scope, "CUSTOM_SCOPE")

    def test_config_with_token_refresh_buffer(self):
        """Test configuration with custom token refresh buffer."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.client_id": "test-client-id",
            "polaris.client_secret": "test-client-secret",
            "polaris.token_refresh_buffer_seconds": "120",
        }

        config = PolarisNamespaceConfig(properties)

        self.assertEqual(config.token_refresh_buffer_seconds, 120)

    def test_config_token_refresh_buffer_minimum(self):
        """Test that token refresh buffer respects minimum value."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.client_id": "test-client-id",
            "polaris.client_secret": "test-client-secret",
            "polaris.token_refresh_buffer_seconds": "5",  # below minimum
        }

        config = PolarisNamespaceConfig(properties)

        # Should be clamped to minimum of 10 seconds
        self.assertGreaterEqual(config.token_refresh_buffer_seconds, 10)

    def test_config_client_credentials_missing_secret(self):
        """Test that config fails when client_id is provided without client_secret."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.client_id": "test-client-id",
        }

        with self.assertRaises(ValueError) as context:
            PolarisNamespaceConfig(properties)

        self.assertIn("client_id", str(context.exception))
        self.assertIn("client_secret", str(context.exception))

    def test_config_client_credentials_missing_id(self):
        """Test that config fails when client_secret is provided without client_id."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.client_secret": "test-client-secret",
        }

        with self.assertRaises(ValueError) as context:
            PolarisNamespaceConfig(properties)

        self.assertIn("client_id", str(context.exception))
        self.assertIn("client_secret", str(context.exception))

    def test_config_both_auth_methods_raises_error(self):
        """Test that config fails when both auth_token and client_credentials are provided."""
        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.auth_token": "test-token",
            "polaris.client_id": "test-client-id",
            "polaris.client_secret": "test-client-secret",
        }

        with self.assertRaises(ValueError) as context:
            PolarisNamespaceConfig(properties)

        self.assertIn("auth_token", str(context.exception))
        self.assertIn("client_id", str(context.exception))


class TestPolarisNamespace(unittest.TestCase):
    """Test Polaris namespace implementation."""

    def setUp(self):
        """Set up test fixtures."""
        self.properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.root": "/data/lance",
        }

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_namespace_id(self, mock_rest_client_class):
        """Test namespace ID generation."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        namespace = PolarisNamespace(**self.properties)
        ns_id = namespace.namespace_id()

        self.assertIn("PolarisNamespace", ns_id)
        self.assertIn("polaris.example.com", ns_id)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_namespace_with_realm_header(self, mock_rest_client_class):
        """Test namespace initialization with realm header."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.realm": "realm-external",
        }

        namespace = PolarisNamespace(**properties)

        # Verify RestClient was called with the realm header
        mock_rest_client_class.assert_called_once()
        call_kwargs = mock_rest_client_class.call_args.kwargs
        self.assertIn("Polaris-Realm", call_kwargs["headers"])
        self.assertEqual(call_kwargs["headers"]["Polaris-Realm"], "realm-external")

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_namespace_with_custom_realm_header(self, mock_rest_client_class):
        """Test namespace initialization with custom realm header."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        properties = {
            "polaris.endpoint": "https://polaris.example.com",
            "polaris.realm": "realm-mixed",
            "polaris.realm_header": "X-Custom-Realm",
        }

        namespace = PolarisNamespace(**properties)

        # Verify RestClient was called with the custom realm header
        mock_rest_client_class.assert_called_once()
        call_kwargs = mock_rest_client_class.call_args.kwargs
        self.assertIn("X-Custom-Realm", call_kwargs["headers"])
        self.assertEqual(call_kwargs["headers"]["X-Custom-Realm"], "realm-mixed")

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_list_namespaces_catalog_level(self, mock_rest_client_class):
        """Test listing namespaces at catalog level."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.return_value = {"namespaces": [["ns1"], ["ns2"], ["ns3"]]}

        namespace = PolarisNamespace(**self.properties)

        request = ListNamespacesRequest()
        request.id = ["test_catalog"]

        response = namespace.list_namespaces(request)

        self.assertEqual(
            sorted(response.namespaces),
            ["test_catalog.ns1", "test_catalog.ns2", "test_catalog.ns3"],
        )
        mock_client.get.assert_called_once_with("/v1/test_catalog/namespaces")

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_list_namespaces_nested(self, mock_rest_client_class):
        """Test listing nested namespaces."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.return_value = {
            "namespaces": [["parent", "child1"], ["parent", "child2"]]
        }

        namespace = PolarisNamespace(**self.properties)

        request = ListNamespacesRequest()
        request.id = ["test_catalog", "parent"]

        response = namespace.list_namespaces(request)

        self.assertEqual(
            sorted(response.namespaces),
            ["test_catalog.parent.child1", "test_catalog.parent.child2"],
        )
        mock_client.get.assert_called_once_with(
            "/v1/test_catalog/namespaces/parent/namespaces"
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_create_namespace(self, mock_rest_client_class):
        """Test creating a namespace."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.post.return_value = {"properties": {"key": "value"}}

        namespace = PolarisNamespace(**self.properties)

        request = CreateNamespaceRequest()
        request.id = ["test_catalog", "test_namespace"]
        request.properties = {"key": "value"}

        response = namespace.create_namespace(request)

        self.assertEqual(response.properties, {"key": "value"})
        mock_client.post.assert_called_once_with(
            "/v1/test_catalog/namespaces",
            {"namespace": ["test_namespace"], "properties": {"key": "value"}},
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_create_namespace_already_exists(self, mock_rest_client_class):
        """Test creating a namespace that already exists."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.post.side_effect = RestClientException(
            status_code=409, response_body="Conflict"
        )

        namespace = PolarisNamespace(**self.properties)

        request = CreateNamespaceRequest()
        request.id = ["test_catalog", "existing_namespace"]

        with self.assertRaises(NamespaceAlreadyExistsException):
            namespace.create_namespace(request)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_describe_namespace(self, mock_rest_client_class):
        """Test describing a namespace."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.return_value = {"properties": {"key": "value"}}

        namespace = PolarisNamespace(**self.properties)

        request = DescribeNamespaceRequest()
        request.id = ["test_catalog", "test_namespace"]

        response = namespace.describe_namespace(request)

        self.assertEqual(response.properties, {"key": "value"})
        mock_client.get.assert_called_once_with(
            "/v1/test_catalog/namespaces/test_namespace"
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_describe_namespace_not_found(self, mock_rest_client_class):
        """Test describing a namespace that doesn't exist."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.side_effect = RestClientException(
            status_code=404, response_body="Not found"
        )

        namespace = PolarisNamespace(**self.properties)

        request = DescribeNamespaceRequest()
        request.id = ["test_catalog", "nonexistent"]

        with self.assertRaises(NamespaceNotFoundException):
            namespace.describe_namespace(request)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_drop_namespace(self, mock_rest_client_class):
        """Test dropping a namespace."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        namespace = PolarisNamespace(**self.properties)

        request = DropNamespaceRequest()
        request.id = ["test_catalog", "test_namespace"]

        response = namespace.drop_namespace(request)

        self.assertIsNotNone(response)
        mock_client.delete.assert_called_once_with(
            "/v1/test_catalog/namespaces/test_namespace"
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_drop_namespace_not_found(self, mock_rest_client_class):
        """Test dropping a namespace that doesn't exist returns success."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.delete.side_effect = RestClientException(
            status_code=404, response_body="Not found"
        )

        namespace = PolarisNamespace(**self.properties)

        request = DropNamespaceRequest()
        request.id = ["test_catalog", "nonexistent"]

        response = namespace.drop_namespace(request)

        self.assertIsNotNone(response)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_list_tables(self, mock_rest_client_class):
        """Test listing tables in a namespace."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.return_value = {
            "identifiers": [
                {"name": "table1"},
                {"name": "table2"},
                {"name": "table3"},
            ]
        }

        namespace = PolarisNamespace(**self.properties)

        request = ListTablesRequest()
        request.id = ["test_catalog", "test_namespace"]

        response = namespace.list_tables(request)

        self.assertEqual(sorted(response.tables), ["table1", "table2", "table3"])
        mock_client.get.assert_called_once_with(
            "/polaris/v1/test_catalog/namespaces/test_namespace/generic-tables"
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_declare_table(self, mock_rest_client_class):
        """Test declaring a table."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.post.return_value = {}

        namespace = PolarisNamespace(**self.properties)

        request = DeclareTableRequest()
        request.id = ["test_catalog", "test_namespace", "test_table"]
        request.location = None

        response = namespace.declare_table(request)

        self.assertEqual(
            response.location, "/data/lance/test_catalog/test_namespace/test_table"
        )
        mock_client.post.assert_called_once()

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_declare_table_with_location(self, mock_rest_client_class):
        """Test declaring a table with custom location."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.post.return_value = {}

        namespace = PolarisNamespace(**self.properties)

        request = DeclareTableRequest()
        request.id = ["test_catalog", "test_namespace", "test_table"]
        request.location = "/custom/path/test_table"

        response = namespace.declare_table(request)

        self.assertEqual(response.location, "/custom/path/test_table")
        mock_client.post.assert_called_once_with(
            "/polaris/v1/test_catalog/namespaces/test_namespace/generic-tables",
            {
                "name": "test_table",
                "format": "lance",
                "base-location": "/custom/path/test_table",
                "properties": {"table_type": "lance"},
            },
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_declare_table_already_exists(self, mock_rest_client_class):
        """Test declaring a table that already exists."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.post.side_effect = RestClientException(
            status_code=409, response_body="Conflict"
        )

        namespace = PolarisNamespace(**self.properties)

        request = DeclareTableRequest()
        request.id = ["test_catalog", "test_namespace", "existing_table"]

        with self.assertRaises(TableAlreadyExistsException):
            namespace.declare_table(request)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_describe_table(self, mock_rest_client_class):
        """Test describing a table."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.return_value = {
            "table": {
                "format": "lance",
                "base-location": "/data/lance/ns/table",
                "properties": {"key": "value"},
            }
        }

        namespace = PolarisNamespace(**self.properties)

        request = DescribeTableRequest()
        request.id = ["test_catalog", "test_namespace", "test_table"]

        response = namespace.describe_table(request)

        self.assertEqual(response.location, "/data/lance/ns/table")
        self.assertEqual(response.storage_options, {"key": "value"})
        mock_client.get.assert_called_once_with(
            "/polaris/v1/test_catalog/namespaces/test_namespace/generic-tables/test_table"
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_describe_table_not_lance(self, mock_rest_client_class):
        """Test describing a table that is not a Lance table."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.return_value = {
            "table": {
                "format": "iceberg",
                "base-location": "/data/iceberg/ns/table",
                "properties": {},
            }
        }

        namespace = PolarisNamespace(**self.properties)

        request = DescribeTableRequest()
        request.id = ["test_catalog", "test_namespace", "test_table"]

        with self.assertRaises(InvalidInputException):
            namespace.describe_table(request)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_describe_table_not_found(self, mock_rest_client_class):
        """Test describing a table that doesn't exist."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.side_effect = RestClientException(
            status_code=404, response_body="Not found"
        )

        namespace = PolarisNamespace(**self.properties)

        request = DescribeTableRequest()
        request.id = ["test_catalog", "test_namespace", "nonexistent"]

        with self.assertRaises(TableNotFoundException):
            namespace.describe_table(request)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_deregister_table(self, mock_rest_client_class):
        """Test deregistering a table."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.return_value = {
            "table": {"base-location": "/data/lance/ns/table"}
        }

        namespace = PolarisNamespace(**self.properties)

        request = DeregisterTableRequest()
        request.id = ["test_catalog", "test_namespace", "test_table"]

        response = namespace.deregister_table(request)

        self.assertEqual(response.location, "/data/lance/ns/table")
        mock_client.get.assert_called_once_with(
            "/polaris/v1/test_catalog/namespaces/test_namespace/generic-tables/test_table"
        )
        mock_client.delete.assert_called_once_with(
            "/polaris/v1/test_catalog/namespaces/test_namespace/generic-tables/test_table"
        )

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_deregister_table_not_found(self, mock_rest_client_class):
        """Test deregistering a table that doesn't exist."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        mock_client.get.side_effect = RestClientException(
            status_code=404, response_body="Not found"
        )

        namespace = PolarisNamespace(**self.properties)

        request = DeregisterTableRequest()
        request.id = ["test_catalog", "test_namespace", "nonexistent"]

        with self.assertRaises(TableNotFoundException):
            namespace.deregister_table(request)

    @patch("lance_namespace_impls.polaris.RestClient")
    def test_close(self, mock_rest_client_class):
        """Test closing the namespace."""
        mock_client = MagicMock()
        mock_rest_client_class.return_value = mock_client

        namespace = PolarisNamespace(**self.properties)
        namespace.close()

        mock_client.close.assert_called_once()

    def test_invalid_table_id(self):
        """Test that table operations fail with invalid identifiers."""
        namespace = PolarisNamespace(**self.properties)

        request = DeclareTableRequest()
        request.id = ["catalog", "only_namespace"]  # Missing table name

        with self.assertRaises(InvalidInputException):
            namespace.declare_table(request)

    def test_invalid_namespace_id(self):
        """Test that namespace operations fail with invalid identifiers."""
        namespace = PolarisNamespace(**self.properties)

        request = CreateNamespaceRequest()
        request.id = ["only_catalog"]  # Missing namespace level

        with self.assertRaises(InvalidInputException):
            namespace.create_namespace(request)


if __name__ == "__main__":
    unittest.main()
