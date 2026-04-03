/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.lance.namespace.polaris;

import org.lance.namespace.errors.LanceNamespaceException;
import org.lance.namespace.model.CreateNamespaceRequest;
import org.lance.namespace.model.CreateNamespaceResponse;
import org.lance.namespace.model.DeclareTableRequest;
import org.lance.namespace.model.DeclareTableResponse;
import org.lance.namespace.model.DeregisterTableRequest;
import org.lance.namespace.model.DeregisterTableResponse;
import org.lance.namespace.model.DescribeNamespaceRequest;
import org.lance.namespace.model.DescribeNamespaceResponse;
import org.lance.namespace.model.DescribeTableRequest;
import org.lance.namespace.model.DescribeTableResponse;
import org.lance.namespace.model.DropNamespaceRequest;
import org.lance.namespace.model.DropNamespaceResponse;
import org.lance.namespace.model.ListNamespacesRequest;
import org.lance.namespace.model.ListNamespacesResponse;
import org.lance.namespace.model.ListTablesRequest;
import org.lance.namespace.model.ListTablesResponse;
import org.lance.namespace.model.NamespaceExistsRequest;
import org.lance.namespace.rest.RestClient;

import org.apache.arrow.memory.BufferAllocator;
import org.apache.arrow.memory.RootAllocator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
public class TestPolarisNamespace {

  @Mock private RestClient restClient;

  private PolarisNamespace namespace;
  private BufferAllocator allocator;
  private Map<String, String> config;

  @BeforeEach
  public void setUp() throws Exception {
    allocator = new RootAllocator();
    namespace = new PolarisNamespace();

    config = new HashMap<>();
    config.put("endpoint", "http://localhost:8182");
    config.put("auth_token", "test-token");

    // Initialize namespace with config
    namespace.initialize(config, allocator);

    // Replace the RestClient with mock using reflection
    Field restClientField = PolarisNamespace.class.getDeclaredField("restClient");
    restClientField.setAccessible(true);
    restClientField.set(namespace, restClient);
  }

  @AfterEach
  public void tearDown() {
    if (allocator != null) {
      allocator.close();
    }
  }

  @Test
  public void testInitialize() {
    // Test successful initialization
    PolarisNamespace ns = new PolarisNamespace();
    ns.initialize(config, allocator);
    // Should not throw
  }

  @Test
  public void testInitializeMissingEndpoint() {
    Map<String, String> badConfig = new HashMap<>();
    badConfig.put("polaris.catalog", "test_catalog");

    PolarisNamespace ns = new PolarisNamespace();
    assertThatThrownBy(() -> ns.initialize(badConfig, allocator))
        .isInstanceOf(LanceNamespaceException.class)
        .hasMessageContaining("Required configuration property 'endpoint' is not set");
  }

  @Test
  public void testInitializeWithRealm() {
    // Test initialization with realm configuration
    Map<String, String> realmConfig = new HashMap<>();
    realmConfig.put("endpoint", "http://localhost:8182");
    realmConfig.put("auth_token", "test-token");
    realmConfig.put("realm", "realm-external");

    PolarisNamespace ns = new PolarisNamespace();
    ns.initialize(realmConfig, allocator);

    // Verify config was set correctly via reflection
    try {
      Field configField = PolarisNamespace.class.getDeclaredField("config");
      configField.setAccessible(true);
      PolarisNamespaceConfig config = (PolarisNamespaceConfig) configField.get(ns);
      assertThat(config.getRealm()).isEqualTo("realm-external");
      assertThat(config.getRealmHeader()).isEqualTo("Polaris-Realm");
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  @Test
  public void testInitializeWithCustomRealmHeader() {
    // Test initialization with custom realm header
    Map<String, String> realmConfig = new HashMap<>();
    realmConfig.put("endpoint", "http://localhost:8182");
    realmConfig.put("auth_token", "test-token");
    realmConfig.put("realm", "realm-mixed");
    realmConfig.put("realm_header", "X-Custom-Realm");

    PolarisNamespace ns = new PolarisNamespace();
    ns.initialize(realmConfig, allocator);

    // Verify config was set correctly via reflection
    try {
      Field configField = PolarisNamespace.class.getDeclaredField("config");
      configField.setAccessible(true);
      PolarisNamespaceConfig config = (PolarisNamespaceConfig) configField.get(ns);
      assertThat(config.getRealm()).isEqualTo("realm-mixed");
      assertThat(config.getRealmHeader()).isEqualTo("X-Custom-Realm");
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  @Test
  public void testInitializeWithClientCredentials() {
    // Test initialization with client credentials
    Map<String, String> clientCredsConfig = new HashMap<>();
    clientCredsConfig.put("endpoint", "http://localhost:8182");
    clientCredsConfig.put("client_id", "test-client-id");
    clientCredsConfig.put("client_secret", "test-client-secret");

    PolarisNamespace ns = new PolarisNamespace();
    // Should not throw - will fail on token fetch but that's expected without server
    assertThatThrownBy(() -> ns.initialize(clientCredsConfig, allocator))
        .isInstanceOf(Exception.class);
  }

  @Test
  public void testInitializeWithClientCredentialsAndCustomScope() {
    // Test initialization with client credentials and custom scope
    Map<String, String> clientCredsConfig = new HashMap<>();
    clientCredsConfig.put("endpoint", "http://localhost:8182");
    clientCredsConfig.put("client_id", "test-client-id");
    clientCredsConfig.put("client_secret", "test-client-secret");
    clientCredsConfig.put("scope", "CUSTOM_SCOPE");

    // Verify config is valid (will fail on token fetch without server)
    PolarisNamespaceConfig config = new PolarisNamespaceConfig(clientCredsConfig);
    assertThat(config.getClientId()).isEqualTo("test-client-id");
    assertThat(config.getClientSecret()).isEqualTo("test-client-secret");
    assertThat(config.getScope()).isEqualTo("CUSTOM_SCOPE");
    assertThat(config.useClientCredentials()).isTrue();
  }

  @Test
  public void testInitializeWithClientCredentialsMissingSecret() {
    Map<String, String> badConfig = new HashMap<>();
    badConfig.put("endpoint", "http://localhost:8182");
    badConfig.put("client_id", "test-client-id");
    // Missing client_secret

    assertThatThrownBy(() -> new PolarisNamespaceConfig(badConfig))
        .isInstanceOf(LanceNamespaceException.class)
        .hasMessageContaining("client_id")
        .hasMessageContaining("client_secret");
  }

  @Test
  public void testInitializeWithClientCredentialsMissingId() {
    Map<String, String> badConfig = new HashMap<>();
    badConfig.put("endpoint", "http://localhost:8182");
    badConfig.put("client_secret", "test-client-secret");
    // Missing client_id

    assertThatThrownBy(() -> new PolarisNamespaceConfig(badConfig))
        .isInstanceOf(LanceNamespaceException.class)
        .hasMessageContaining("client_id")
        .hasMessageContaining("client_secret");
  }

  @Test
  public void testInitializeWithBothAuthMethods() {
    Map<String, String> badConfig = new HashMap<>();
    badConfig.put("endpoint", "http://localhost:8182");
    badConfig.put("auth_token", "test-token");
    badConfig.put("client_id", "test-client-id");
    badConfig.put("client_secret", "test-client-secret");

    assertThatThrownBy(() -> new PolarisNamespaceConfig(badConfig))
        .isInstanceOf(LanceNamespaceException.class)
        .hasMessageContaining("auth_token")
        .hasMessageContaining("client_id");
  }

  @Test
  public void testCreateNamespace() throws IOException {
    PolarisModels.NamespaceResponse mockResponse = new PolarisModels.NamespaceResponse();
    mockResponse.setNamespace(Arrays.asList("test_catalog", "schema1"));
    mockResponse.setProperties(Collections.singletonMap("key", "value"));

    when(restClient.post(
            eq("/v1/test_catalog/namespaces"),
            any(PolarisModels.CreateNamespaceRequest.class),
            eq(PolarisModels.NamespaceResponse.class)))
        .thenReturn(mockResponse);

    CreateNamespaceRequest request = new CreateNamespaceRequest();
    request.setId(Arrays.asList("test_catalog", "schema1"));
    request.setProperties(Collections.singletonMap("key", "value"));

    CreateNamespaceResponse response = namespace.createNamespace(request);

    // Response doesn't have getId() method, just verify properties
    assertThat(response.getProperties()).containsEntry("key", "value");
  }

  @Test
  public void testDescribeNamespace() throws IOException {
    PolarisModels.NamespaceResponse mockResponse = new PolarisModels.NamespaceResponse();
    mockResponse.setNamespace(Arrays.asList("test_catalog", "schema1"));
    mockResponse.setProperties(Collections.singletonMap("description", "test schema"));

    when(restClient.get(
            eq("/v1/test_catalog/namespaces/schema1"), eq(PolarisModels.NamespaceResponse.class)))
        .thenReturn(mockResponse);

    DescribeNamespaceRequest request = new DescribeNamespaceRequest();
    request.setId(Arrays.asList("test_catalog", "schema1"));

    DescribeNamespaceResponse response = namespace.describeNamespace(request);

    // Response doesn't have getId() method, just verify properties
    assertThat(response.getProperties()).containsEntry("description", "test schema");
  }

  @Test
  public void testListNamespaces() throws IOException {
    PolarisModels.ListNamespacesResponse mockResponse = new PolarisModels.ListNamespacesResponse();
    List<List<String>> namespaces =
        Arrays.asList(Arrays.asList("schema1"), Arrays.asList("schema2"));
    mockResponse.setNamespaces(namespaces);

    when(restClient.get(
            eq("/v1/test_catalog/namespaces"), eq(PolarisModels.ListNamespacesResponse.class)))
        .thenReturn(mockResponse);

    ListNamespacesRequest request = new ListNamespacesRequest();
    request.setId(Collections.singletonList("test_catalog"));

    ListNamespacesResponse response = namespace.listNamespaces(request);

    assertThat(response.getNamespaces()).hasSize(2);
    assertThat(response.getNamespaces()).contains("test_catalog.schema1", "test_catalog.schema2");
  }

  @Test
  public void testDropNamespace() throws IOException {
    DropNamespaceRequest request = new DropNamespaceRequest();
    request.setId(Arrays.asList("test_catalog", "schema1"));

    DropNamespaceResponse response = namespace.dropNamespace(request);

    verify(restClient).delete("/v1/test_catalog/namespaces/schema1");
    // Response doesn't have getId() method, just verify the delete was called
  }

  @Test
  public void testNamespaceExists() throws IOException {
    when(restClient.get(
            eq("/v1/test_catalog/namespaces/schema1"), eq(PolarisModels.NamespaceResponse.class)))
        .thenReturn(new PolarisModels.NamespaceResponse());

    NamespaceExistsRequest request = new NamespaceExistsRequest();
    request.setId(Arrays.asList("test_catalog", "schema1"));

    // namespaceExists returns void - it throws exception if not exists
    namespace.namespaceExists(request); // Should not throw
  }

  @Test
  public void testNamespaceNotExists() throws IOException {
    when(restClient.get(
            eq("/v1/test_catalog/namespaces/schema1"), eq(PolarisModels.NamespaceResponse.class)))
        .thenThrow(new org.lance.namespace.rest.RestClientException(404, "Not Found"));

    NamespaceExistsRequest request = new NamespaceExistsRequest();
    request.setId(Arrays.asList("test_catalog", "schema1"));

    // namespaceExists should throw when namespace doesn't exist
    assertThatThrownBy(() -> namespace.namespaceExists(request))
        .isInstanceOf(LanceNamespaceException.class);
  }

  @Test
  public void testDeclareTable() throws IOException {
    PolarisModels.GenericTable mockTable = new PolarisModels.GenericTable();
    mockTable.setName("test_table");
    mockTable.setFormat("lance");
    mockTable.setBaseLocation("s3://bucket/path/to/table");
    mockTable.setDoc("Test table"); // Should be returned in doc field
    Map<String, String> props = new HashMap<>();
    props.put("managed_by", "storage");
    mockTable.setProperties(props);

    PolarisModels.LoadGenericTableResponse mockResponse =
        new PolarisModels.LoadGenericTableResponse();
    mockResponse.setTable(mockTable);

    when(restClient.post(
            eq("/polaris/v1/test_catalog/namespaces/schema1/generic-tables"),
            any(PolarisModels.CreateGenericTableRequest.class),
            eq(PolarisModels.LoadGenericTableResponse.class)))
        .thenReturn(mockResponse);

    DeclareTableRequest request = new DeclareTableRequest();
    request.setId(Arrays.asList("test_catalog", "schema1", "test_table"));
    request.setLocation("s3://bucket/path/to/table");

    DeclareTableResponse response = namespace.declareTable(request);

    assertThat(response.getLocation()).isEqualTo("s3://bucket/path/to/table");
  }

  @Test
  public void testDescribeTable() throws IOException {
    PolarisModels.GenericTable mockTable = new PolarisModels.GenericTable();
    mockTable.setName("test_table");
    mockTable.setFormat("lance");
    mockTable.setBaseLocation("s3://bucket/path/to/table");
    mockTable.setDoc("Test table");
    Map<String, String> props = new HashMap<>();
    props.put("managed_by", "storage");
    mockTable.setProperties(props);

    PolarisModels.LoadGenericTableResponse mockResponse =
        new PolarisModels.LoadGenericTableResponse();
    mockResponse.setTable(mockTable);

    when(restClient.get(
            eq("/polaris/v1/test_catalog/namespaces/schema1/generic-tables/test_table"),
            eq(PolarisModels.LoadGenericTableResponse.class)))
        .thenReturn(mockResponse);

    DescribeTableRequest request = new DescribeTableRequest();
    request.setId(Arrays.asList("test_catalog", "schema1", "test_table"));

    DescribeTableResponse response = namespace.describeTable(request);

    assertThat(response.getLocation()).isEqualTo("s3://bucket/path/to/table");
  }

  @Test
  public void testDescribeTableNotLanceFormat() throws IOException {
    PolarisModels.GenericTable mockTable = new PolarisModels.GenericTable();
    mockTable.setName("test_table");
    mockTable.setFormat("iceberg"); // Not a Lance table
    mockTable.setBaseLocation("s3://bucket/path/to/table");

    PolarisModels.LoadGenericTableResponse mockResponse =
        new PolarisModels.LoadGenericTableResponse();
    mockResponse.setTable(mockTable);

    when(restClient.get(
            eq("/polaris/v1/test_catalog/namespaces/schema1/generic-tables/test_table"),
            eq(PolarisModels.LoadGenericTableResponse.class)))
        .thenReturn(mockResponse);

    DescribeTableRequest request = new DescribeTableRequest();
    request.setId(Arrays.asList("test_catalog", "schema1", "test_table"));

    assertThatThrownBy(() -> namespace.describeTable(request))
        .isInstanceOf(LanceNamespaceException.class)
        .hasMessageContaining("is not a Lance table");
  }

  @Test
  public void testListTables() throws IOException {
    PolarisModels.TableIdentifier id1 = new PolarisModels.TableIdentifier();
    id1.setNamespace(Collections.singletonList("schema1"));
    id1.setName("table1");

    PolarisModels.TableIdentifier id2 = new PolarisModels.TableIdentifier();
    id2.setNamespace(Collections.singletonList("schema1"));
    id2.setName("table2");

    PolarisModels.ListGenericTablesResponse mockResponse =
        new PolarisModels.ListGenericTablesResponse();
    mockResponse.setIdentifiers(Arrays.asList(id1, id2));

    when(restClient.get(
            eq("/polaris/v1/test_catalog/namespaces/schema1/generic-tables"),
            eq(PolarisModels.ListGenericTablesResponse.class)))
        .thenReturn(mockResponse);

    ListTablesRequest request = new ListTablesRequest();
    request.setId(Arrays.asList("test_catalog", "schema1"));

    ListTablesResponse response = namespace.listTables(request);

    assertThat(response.getTables()).hasSize(2);
    assertThat(response.getTables()).contains("table1", "table2");
  }

  @Test
  public void testDeregisterTable() throws IOException {
    PolarisModels.GenericTable mockTable = new PolarisModels.GenericTable();
    mockTable.setName("test_table");
    mockTable.setFormat("lance");
    mockTable.setBaseLocation("s3://bucket/path/to/table");

    PolarisModels.LoadGenericTableResponse mockResponse =
        new PolarisModels.LoadGenericTableResponse();
    mockResponse.setTable(mockTable);

    when(restClient.get(
            eq("/polaris/v1/test_catalog/namespaces/schema1/generic-tables/test_table"),
            eq(PolarisModels.LoadGenericTableResponse.class)))
        .thenReturn(mockResponse);

    DeregisterTableRequest request = new DeregisterTableRequest();
    request.setId(Arrays.asList("test_catalog", "schema1", "test_table"));

    DeregisterTableResponse response = namespace.deregisterTable(request);

    assertThat(response.getLocation()).isEqualTo("s3://bucket/path/to/table");
    verify(restClient)
        .delete("/polaris/v1/test_catalog/namespaces/schema1/generic-tables/test_table");
  }
}
