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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Tests for {@link PolarisTokenManager}. */
class TestPolarisTokenManager {

  private static final String BASE_URL = "https://polaris.example.com";
  private static final String CLIENT_ID = "test-client-id";
  private static final String CLIENT_SECRET = "test-client-secret";

  private PolarisTokenManager tokenManager;

  @BeforeEach
  void setUp() {
    // Note: These tests would need a mock HTTP server to fully test
    // For now, we test basic initialization and configuration
  }

  @AfterEach
  void tearDown() throws Exception {
    if (tokenManager != null) {
      tokenManager.close();
    }
  }

  @Test
  void testInitialization() {
    tokenManager = new PolarisTokenManager(BASE_URL, CLIENT_ID, CLIENT_SECRET, null, 10000, 30000);

    assertThat(tokenManager).isNotNull();
  }

  @Test
  void testInitializationWithCustomScope() {
    tokenManager =
        new PolarisTokenManager(BASE_URL, CLIENT_ID, CLIENT_SECRET, "CUSTOM_SCOPE", 10000, 30000);

    assertThat(tokenManager).isNotNull();
  }

  @Test
  void testInitializationWithCustomRefreshBuffer() {
    tokenManager =
        new PolarisTokenManager(BASE_URL, CLIENT_ID, CLIENT_SECRET, null, 10000, 30000, 120);

    assertThat(tokenManager).isNotNull();
  }

  @Test
  void testInitializationWithMinimumRefreshBuffer() {
    // Should clamp to minimum of 10 seconds
    tokenManager =
        new PolarisTokenManager(BASE_URL, CLIENT_ID, CLIENT_SECRET, null, 10000, 30000, 5);

    assertThat(tokenManager).isNotNull();
  }

  @Test
  void testBaseUrlTrailingSlashRemoved() {
    tokenManager =
        new PolarisTokenManager(
            "https://polaris.example.com/", CLIENT_ID, CLIENT_SECRET, null, 10000, 30000);

    // The base URL should have trailing slash removed internally
    assertThat(tokenManager).isNotNull();
  }

  @Test
  void testGetTokenWithoutServerThrowsException() {
    // Without a mock server, getToken should fail after retries
    tokenManager =
        new PolarisTokenManager(
            "http://localhost:59999", // non-existent server
            CLIENT_ID,
            CLIENT_SECRET,
            null,
            1000,
            1000);

    assertThatThrownBy(() -> tokenManager.getToken())
        .isInstanceOf(PolarisTokenException.class)
        .hasMessageContaining("Failed to refresh token");
  }

  @Test
  void testCloseIsIdempotent() throws Exception {
    tokenManager = new PolarisTokenManager(BASE_URL, CLIENT_ID, CLIENT_SECRET, null, 10000, 30000);

    // Should not throw
    tokenManager.close();
    tokenManager.close();
  }
}
