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

import org.lance.namespace.errors.InvalidInputException;

import java.util.Map;

/** Configuration for Polaris namespace implementation. */
public class PolarisNamespaceConfig {
  public static final String POLARIS_ENDPOINT = "endpoint";
  public static final String POLARIS_AUTH_TOKEN = "auth_token";
  public static final String POLARIS_CLIENT_ID = "client_id";
  public static final String POLARIS_CLIENT_SECRET = "client_secret";
  public static final String POLARIS_SCOPE = "scope";
  public static final String POLARIS_TOKEN_REFRESH_BUFFER_SECONDS = "token_refresh_buffer_seconds";
  public static final String POLARIS_CONNECT_TIMEOUT = "connect_timeout";
  public static final String POLARIS_READ_TIMEOUT = "read_timeout";
  public static final String POLARIS_MAX_RETRIES = "max_retries";
  public static final String POLARIS_REALM = "realm";
  public static final String POLARIS_REALM_HEADER = "realm_header";
  public static final String DEFAULT_REALM_HEADER = "Polaris-Realm";
  public static final String DEFAULT_SCOPE = "PRINCIPAL_ROLE:ALL";
  public static final long DEFAULT_TOKEN_REFRESH_BUFFER_SECONDS = 60;

  private static final int DEFAULT_CONNECT_TIMEOUT = 10000; // 10 seconds
  private static final int DEFAULT_READ_TIMEOUT = 30000; // 30 seconds
  private static final int DEFAULT_MAX_RETRIES = 3;
  private static final long MIN_TOKEN_REFRESH_BUFFER_SECONDS = 10;

  private final String endpoint;
  private final String authToken;
  private final String clientId;
  private final String clientSecret;
  private final String scope;
  private final long tokenRefreshBufferSeconds;
  private final String realm;
  private final String realmHeader;
  private final int connectTimeout;
  private final int readTimeout;
  private final int maxRetries;

  public PolarisNamespaceConfig(Map<String, String> properties) {
    this.endpoint = getRequiredProperty(properties, POLARIS_ENDPOINT);
    this.authToken = properties.get(POLARIS_AUTH_TOKEN);
    this.clientId = properties.get(POLARIS_CLIENT_ID);
    this.clientSecret = properties.get(POLARIS_CLIENT_SECRET);
    this.scope = properties.getOrDefault(POLARIS_SCOPE, DEFAULT_SCOPE);
    this.tokenRefreshBufferSeconds =
        Math.max(
            Long.parseLong(
                properties.getOrDefault(
                    POLARIS_TOKEN_REFRESH_BUFFER_SECONDS,
                    String.valueOf(DEFAULT_TOKEN_REFRESH_BUFFER_SECONDS))),
            MIN_TOKEN_REFRESH_BUFFER_SECONDS);
    this.realm = properties.get(POLARIS_REALM);
    this.realmHeader = properties.getOrDefault(POLARIS_REALM_HEADER, DEFAULT_REALM_HEADER);
    this.connectTimeout =
        Integer.parseInt(
            properties.getOrDefault(
                POLARIS_CONNECT_TIMEOUT, String.valueOf(DEFAULT_CONNECT_TIMEOUT)));
    this.readTimeout =
        Integer.parseInt(
            properties.getOrDefault(POLARIS_READ_TIMEOUT, String.valueOf(DEFAULT_READ_TIMEOUT)));
    this.maxRetries =
        Integer.parseInt(
            properties.getOrDefault(POLARIS_MAX_RETRIES, String.valueOf(DEFAULT_MAX_RETRIES)));

    validateConfig();
  }

  private String getRequiredProperty(Map<String, String> properties, String key) {
    String value = properties.get(key);
    if (value == null || value.trim().isEmpty()) {
      throw new InvalidInputException(
          String.format("Required configuration property '%s' is not set", key));
    }
    return value.trim();
  }

  private void validateConfig() {
    if (!endpoint.startsWith("http://") && !endpoint.startsWith("https://")) {
      throw new InvalidInputException(
          "Polaris endpoint must start with http:// or https://: " + endpoint);
    }

    if (connectTimeout <= 0) {
      throw new InvalidInputException("Connect timeout must be positive: " + connectTimeout);
    }

    if (readTimeout <= 0) {
      throw new InvalidInputException("Read timeout must be positive: " + readTimeout);
    }

    if (maxRetries < 0) {
      throw new InvalidInputException("Max retries cannot be negative: " + maxRetries);
    }

    // Validate that either auth_token or both client_id and client_secret are provided
    boolean hasAuthToken = authToken != null && !authToken.trim().isEmpty();
    boolean hasClientCredentials =
        clientId != null
            && !clientId.trim().isEmpty()
            && clientSecret != null
            && !clientSecret.trim().isEmpty();

    if (!hasAuthToken && !hasClientCredentials) {
      // Both missing is allowed - will use unauthenticated access
      // But if one of client_id/client_secret is provided, both must be
      if ((clientId != null && !clientId.trim().isEmpty())
          || (clientSecret != null && !clientSecret.trim().isEmpty())) {
        throw new InvalidInputException(
            "Both "
                + POLARIS_CLIENT_ID
                + " and "
                + POLARIS_CLIENT_SECRET
                + " must be provided for client credentials authentication");
      }
    }

    if (hasAuthToken && hasClientCredentials) {
      throw new InvalidInputException(
          "Cannot specify both "
              + POLARIS_AUTH_TOKEN
              + " and "
              + POLARIS_CLIENT_ID
              + "/"
              + POLARIS_CLIENT_SECRET
              + ". Please use only one authentication method.");
    }
  }

  public String getEndpoint() {
    return endpoint;
  }

  public String getAuthToken() {
    return authToken;
  }

  public String getClientId() {
    return clientId;
  }

  public String getClientSecret() {
    return clientSecret;
  }

  public String getScope() {
    return scope;
  }

  public long getTokenRefreshBufferSeconds() {
    return tokenRefreshBufferSeconds;
  }

  public boolean useClientCredentials() {
    return clientId != null && !clientId.trim().isEmpty();
  }

  public String getRealm() {
    return realm;
  }

  public String getRealmHeader() {
    return realmHeader;
  }

  public int getConnectTimeout() {
    return connectTimeout;
  }

  public int getReadTimeout() {
    return readTimeout;
  }

  public int getMaxRetries() {
    return maxRetries;
  }

  /** Get the full API URL for Polaris catalog operations. Format: {endpoint}/api/catalog */
  public String getFullApiUrl() {
    String baseUrl =
        endpoint.endsWith("/") ? endpoint.substring(0, endpoint.length() - 1) : endpoint;
    return baseUrl + "/api/catalog";
  }
}
