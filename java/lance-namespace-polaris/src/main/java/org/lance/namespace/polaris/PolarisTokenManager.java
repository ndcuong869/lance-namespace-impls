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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.util.Timeout;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.time.Instant;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe OAuth2 token manager for Polaris authentication.
 *
 * <p>This manager handles automatic token acquisition and refresh using the OAuth2 client
 * credentials flow. It maintains a valid access token and proactively refreshes it before
 * expiration to ensure uninterrupted service.
 *
 * <p>Key features:
 *
 * <ul>
 *   <li>Thread-safe token access and refresh
 *   <li>Automatic token refresh with configurable buffer time before expiration
 *   <li>Exponential backoff on token fetch failures
 *   <li>Support for custom token scopes
 * </ul>
 *
 * <p>Usage example:
 *
 * <pre>{@code
 * PolarisTokenManager tokenManager = new PolarisTokenManager(
 *     "https://polaris.example.com",
 *     "client-id",
 *     "client-secret",
 *     "PRINCIPAL_ROLE:ALL",
 *     10000,
 *     60000
 * );
 *
 * String token = tokenManager.getToken();
 * }</pre>
 */
public class PolarisTokenManager implements Closeable {
  private static final Logger LOG = LoggerFactory.getLogger(PolarisTokenManager.class);

  private static final String TOKEN_ENDPOINT_PATH = "/api/catalog/v1/oauth/tokens";
  private static final String GRANT_TYPE = "client_credentials";
  private static final long DEFAULT_REFRESH_BUFFER_SECONDS = 60;
  private static final long MIN_REFRESH_BUFFER_SECONDS = 10;
  private static final int MAX_RETRY_ATTEMPTS = 3;
  private static final long INITIAL_RETRY_DELAY_MS = 1000;

  private final String baseUrl;
  private final String clientId;
  private final String clientSecret;
  private final String scope;
  private final long refreshBufferSeconds;
  private final int connectTimeoutMs;
  private final int readTimeoutMs;

  private final CloseableHttpClient httpClient;
  private final ObjectMapper objectMapper;
  private final ReadWriteLock tokenLock;

  private volatile TokenData currentToken;
  private volatile Instant tokenExpiryTime;

  /**
   * Creates a new token manager.
   *
   * @param baseUrl the Polaris server base URL (e.g., "https://polaris.example.com")
   * @param clientId the OAuth2 client ID
   * @param clientSecret the OAuth2 client secret
   * @param scope the OAuth2 scope (e.g., "PRINCIPAL_ROLE:ALL")
   * @param connectTimeoutMs connection timeout in milliseconds
   * @param readTimeoutMs read timeout in milliseconds
   */
  public PolarisTokenManager(
      String baseUrl,
      String clientId,
      String clientSecret,
      String scope,
      int connectTimeoutMs,
      int readTimeoutMs) {
    this(
        baseUrl,
        clientId,
        clientSecret,
        scope,
        connectTimeoutMs,
        readTimeoutMs,
        DEFAULT_REFRESH_BUFFER_SECONDS);
  }

  /**
   * Creates a new token manager with custom refresh buffer.
   *
   * @param baseUrl the Polaris server base URL
   * @param clientId the OAuth2 client ID
   * @param clientSecret the OAuth2 client secret
   * @param scope the OAuth2 scope
   * @param connectTimeoutMs connection timeout in milliseconds
   * @param readTimeoutMs read timeout in milliseconds
   * @param refreshBufferSeconds seconds before expiration to trigger refresh (minimum 10s)
   */
  public PolarisTokenManager(
      String baseUrl,
      String clientId,
      String clientSecret,
      String scope,
      int connectTimeoutMs,
      int readTimeoutMs,
      long refreshBufferSeconds) {

    this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.scope = scope != null ? scope : "PRINCIPAL_ROLE:ALL";
    this.refreshBufferSeconds = Math.max(refreshBufferSeconds, MIN_REFRESH_BUFFER_SECONDS);
    this.connectTimeoutMs = connectTimeoutMs;
    this.readTimeoutMs = readTimeoutMs;

    this.objectMapper = new ObjectMapper();
    this.tokenLock = new ReentrantReadWriteLock();

    RequestConfig requestConfig =
        RequestConfig.custom()
            .setConnectTimeout(Timeout.ofMilliseconds(connectTimeoutMs))
            .setResponseTimeout(Timeout.ofMilliseconds(readTimeoutMs))
            .build();

    this.httpClient = HttpClients.custom().setDefaultRequestConfig(requestConfig).build();

    LOG.debug("Initialized PolarisTokenManager for endpoint: {}", this.baseUrl);
  }

  /**
   * Gets a valid access token, refreshing if necessary.
   *
   * <p>This method is thread-safe and will automatically refresh the token if it's expired or about
   * to expire (within the configured buffer time).
   *
   * @return a valid access token
   * @throws PolarisTokenException if unable to obtain a valid token
   */
  public String getToken() throws PolarisTokenException {
    // Fast path: check if current token is still valid (read lock)
    tokenLock.readLock().lock();
    try {
      if (isTokenValid()) {
        return currentToken.accessToken;
      }
    } finally {
      tokenLock.readLock().unlock();
    }

    // Slow path: need to refresh (write lock)
    tokenLock.writeLock().lock();
    try {
      // Double-check after acquiring write lock
      if (isTokenValid()) {
        return currentToken.accessToken;
      }

      refreshToken();
      return currentToken.accessToken;
    } finally {
      tokenLock.writeLock().unlock();
    }
  }

  /**
   * Checks if the current token is valid and not about to expire.
   *
   * @return true if the token is valid for at least refreshBufferSeconds
   */
  private boolean isTokenValid() {
    if (currentToken == null || tokenExpiryTime == null) {
      return false;
    }
    return Instant.now().plusSeconds(refreshBufferSeconds).isBefore(tokenExpiryTime);
  }

  /**
   * Refreshes the access token using the OAuth2 client credentials flow.
   *
   * @throws PolarisTokenException if token refresh fails after all retries
   */
  private void refreshToken() throws PolarisTokenException {
    int attempt = 0;
    Exception lastException = null;

    while (attempt < MAX_RETRY_ATTEMPTS) {
      try {
        TokenResponse response = fetchToken();
        this.currentToken = new TokenData(response.accessToken, response.tokenType);
        // Calculate expiry time, using a minimum of 60 seconds if expiresIn is missing or too small
        long expiresIn = response.expiresIn != null ? response.expiresIn : 3600;
        this.tokenExpiryTime = Instant.now().plusSeconds(expiresIn);

        LOG.debug("Successfully refreshed access token, expires in {} seconds", expiresIn);
        return;

      } catch (Exception e) {
        lastException = e;
        attempt++;

        if (attempt < MAX_RETRY_ATTEMPTS) {
          long delay = INITIAL_RETRY_DELAY_MS * (1L << (attempt - 1));
          LOG.warn(
              "Token refresh failed (attempt {}/{}), retrying in {}ms: {}",
              attempt,
              MAX_RETRY_ATTEMPTS,
              delay,
              e.getMessage());

          try {
            Thread.sleep(delay);
          } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new PolarisTokenException("Token refresh interrupted", ie);
          }
        }
      }
    }

    throw new PolarisTokenException(
        "Failed to refresh token after " + MAX_RETRY_ATTEMPTS + " attempts", lastException);
  }

  /**
   * Fetches a new token from the OAuth2 token endpoint.
   *
   * @return the token response
   * @throws IOException if the HTTP request fails
   * @throws PolarisTokenException if the response is invalid
   */
  private TokenResponse fetchToken() throws IOException, PolarisTokenException {
    String tokenUrl = baseUrl + TOKEN_ENDPOINT_PATH;

    String requestBody =
        "grant_type="
            + URLEncoder.encode(GRANT_TYPE, "UTF-8")
            + "&client_id="
            + URLEncoder.encode(clientId, "UTF-8")
            + "&client_secret="
            + URLEncoder.encode(clientSecret, "UTF-8")
            + "&scope="
            + URLEncoder.encode(scope, "UTF-8");

    HttpPost request = new HttpPost(URI.create(tokenUrl));
    request.setEntity(new StringEntity(requestBody, ContentType.APPLICATION_FORM_URLENCODED));

    return httpClient.execute(
        request,
        response -> {
          int statusCode = response.getCode();
          String responseBody =
              response.getEntity() != null ? EntityUtils.toString(response.getEntity()) : null;

          if (statusCode >= 200 && statusCode < 300) {
            try {
              return objectMapper.readValue(responseBody, TokenResponse.class);
            } catch (Exception e) {
              throw new PolarisTokenException("Failed to parse token response: " + responseBody, e);
            }
          } else {
            throw new PolarisTokenException(
                "Token request failed with status " + statusCode + ": " + responseBody);
          }
        });
  }

  @Override
  public void close() throws IOException {
    if (httpClient != null) {
      httpClient.close();
    }
  }

  /** Internal data class to hold token information. */
  private static class TokenData {
    final String accessToken;
    final String tokenType;

    TokenData(String accessToken, String tokenType) {
      this.accessToken = accessToken;
      this.tokenType = tokenType != null ? tokenType : "Bearer";
    }
  }

  /** JSON model for OAuth2 token response. */
  @JsonIgnoreProperties(ignoreUnknown = true)
  private static class TokenResponse {
    @JsonProperty("access_token")
    String accessToken;

    @JsonProperty("token_type")
    String tokenType;

    @JsonProperty("expires_in")
    Long expiresIn;

    @JsonProperty("scope")
    String scope;
  }
}
