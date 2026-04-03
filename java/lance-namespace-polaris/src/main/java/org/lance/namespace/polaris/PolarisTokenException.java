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

/**
 * Exception thrown when token management operations fail.
 *
 * <p>This exception is thrown by {@link PolarisTokenManager} when:
 *
 * <ul>
 *   <li>Token fetch requests fail due to network errors
 *   <li>Authentication fails (invalid client credentials)
 *   <li>Token response parsing fails
 *   <li>All retry attempts are exhausted
 * </ul>
 */
public class PolarisTokenException extends RuntimeException {

  /**
   * Creates a new exception with the specified message.
   *
   * @param message the error message
   */
  public PolarisTokenException(String message) {
    super(message);
  }

  /**
   * Creates a new exception with the specified message and cause.
   *
   * @param message the error message
   * @param cause the underlying cause
   */
  public PolarisTokenException(String message, Throwable cause) {
    super(message, cause);
  }
}
