/*
 * SPDX-License-Identifier: Apache-2.0
 */
package org.keycloak.amfa.authenticator.adaptiveauth;

import java.io.IOException;

/**
 * The engine answered a decision request with 401 or 403: it refused the
 * service account token it was sent, as after a signing key rotation. Kept
 * apart from the other error answers so the decision can be asked once more
 * with a new token instead of the login taking the realm's fallback level.
 */
public class EngineRejectedTokenException extends IOException {
    private static final long serialVersionUID = 1L;

    public EngineRejectedTokenException(String message) {
        super(message);
    }
}
