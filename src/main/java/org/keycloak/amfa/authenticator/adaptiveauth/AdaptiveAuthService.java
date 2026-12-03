/*
 * SPDX-License-Identifier: Apache-2.0
 */
package org.keycloak.amfa.authenticator.adaptiveauth;

import org.keycloak.amfa.authenticator.adaptiveauth.model.AdaptiveAuthResponse;
import org.keycloak.amfa.service.serviceaccount.ServiceAccountService;
import lombok.extern.slf4j.Slf4j;
import org.keycloak.amfa.util.AmfaHttp;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.models.KeycloakSession;
import org.keycloak.utils.StringUtil;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

@Slf4j
public class AdaptiveAuthService {

    /**
     * How long to wait on the risk engine before giving up and using the realm's
     * fallback level.
     *
     * <p>Without an explicit value SimpleHttp inherits Keycloak's default HTTP client
     * timeouts, which are effectively unbounded for this purpose: measured against an
     * engine address that drops packets, a login was held for 150 and 225 seconds in
     * two runs before falling back. The fallback was correct both times, but it
     * arrived long after the user, and any load balancer in front, had given up. Under
     * a network partition that is every login in the realm held for minutes, which is
     * an outage whatever the eventual answer.
     *
     * <p>Five seconds is chosen to be longer than any healthy call (a local engine
     * answers in tens of milliseconds) and shorter than a user's patience. Both the
     * connect and the read timeout are set: a refused connection fails immediately
     * anyway, but dropped packets hang at connect, and a wedged engine hangs at read.
     */
    private static final int ENGINE_TIMEOUT_MILLIS = 5000;

    private final KeycloakSession session;

    public AdaptiveAuthService(KeycloakSession session) {
        this.session = session;
    }

    public AdaptiveAuthResponse getAdaptiveAuthDecision(String token, String url, String userId, String clientId, String ipAddress, String userAgent, String locales, String screenResolution, String realmName, String groupId, String eventId, String authContextHash) throws IOException {
        // Sanitized like AdaptiveAuthAuthenticator's line: the User-Agent and IP
        // address come from the request, the client id can be chosen by a caller
        // (dynamic client registration), the hash comes from the engine and the
        // URL from the realm's settings, so a CR or LF in any of them would start
        // a forged log line. eventId is the one value left raw: the authenticator
        // generates it with UUID.randomUUID().
        log.debug("getAdaptiveAuthDecision: userId={}, clientId={}, ipAddress={}, userAgent={}, realmId={}, "
                        + "group_id={}, event_id={}, authContextHash={}, url={}",
                StringUtil.sanitizeSpacesAndQuotes(userId, null),
                StringUtil.sanitizeSpacesAndQuotes(clientId, null),
                StringUtil.sanitizeSpacesAndQuotes(ipAddress, null),
                StringUtil.sanitizeSpacesAndQuotes(userAgent, null),
                StringUtil.sanitizeSpacesAndQuotes(realmName, null),
                StringUtil.sanitizeSpacesAndQuotes(groupId, null),
                eventId,
                StringUtil.sanitizeSpacesAndQuotes(authContextHash, null),
                StringUtil.sanitizeSpacesAndQuotes(url, null));
        Map<String, String> bodyParams = new HashMap<>();
        bodyParams.put("user_id", userId);
        bodyParams.put("client", clientId);
        bodyParams.put("ip_address", ipAddress);
        bodyParams.put("user_agent", userAgent);
        bodyParams.put("system_language", locales);
        bodyParams.put("screen_resolution", screenResolution);
        bodyParams.put("realm_id", realmName);
        bodyParams.put("group_id", groupId);
        bodyParams.put("event_id", eventId);
        bodyParams.put("auth_context_hash", authContextHash);

        SimpleHttpResponse httpResponse = AmfaHttp
                .create(session, ENGINE_TIMEOUT_MILLIS)
                .doPost(url)
                .auth(token)
                .json(bodyParams)
                .asResponse();

        // Not logged here: the caller logs the failure once, marked, with this
        // exception, so the status and the engine's answer go in its message.
        if (httpResponse.getStatus() == 429) {
            throw new EngineRateLimitedException("HTTP 429: " + httpResponse.asString());
        }
        if (ServiceAccountService.rejectsToken(httpResponse.getStatus())) {
            // The token is reused across logins; one the engine rejects must not be.
            ServiceAccountService.forgetToken(token);
            throw new EngineRejectedTokenException("HTTP " + httpResponse.getStatus() + ": " + httpResponse.asString());
        }
        if (httpResponse.getStatus() >= 300) {
            throw new IOException("HTTP " + httpResponse.getStatus() + ": " + httpResponse.asString());
        }

        return httpResponse.asJson(AdaptiveAuthResponse.class);
    }
}
