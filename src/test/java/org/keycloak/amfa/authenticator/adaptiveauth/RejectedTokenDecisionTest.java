/*
 * SPDX-License-Identifier: Apache-2.0
 */
package org.keycloak.amfa.authenticator.adaptiveauth;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.amfa.authenticator.adaptiveauth.model.AdaptiveAuthResponse;
import org.keycloak.amfa.service.serviceaccount.ServiceAccountService;
import org.keycloak.amfa.util.AmfaHttp;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpRequest;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.MockedStatic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.when;

/**
 * The service account token is reused across logins until shortly before it
 * expires. If the engine rejects it (HTTP 401 or 403), it must not be reused
 * for the rest of its life, and the login that met the refusal asks once more
 * with a new token instead of taking the realm's fallback level.
 */
class RejectedTokenDecisionTest {

    private final RealmModel realm = mock(RealmModel.class);
    private final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    private final KeycloakSession session = mock(KeycloakSession.class);
    private SimpleHttpRequest request;
    private MockedStatic<ServiceAccountService> serviceAccounts;
    private MockedStatic<AmfaHttp> amfaHttp;

    @BeforeEach
    void setUp() throws Exception {
        when(authSession.getRealm()).thenReturn(realm);
        when(realm.getName()).thenReturn("acme");
        when(realm.getAttribute(AdaptiveAuthUtils.ADAPTIVE_AUTH_ENDPOINT)).thenReturn("http://engine.test");
        serviceAccounts = mockStatic(ServiceAccountService.class);
        serviceAccounts.when(() -> ServiceAccountService.getServiceAccountToken(any(), any(), anyString()))
                .thenReturn("token", "new-token");
        serviceAccounts.when(() -> ServiceAccountService.rejectsToken(anyInt())).thenCallRealMethod();

        SimpleHttp http = mock(SimpleHttp.class);
        request = mock(SimpleHttpRequest.class, RETURNS_SELF);
        when(http.doPost(anyString())).thenReturn(request);
        amfaHttp = mockStatic(AmfaHttp.class);
        amfaHttp.when(() -> AmfaHttp.create(any(), anyInt())).thenReturn(http);
    }

    @AfterEach
    void tearDown() {
        amfaHttp.close();
        serviceAccounts.close();
    }

    /** The engine's answers to the decision requests, one per request, in order. */
    private void answer(int... statuses) throws Exception {
        SimpleHttpResponse[] responses = new SimpleHttpResponse[statuses.length];
        for (int i = 0; i < statuses.length; i++) {
            SimpleHttpResponse response = mock(SimpleHttpResponse.class);
            when(response.getStatus()).thenReturn(statuses[i]);
            when(response.asString()).thenReturn("{\"detail\":\"answer\"}");
            AdaptiveAuthResponse engine = new AdaptiveAuthResponse();
            engine.setRiskLevel(1);
            when(response.asJson(AdaptiveAuthResponse.class)).thenReturn(engine);
            responses[i] = response;
        }
        SimpleHttpResponse[] rest = java.util.Arrays.copyOfRange(responses, 1, responses.length);
        when(request.asResponse()).thenReturn(responses[0], rest);
    }

    private AdaptiveAuthDecision decide() {
        return new AdaptiveAuthUtils().getUserAdaptiveAuthDecision(session, authSession, 3,
                "user-1", "web", "203.0.113.9", "ua", "en-US", "1920x1080", "acme", "default", "event-1", "");
    }

    @Test
    void aRefusedTokenIsForgottenAndTheDecisionAskedAgainWithANewOne() throws Exception {
        answer(401, 200);

        AdaptiveAuthDecision decision = decide();

        assertEquals(1, decision.getRiskLevel());
        assertEquals(AdaptiveAuthDecision.SOURCE_ENGINE, decision.getSource());
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken("token"));
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken("new-token"), never());
        serviceAccounts.verify(() -> ServiceAccountService.getServiceAccountToken(any(), any(), anyString()), times(2));
    }

    @Test
    void aTokenTheEngineCannotVerifyIsReplacedToo() throws Exception {
        // The engine answers 403 for a token signed with a key it no longer finds,
        // as after a signing key rotation.
        answer(403, 200);

        AdaptiveAuthDecision decision = decide();

        assertEquals(AdaptiveAuthDecision.SOURCE_ENGINE, decision.getSource());
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken("token"));
    }

    @Test
    void aSecondRefusalTakesTheFallbackAndForgetsBothTokens() throws Exception {
        answer(401, 401);

        AdaptiveAuthDecision decision = decide();

        assertTrue(decision.isFromFallback());
        assertEquals(3, decision.getRiskLevel());
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken("token"));
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken("new-token"));
        // Asked twice, not more.
        serviceAccounts.verify(() -> ServiceAccountService.getServiceAccountToken(any(), any(), anyString()), times(2));
    }

    @Test
    void noNewTokenTakesTheFallback() throws Exception {
        serviceAccounts.when(() -> ServiceAccountService.getServiceAccountToken(any(), any(), anyString()))
                .thenReturn("token", (String) null);
        answer(401);

        AdaptiveAuthDecision decision = decide();

        assertTrue(decision.isFromFallback());
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken("token"));
    }

    @Test
    void aRateLimitOnTheSecondRequestStepsUp() throws Exception {
        answer(401, 429);

        AdaptiveAuthDecision decision = decide();

        assertEquals(AdaptiveAuthDecision.SOURCE_RATE_LIMITED, decision.getSource());
        assertEquals(3, decision.getRiskLevel());
    }

    @Test
    void anotherErrorAnswerKeepsTheTokenAndIsNotAskedAgain() throws Exception {
        answer(500);

        AdaptiveAuthDecision decision = decide();

        assertTrue(decision.isFromFallback());
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken(anyString()), never());
        serviceAccounts.verify(() -> ServiceAccountService.getServiceAccountToken(any(), any(), anyString()), times(1));
    }

    @Test
    void anAnswerKeepsTheToken() throws Exception {
        answer(200);

        AdaptiveAuthDecision decision = decide();

        assertEquals(1, decision.getRiskLevel());
        serviceAccounts.verify(() -> ServiceAccountService.forgetToken(anyString()), never());
        serviceAccounts.verify(() -> ServiceAccountService.getServiceAccountToken(any(), any(), anyString()), times(1));
    }
}
