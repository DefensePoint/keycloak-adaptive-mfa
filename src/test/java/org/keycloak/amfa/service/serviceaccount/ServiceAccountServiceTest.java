/*
 * SPDX-License-Identifier: Apache-2.0
 */
package org.keycloak.amfa.service.serviceaccount;

import org.apache.http.HttpVersion;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.http.client.methods.HttpUriRequest;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.message.BasicHttpResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The service account token is fetched before every engine call, so a token
 * endpoint that does not answer must not hold the login longer than the engine
 * itself may.
 */
class ServiceAccountServiceTest {

    private KeycloakSession session;
    private RealmModel realm;
    private HttpClientProvider provider;

    @BeforeEach
    void setUp() {
        session = mock(KeycloakSession.class);
        realm = mock(RealmModel.class);
        provider = mock(HttpClientProvider.class);
        ClientModel client = mock(ClientModel.class);
        when(client.getSecret()).thenReturn("secret");
        when(client.isEnabled()).thenReturn(true);
        when(client.isServiceAccountsEnabled()).thenReturn(true);
        when(realm.getClientByClientId("adaptive-auth-api")).thenReturn(client);
        when(realm.getName()).thenReturn("demo");
        when(provider.getMaxConsumedResponseSize()).thenReturn(HttpClientProvider.DEFAULT_MAX_CONSUMED_RESPONSE_SIZE);
        when(session.getProvider(HttpClientProvider.class)).thenReturn(provider);
    }

    private void keycloakAt(String baseUri) {
        KeycloakUriInfo uri = mock(KeycloakUriInfo.class);
        when(uri.getBaseUri()).thenReturn(URI.create(baseUri));
        KeycloakContext context = mock(KeycloakContext.class);
        when(context.getUri()).thenReturn(uri);
        when(session.getContext()).thenReturn(context);
    }

    /** What the token endpoint answers; the client closes it after reading. */
    private static class Token extends BasicHttpResponse implements CloseableHttpResponse {
        Token() {
            super(HttpVersion.HTTP_1_1, 200, "OK");
        }

        @Override
        public void close() {
        }
    }

    @Test
    void theTokenRequestIsBoundedByTheTimeout() throws Exception {
        CloseableHttpClient client = mock(CloseableHttpClient.class);
        Token token = new Token();
        token.setEntity(new StringEntity("{\"access_token\":\"t1\"}"));
        when(client.execute(any(HttpUriRequest.class))).thenReturn(token);
        when(provider.getHttpClient()).thenReturn(client);
        keycloakAt("http://iam.test");

        assertEquals("t1", ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));

        ArgumentCaptor<HttpUriRequest> request = ArgumentCaptor.forClass(HttpUriRequest.class);
        verify(client).execute(request.capture());
        assertEquals("http://iam.test/realms/demo/protocol/openid-connect/token", request.getValue().getURI().toString());
        RequestConfig config = ((HttpRequestBase) request.getValue()).getConfig();
        assertEquals(ServiceAccountService.TOKEN_TIMEOUT_MILLIS, config.getConnectTimeout());
        assertEquals(ServiceAccountService.TOKEN_TIMEOUT_MILLIS, config.getConnectionRequestTimeout());
        assertEquals(ServiceAccountService.TOKEN_TIMEOUT_MILLIS, config.getSocketTimeout());
    }

    @Test
    void aTokenEndpointThatNeverAnswersGivesNoTokenAfterTheTimeout() throws Exception {
        try (ServerSocket silent = new ServerSocket(0);
             CloseableHttpClient client = HttpClients.createDefault()) {
            Thread accept = new Thread(() -> {
                try (Socket ignored = silent.accept()) {
                    Thread.sleep(60_000);
                } catch (Exception ignored) {
                }
            });
            accept.setDaemon(true);
            accept.start();
            when(provider.getHttpClient()).thenReturn(client);
            keycloakAt("http://127.0.0.1:" + silent.getLocalPort() + "/");

            long start = System.nanoTime();
            String token = ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api");
            long waitedMillis = (System.nanoTime() - start) / 1_000_000;

            assertNull(token);
            assertTrue(waitedMillis >= ServiceAccountService.TOKEN_TIMEOUT_MILLIS - 500, "waited " + waitedMillis + " ms");
            assertTrue(waitedMillis < ServiceAccountService.TOKEN_TIMEOUT_MILLIS + 3000, "waited " + waitedMillis + " ms");
            accept.interrupt();
        }
    }

    @Test
    void aMissingClientIsNotConfigured() {
        when(realm.getClientByClientId("adaptive-auth-api")).thenReturn(null);

        ServiceAccountNotConfiguredException e = assertThrows(ServiceAccountNotConfiguredException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("client 'adaptive-auth-api' not found in realm 'demo'", e.getMessage());
        assertNull(ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
    }

    @Test
    void aClientWithoutASecretIsNotConfigured() {
        ClientModel client = mock(ClientModel.class);
        when(realm.getClientByClientId("adaptive-auth-api")).thenReturn(client);

        ServiceAccountNotConfiguredException e = assertThrows(ServiceAccountNotConfiguredException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("client 'adaptive-auth-api' has no secret", e.getMessage());
    }

    @Test
    void aRefusedTokenRequestSaysWhatTheEndpointAnswered() throws Exception {
        CloseableHttpClient client = mock(CloseableHttpClient.class);
        Token refused = new Token();
        refused.setStatusCode(401);
        refused.setEntity(new StringEntity("{\"error\":\"unauthorized_client\"}"));
        when(client.execute(any(HttpUriRequest.class))).thenReturn(refused);
        when(provider.getHttpClient()).thenReturn(client);
        keycloakAt("http://iam.test");

        IOException e = assertThrows(IOException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("the token endpoint returned HTTP 401: {\"error\":\"unauthorized_client\"}", e.getMessage());
        assertNull(ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
    }

    /** A token endpoint that answers t1, t2, ... with the given lifetime, counting requests. */
    private int[] tokenEndpointAnswering(long expiresIn) throws Exception {
        int[] requests = {0};
        CloseableHttpClient client = mock(CloseableHttpClient.class);
        when(client.execute(any(HttpUriRequest.class))).thenAnswer(invocation -> {
            requests[0]++;
            Token token = new Token();
            token.setEntity(new StringEntity("{\"access_token\":\"t" + requests[0] + "\",\"expires_in\":" + expiresIn + "}"));
            return token;
        });
        when(provider.getHttpClient()).thenReturn(client);
        return requests;
    }

    @Test
    void aLoginReusesTheTokenTheLastOneGot() throws Exception {
        int[] requests = tokenEndpointAnswering(300);
        keycloakAt("http://reuse.test");

        assertEquals("t1", ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("t1", ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("t1", ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));

        assertEquals(1, requests[0]);
    }

    @Test
    void aRotatedClientSecretGetsANewToken() throws Exception {
        int[] requests = tokenEndpointAnswering(300);
        keycloakAt("http://rotate.test");
        ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api");

        ClientModel rotated = mock(ClientModel.class);
        when(rotated.getSecret()).thenReturn("rotated-secret");
        when(rotated.isEnabled()).thenReturn(true);
        when(rotated.isServiceAccountsEnabled()).thenReturn(true);
        when(realm.getClientByClientId("adaptive-auth-api")).thenReturn(rotated);

        assertEquals("t2", ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals(2, requests[0]);
    }

    @Test
    void aTokenTheEngineRejectedIsNotReused() throws Exception {
        int[] requests = tokenEndpointAnswering(300);
        keycloakAt("http://rejected.test");
        String token = ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api");

        ServiceAccountService.forgetToken(token);

        assertEquals("t2", ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals(2, requests[0]);
    }

    @Test
    void aRemovedClientIsReportedEvenWithATokenCached() throws Exception {
        tokenEndpointAnswering(300);
        keycloakAt("http://removed.test");
        ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api");

        when(realm.getClientByClientId("adaptive-auth-api")).thenReturn(null);

        assertThrows(ServiceAccountNotConfiguredException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
    }

    /**
     * A cached token outlives a change to its client. Disabling the client, or its
     * service account, must stop the token being used at once, as it did when every
     * call asked Keycloak for a new one.
     */
    @Test
    void aDisabledClientGetsNoTokenEvenWithOneCached() throws Exception {
        int[] requests = tokenEndpointAnswering(300);
        keycloakAt("http://disabled.test");
        ClientModel client = realm.getClientByClientId("adaptive-auth-api");
        assertEquals("t1", ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));

        when(client.isEnabled()).thenReturn(false);

        assertNull(ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
        ServiceAccountNotConfiguredException e = assertThrows(ServiceAccountNotConfiguredException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("client 'adaptive-auth-api' is disabled", e.getMessage());
        assertEquals(1, requests[0]);
    }

    @Test
    void aClientWithoutItsServiceAccountGetsNoTokenEvenWithOneCached() throws Exception {
        tokenEndpointAnswering(300);
        keycloakAt("http://no-service-account.test");
        ClientModel client = realm.getClientByClientId("adaptive-auth-api");
        ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api");

        when(client.isServiceAccountsEnabled()).thenReturn(false);

        assertNull(ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
        ServiceAccountNotConfiguredException e = assertThrows(ServiceAccountNotConfiguredException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("client 'adaptive-auth-api' has service accounts disabled", e.getMessage());
    }

    @Test
    void aReEnabledClientUsesItsStillValidToken() throws Exception {
        int[] requests = tokenEndpointAnswering(300);
        keycloakAt("http://re-enabled.test");
        ClientModel client = realm.getClientByClientId("adaptive-auth-api");
        ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api");
        when(client.isEnabled()).thenReturn(false);
        ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api");

        when(client.isEnabled()).thenReturn(true);

        assertEquals("t1", ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals(1, requests[0]);
    }

    private void tokenEndpointAnswers(String body) throws Exception {
        CloseableHttpClient client = mock(CloseableHttpClient.class);
        Token token = new Token();
        token.setEntity(new StringEntity(body));
        when(client.execute(any(HttpUriRequest.class))).thenReturn(token);
        when(provider.getHttpClient()).thenReturn(client);
    }

    @Test
    void anEmptyAccessTokenIsRefused() throws Exception {
        tokenEndpointAnswers("{\"access_token\":\"\",\"expires_in\":300}");
        keycloakAt("http://empty-token.test");

        IOException e = assertThrows(IOException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertEquals("the token response has no access_token", e.getMessage());
        assertNull(ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
    }

    @Test
    void aNullAccessTokenIsRefusedInsteadOfSentAsTheTextNull() throws Exception {
        tokenEndpointAnswers("{\"access_token\":null,\"expires_in\":300}");
        keycloakAt("http://null-token.test");

        assertThrows(IOException.class,
                () -> ServiceAccountService.requestServiceAccountToken(realm, session, "adaptive-auth-api"));
        assertNull(ServiceAccountService.getServiceAccountToken(realm, session, "adaptive-auth-api"));
    }
}
