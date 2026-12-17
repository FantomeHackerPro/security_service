package fr.ece.security_service.integration.keycloak;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/**
 * Tests du client Admin Keycloak: obtention du token {@code client_credentials}, liste et
 * deconnexion des sessions, refus fail-closed si incompletement configure ou sur erreur serveur.
 */
class KeycloakAdminSessionClientProviderTest {

  private static final String TOKEN_PATH = "/realms/aspen/protocol/openid-connect/token";
  private static final String SESSIONS_PATH = "/admin/realms/aspen/users/user-1/sessions";
  private static final String LOGOUT_PATH = "/admin/realms/aspen/users/user-1/logout";

  private static WireMockServer wireMock;

  private KeycloakAdminSessionClient client;

  @BeforeAll
  static void startServer() {
    wireMock = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
    wireMock.start();
  }

  @AfterAll
  static void stopServer() {
    if (wireMock != null) {
      wireMock.stop();
    }
  }

  @BeforeEach
  void setUp() {
    wireMock.resetAll();
    KeycloakAdminProperties properties =
        new KeycloakAdminProperties(
            wireMock.baseUrl(),
            wireMock.baseUrl() + TOKEN_PATH,
            "aspen",
            "aspen-security-service",
            "test-secret",
            Duration.ofSeconds(2),
            Duration.ofSeconds(5));
    HttpClient httpClient =
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(2))
            .build();
    JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
    factory.setReadTimeout(Duration.ofSeconds(5));
    RestClient restClient =
        RestClient.builder().baseUrl(wireMock.baseUrl()).requestFactory(factory).build();
    client = new KeycloakAdminSessionClientProvider(restClient, properties, Clock.systemUTC());
  }

  @Test
  void listsSessionsWithAdminToken() {
    stubToken("admin-token");
    wireMock.stubFor(
        WireMock.get(urlEqualTo(SESSIONS_PATH))
            .willReturn(
                aResponse()
                    .withHeader("Content-Type", "application/json")
                    .withBody(
                        "[{\"id\":\"s-1\",\"ipAddress\":\"10.0.0.1\",\"start\":1735686000000,"
                            + "\"lastAccess\":1735689600000}]")));

    List<KeycloakSessionRecord> sessions = client.listSessions("user-1");

    assertThat(sessions).hasSize(1);
    assertThat(sessions.get(0).id()).isEqualTo("s-1");
    assertThat(sessions.get(0).ipAddress()).isEqualTo("10.0.0.1");
    assertThat(sessions.get(0).start()).isEqualTo(Instant.ofEpochMilli(1735686000000L));
    assertThat(sessions.get(0).lastAccess()).isEqualTo(Instant.ofEpochMilli(1735689600000L));
    wireMock.verify(
        getRequestedFor(urlEqualTo(SESSIONS_PATH))
            .withHeader("Authorization", WireMock.equalTo("Bearer admin-token")));
  }

  @Test
  void logoutPostsToAdminEndpoint() {
    stubToken("admin-token");
    wireMock.stubFor(
        WireMock.post(urlEqualTo(LOGOUT_PATH)).willReturn(aResponse().withStatus(204)));

    client.logout("user-1");

    wireMock.verify(postRequestedFor(urlEqualTo(LOGOUT_PATH)));
  }

  @Test
  void failsClosedWhenIncompletelyConfigured() {
    KeycloakAdminSessionClientProvider unconfigured =
        new KeycloakAdminSessionClientProvider(
            RestClient.builder()
                .baseUrl("http://localhost")
                .requestFactory(new JdkClientHttpRequestFactory(HttpClient.newHttpClient()))
                .build(),
            new KeycloakAdminProperties(null, null, null, null, null, null, null),
            Clock.systemUTC());

    assertThatThrownBy(() -> unconfigured.listSessions("user-1"))
        .isInstanceOf(SessionUnavailableException.class)
        .hasMessageContaining("incompletely configured");
  }

  @Test
  void failsWhenKeycloakReturnsServerError() {
    stubToken("admin-token");
    wireMock.stubFor(
        WireMock.get(urlEqualTo(SESSIONS_PATH)).willReturn(aResponse().withStatus(500)));

    assertThatThrownBy(() -> client.listSessions("user-1"))
        .isInstanceOf(SessionUnavailableException.class);
  }

  private void stubToken(String token) {
    wireMock.stubFor(
        WireMock.post(urlEqualTo(TOKEN_PATH))
            .willReturn(
                aResponse()
                    .withHeader("Content-Type", "application/json")
                    .withBody("{\"access_token\":\"" + token + "\",\"expires_in\":300}")));
  }
}
