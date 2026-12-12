package fr.ece.security_service.integration.identity;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

class IdentityPermissionsClientProviderTest {

  private static WireMockServer wireMock;

  private IdentityPermissionsClientProvider client;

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
    IdentityIntegrationProperties props =
        new IdentityIntegrationProperties(
            wireMock.baseUrl(),
            wireMock.baseUrl() + "/realms/aspen/protocol/openid-connect/token",
            "sec-client",
            "sec-secret",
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
    client = new IdentityPermissionsClientProvider(restClient, props, Clock.systemUTC());
  }

  @Test
  void publishesPermissionsWithCachedClientCredentialsToken() {
    stubToken("token-1", 300);
    stubPublish(204);

    client.publishPermissions("sub-1", List.of("security.role.read"));
    client.publishPermissions("sub-2", List.of());

    wireMock.verify(1, postRequestedFor(urlEqualTo("/realms/aspen/protocol/openid-connect/token")));
    wireMock.verify(
        postRequestedFor(urlEqualTo("/api/v1/internal/permissions"))
            .withRequestBody(
                com.github.tomakehurst.wiremock.client.WireMock.containing(
                    "\"subject\":\"sub-1\"")));
  }

  @Test
  void refreshesTokenOnceOn401() {
    stubToken("token-stale", 300);
    stubToken("token-fresh", 300);
    wireMock.stubFor(
        WireMock.post(urlEqualTo("/api/v1/internal/permissions"))
            .inScenario("retry")
            .whenScenarioStateIs(com.github.tomakehurst.wiremock.stubbing.Scenario.STARTED)
            .willReturn(aResponse().withStatus(401))
            .willSetStateTo("RETRIED"));
    wireMock.stubFor(
        WireMock.post(urlEqualTo("/api/v1/internal/permissions"))
            .inScenario("retry")
            .whenScenarioStateIs("RETRIED")
            .willReturn(aResponse().withStatus(204)));

    client.publishPermissions("sub-1", List.of("x.y"));

    wireMock.verify(2, postRequestedFor(urlEqualTo("/realms/aspen/protocol/openid-connect/token")));
  }

  @Test
  void failsWhenIdentityRejects() {
    stubToken("token-1", 300);
    wireMock.stubFor(
        WireMock.post(urlEqualTo("/api/v1/internal/permissions"))
            .willReturn(aResponse().withStatus(503)));

    assertThatThrownBy(() -> client.publishPermissions("sub-1", List.of("x.y")))
        .isInstanceOf(IdentityIntegrationException.class);
  }

  @Test
  void failsFastWhenNotConfigured() {
    IdentityPermissionsClientProvider unconfigured =
        new IdentityPermissionsClientProvider(
            RestClient.builder()
                .baseUrl("http://localhost")
                .requestFactory(new JdkClientHttpRequestFactory(HttpClient.newHttpClient()))
                .build(),
            new IdentityIntegrationProperties(null, null, null, null, null, null),
            Clock.systemUTC());

    assertThatThrownBy(() -> unconfigured.publishPermissions("s", List.of("x")))
        .isInstanceOf(IdentityIntegrationException.class)
        .hasMessageContaining("incompletely configured");
  }

  private void stubToken(String token, long expiresIn) {
    wireMock.stubFor(
        WireMock.post(urlEqualTo("/realms/aspen/protocol/openid-connect/token"))
            .willReturn(
                aResponse()
                    .withHeader("Content-Type", "application/json")
                    .withBody(
                        "{\"access_token\":\"" + token + "\",\"expires_in\":" + expiresIn + "}")));
  }

  private void stubPublish(int status) {
    wireMock.stubFor(
        WireMock.post(urlEqualTo("/api/v1/internal/permissions"))
            .willReturn(aResponse().withStatus(status)));
  }
}
