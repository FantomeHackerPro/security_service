package fr.ece.security_service.integration.identity;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

class RestAccountStatusVerifierTest {

  private static WireMockServer wireMock;

  private RestAccountStatusVerifier verifier;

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
    verifier = new RestAccountStatusVerifier(restClient, props, Clock.systemUTC());
  }

  @Test
  void returnsTrueWhenAccountIsActive() {
    stubToken("token-1", 300);
    stubStatus(200, "{\"subject\":\"sub-1\",\"status\":\"ACTIVE\"}");

    assertThat(verifier.isActive("sub-1")).isTrue();
    wireMock.verify(getRequestedFor(urlEqualTo("/api/v1/internal/subjects/sub-1/status")));
  }

  @Test
  void returnsFalseWhenAccountIsNotActive() {
    stubToken("token-1", 300);
    stubStatus(200, "{\"subject\":\"sub-1\",\"status\":\"SUSPENDED\"}");

    assertThat(verifier.isActive("sub-1")).isFalse();
  }

  @Test
  void returnsFalseWhenSubjectUnknown() {
    stubToken("token-1", 300);
    wireMock.stubFor(
        WireMock.get(urlEqualTo("/api/v1/internal/subjects/sub-unknown/status"))
            .willReturn(aResponse().withStatus(404)));

    assertThat(verifier.isActive("sub-unknown")).isFalse();
  }

  @Test
  void refreshesTokenOnceOn401() {
    stubToken("token-stale", 300);
    stubToken("token-fresh", 300);
    wireMock.stubFor(
        WireMock.get(urlEqualTo("/api/v1/internal/subjects/sub-1/status"))
            .inScenario("retry")
            .whenScenarioStateIs(com.github.tomakehurst.wiremock.stubbing.Scenario.STARTED)
            .willReturn(aResponse().withStatus(401))
            .willSetStateTo("RETRIED"));
    wireMock.stubFor(
        WireMock.get(urlEqualTo("/api/v1/internal/subjects/sub-1/status"))
            .inScenario("retry")
            .whenScenarioStateIs("RETRIED")
            .willReturn(
                aResponse()
                    .withHeader("Content-Type", "application/json")
                    .withBody("{\"subject\":\"sub-1\",\"status\":\"ACTIVE\"}")));

    assertThat(verifier.isActive("sub-1")).isTrue();
    wireMock.verify(
        2, WireMock.postRequestedFor(urlEqualTo("/realms/aspen/protocol/openid-connect/token")));
  }

  @Test
  void throwsUnavailableOnServerError() {
    stubToken("token-1", 300);
    stubStatus(503, "{}");

    assertThatThrownBy(() -> verifier.isActive("sub-1"))
        .isInstanceOf(AccountStatusUnavailableException.class);
  }

  @Test
  void failsClosedWhenNotConfigured() {
    RestAccountStatusVerifier unconfigured =
        new RestAccountStatusVerifier(
            RestClient.builder()
                .baseUrl("http://localhost")
                .requestFactory(new JdkClientHttpRequestFactory(HttpClient.newHttpClient()))
                .build(),
            new IdentityIntegrationProperties(null, null, null, null, null, null),
            Clock.systemUTC());

    assertThatThrownBy(() -> unconfigured.isActive("s"))
        .isInstanceOf(AccountStatusUnavailableException.class)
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

  private void stubStatus(int status, String body) {
    wireMock.stubFor(
        WireMock.get(urlEqualTo("/api/v1/internal/subjects/sub-1/status"))
            .willReturn(
                aResponse()
                    .withStatus(status)
                    .withHeader("Content-Type", "application/json")
                    .withBody(body)));
  }
}
