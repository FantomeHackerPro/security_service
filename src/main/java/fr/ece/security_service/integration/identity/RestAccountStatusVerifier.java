package fr.ece.security_service.integration.identity;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.util.StringUtils;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/**
 * Implementation REST reelle du contrat {@link AccountStatusVerifier} : interroge {@code GET
 * /api/v1/internal/subjects/{subject}/status} d'Identity Service avec un token {@code
 * client_credentials} Keycloak (mis en cache jusqu'a expiration, renouvelé une fois sur {@code
 * 401}). Timeouts bornes ; aucune donnee sensible dans les logs.
 *
 * <p>Activee par {@code security.integrations.identity.account-status.enabled=true} ; sinon le bean
 * {@link FailClosedAccountStatusVerifier} reste le repli deny-by-default.
 *
 * <p>Regles de decision : {@code 200} + {@code ACTIVE} ⇒ actif ; {@code 200} autre statut ou {@code
 * 404} (sujet sans identite ASPEN) ⇒ inactif ; erreur reseau/5xx/contrat ⇒ {@link
 * AccountStatusUnavailableException} (l'appelant refuse, fail-closed).
 */
@Component
@ConditionalOnProperty(
    prefix = "security.integrations.identity.account-status",
    name = "enabled",
    havingValue = "true")
@EnableConfigurationProperties(IdentityIntegrationProperties.class)
public class RestAccountStatusVerifier implements AccountStatusVerifier {

  private static final long EXPIRY_SAFETY_MARGIN_SECONDS = 30L;
  private static final String STATUS_PATH = "/api/v1/internal/subjects/{subject}/status";

  private final RestClient restClient;
  private final IdentityIntegrationProperties properties;
  private final Clock clock;

  private volatile CachedToken cachedToken;

  @Autowired
  public RestAccountStatusVerifier(IdentityIntegrationProperties properties, Clock clock) {
    this(restClient(properties), properties, clock);
  }

  RestAccountStatusVerifier(
      RestClient restClient, IdentityIntegrationProperties properties, Clock clock) {
    this.restClient = restClient;
    this.properties = properties;
    this.clock = clock;
  }

  private static RestClient restClient(IdentityIntegrationProperties properties) {
    HttpClient httpClient =
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(properties.connectTimeout())
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
    factory.setReadTimeout(properties.readTimeout());
    return RestClient.builder().requestFactory(factory).baseUrl(properties.baseUrl()).build();
  }

  @Override
  public boolean isActive(String actorId) {
    requireConfig();
    try {
      return executeWithToken(actorId, false);
    } catch (RestClientResponseException | ResourceAccessException ex) {
      throw new AccountStatusUnavailableException(
          "Identity account status check failed: " + ex.getClass().getSimpleName());
    }
  }

  private boolean executeWithToken(String actorId, boolean forceRefresh) {
    String token = getToken(forceRefresh);
    try {
      return callStatus(actorId, token);
    } catch (RestClientResponseException ex) {
      if (ex.getStatusCode().value() == 401) {
        return executeWithToken(actorId, true);
      }
      throw ex;
    }
  }

  private boolean callStatus(String actorId, String token) {
    StatusResponse response;
    try {
      response =
          restClient
              .get()
              .uri(STATUS_PATH, actorId)
              .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
              .retrieve()
              .body(StatusResponse.class);
    } catch (RestClientResponseException ex) {
      if (ex.getStatusCode().value() == 404) {
        return false;
      }
      throw ex;
    }
    return response != null && "ACTIVE".equals(response.status());
  }

  private String getToken(boolean forceRefresh) {
    Instant now = Instant.now(clock);
    CachedToken current = cachedToken;
    if (!forceRefresh && current != null && now.isBefore(current.expiresAt())) {
      return current.token();
    }
    synchronized (this) {
      now = Instant.now(clock);
      current = cachedToken;
      if (!forceRefresh && current != null && now.isBefore(current.expiresAt())) {
        return current.token();
      }
      if (forceRefresh) {
        cachedToken = null;
      }

      MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
      form.add("grant_type", "client_credentials");
      form.add("client_id", properties.clientId());
      form.add("client_secret", properties.clientSecret());

      TokenResponse tokenResponse;
      try {
        tokenResponse =
            restClient
                .post()
                .uri(URI.create(properties.tokenUri()))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(TokenResponse.class);
      } catch (RestClientResponseException | ResourceAccessException ex) {
        throw new AccountStatusUnavailableException(
            "Identity token acquisition failed: " + ex.getClass().getSimpleName());
      }
      if (tokenResponse == null
          || !StringUtils.hasText(tokenResponse.accessToken())
          || tokenResponse.expiresIn() <= 0) {
        throw new AccountStatusUnavailableException("Identity token endpoint returned empty token");
      }
      long lifetime =
          tokenResponse.expiresIn() > EXPIRY_SAFETY_MARGIN_SECONDS
              ? tokenResponse.expiresIn() - EXPIRY_SAFETY_MARGIN_SECONDS
              : Math.max(1L, tokenResponse.expiresIn() / 2L);
      cachedToken = new CachedToken(tokenResponse.accessToken(), now.plusSeconds(lifetime));
      return cachedToken.token();
    }
  }

  private void requireConfig() {
    if (!StringUtils.hasText(properties.baseUrl())
        || !StringUtils.hasText(properties.tokenUri())
        || !StringUtils.hasText(properties.clientId())
        || !StringUtils.hasText(properties.clientSecret())) {
      throw new AccountStatusUnavailableException(
          "security.integrations.identity is incompletely configured");
    }
  }

  private record CachedToken(String token, Instant expiresAt) {}

  private record TokenResponse(
      @JsonProperty("access_token") String accessToken,
      @JsonProperty("expires_in") long expiresIn) {}

  private record StatusResponse(String subject, String status) {}
}
