package fr.ece.security_service.integration.identity;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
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
 * Client REST vers {@code POST /api/v1/internal/permissions} d'Identity Service. Le token {@code
 * client_credentials} Keycloak est obtenu sur {@code token-uri}, mis en cache jusqu'a expiration
 * (marge de securite) et renouvele une fois sur {@code 401}. Timeouts bornes ; aucune donnee
 * sensible dans les logs.
 */
@Component
@EnableConfigurationProperties(IdentityIntegrationProperties.class)
public class IdentityPermissionsClientProvider implements IdentityPermissionsClient {

  private static final long EXPIRY_SAFETY_MARGIN_SECONDS = 30L;
  private static final String PUBLISH_PATH = "/api/v1/internal/permissions";

  private final RestClient restClient;
  private final IdentityIntegrationProperties properties;
  private final Clock clock;

  private volatile CachedToken cachedToken;

  @Autowired
  public IdentityPermissionsClientProvider(IdentityIntegrationProperties properties, Clock clock) {
    this(restClient(properties), properties, clock);
  }

  IdentityPermissionsClientProvider(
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
  public void publishPermissions(String subject, List<String> permissionCodes) {
    requireConfig();
    Map<String, Object> body = Map.of("subject", subject, "permissions", permissionCodes);
    try {
      executeWithToken(
          token ->
              restClient
                  .post()
                  .uri(PUBLISH_PATH)
                  .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                  .contentType(MediaType.APPLICATION_JSON)
                  .body(body)
                  .retrieve()
                  .toBodilessEntity());
    } catch (RestClientResponseException | ResourceAccessException ex) {
      throw new IdentityIntegrationException(
          "Identity permissions publish failed: " + ex.getClass().getSimpleName(), ex);
    }
  }

  private void executeWithToken(java.util.function.Consumer<String> call) {
    String token = getToken(false);
    try {
      call.accept(token);
    } catch (RestClientResponseException ex) {
      if (ex.getStatusCode().value() == 401) {
        call.accept(getToken(true));
        return;
      }
      throw ex;
    }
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
        throw new IdentityIntegrationException(
            "Identity token acquisition failed: " + ex.getClass().getSimpleName(), ex);
      }
      if (tokenResponse == null
          || !StringUtils.hasText(tokenResponse.accessToken())
          || tokenResponse.expiresIn() <= 0) {
        throw new IdentityIntegrationException("Identity token endpoint returned empty token");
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
      throw new IdentityIntegrationException(
          "security.integrations.identity is incompletely configured");
    }
  }

  private record CachedToken(String token, Instant expiresAt) {}

  private record TokenResponse(
      @JsonProperty("access_token") String accessToken,
      @JsonProperty("expires_in") long expiresIn) {}
}
