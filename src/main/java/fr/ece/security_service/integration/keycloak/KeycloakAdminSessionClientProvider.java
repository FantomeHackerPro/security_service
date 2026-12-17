package fr.ece.security_service.integration.keycloak;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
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
 * Client REST vers l'API Admin Keycloak: liste des sessions ({@code GET
 * /admin/realms/{realm}/users/{id}/sessions}) et deconnexion ({@code POST
 * /admin/realms/{realm}/users/{id}/logout}). Le token {@code client_credentials} est mis en cache
 * jusqu'a expiration (marge de securite) et renouvele une fois sur {@code 401}. Timeouts bornes;
 * aucune donnee sensible dans les logs. Toute indisponibilite leve {@link
 * SessionUnavailableException} (fail-closed).
 */
@Component
@EnableConfigurationProperties(KeycloakAdminProperties.class)
public class KeycloakAdminSessionClientProvider implements KeycloakAdminSessionClient {

  private static final long EXPIRY_SAFETY_MARGIN_SECONDS = 30L;

  private final RestClient restClient;
  private final KeycloakAdminProperties properties;
  private final Clock clock;

  private volatile CachedToken cachedToken;

  @Autowired
  public KeycloakAdminSessionClientProvider(KeycloakAdminProperties properties, Clock clock) {
    this(restClient(properties), properties, clock);
  }

  KeycloakAdminSessionClientProvider(
      RestClient restClient, KeycloakAdminProperties properties, Clock clock) {
    this.restClient = restClient;
    this.properties = properties;
    this.clock = clock;
  }

  private static RestClient restClient(KeycloakAdminProperties properties) {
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
  public List<KeycloakSessionRecord> listSessions(String subject) {
    requireConfig();
    KeycloakSessionRepresentation[] sessions;
    try {
      sessions =
          executeWithToken(
              token ->
                  restClient
                      .get()
                      .uri(adminPath("/users/" + subject + "/sessions"))
                      .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                      .retrieve()
                      .body(KeycloakSessionRepresentation[].class));
    } catch (RestClientResponseException | ResourceAccessException ex) {
      throw new SessionUnavailableException(
          "Keycloak sessions listing failed: " + ex.getClass().getSimpleName(), ex);
    }
    if (sessions == null) {
      return List.of();
    }
    return Arrays.stream(sessions)
        .filter(Objects::nonNull)
        .map(
            session ->
                new KeycloakSessionRecord(
                    session.id(),
                    session.ipAddress(),
                    toInstant(session.start()),
                    toInstant(session.lastAccess())))
        .toList();
  }

  @Override
  public void logout(String subject) {
    requireConfig();
    try {
      executeWithToken(
          token ->
              restClient
                  .post()
                  .uri(adminPath("/users/" + subject + "/logout"))
                  .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                  .retrieve()
                  .toBodilessEntity());
    } catch (RestClientResponseException | ResourceAccessException ex) {
      throw new SessionUnavailableException(
          "Keycloak logout failed: " + ex.getClass().getSimpleName(), ex);
    }
  }

  private String adminPath(String suffix) {
    return "/admin/realms/" + properties.realm() + suffix;
  }

  private <T> T executeWithToken(Function<String, T> call) {
    String token = getToken(false);
    try {
      return call.apply(token);
    } catch (RestClientResponseException ex) {
      if (ex.getStatusCode().value() == 401) {
        return call.apply(getToken(true));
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
        throw new SessionUnavailableException(
            "Keycloak admin token acquisition failed: " + ex.getClass().getSimpleName(), ex);
      }
      if (tokenResponse == null
          || !StringUtils.hasText(tokenResponse.accessToken())
          || tokenResponse.expiresIn() <= 0) {
        throw new SessionUnavailableException("Keycloak admin token endpoint returned empty token");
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
    if (!StringUtils.hasText(properties.tokenUri())
        || !StringUtils.hasText(properties.clientId())
        || !StringUtils.hasText(properties.clientSecret())) {
      throw new SessionUnavailableException("security.keycloak.admin is incompletely configured");
    }
  }

  private static Instant toInstant(Long epochMillis) {
    return epochMillis == null ? null : Instant.ofEpochMilli(epochMillis);
  }

  private record CachedToken(String token, Instant expiresAt) {}

  private record TokenResponse(
      @JsonProperty("access_token") String accessToken,
      @JsonProperty("expires_in") long expiresIn) {}

  private record KeycloakSessionRepresentation(
      String id, String ipAddress, Long start, Long lastAccess) {}
}
