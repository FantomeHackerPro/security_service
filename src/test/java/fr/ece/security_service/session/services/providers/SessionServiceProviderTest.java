package fr.ece.security_service.session.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import fr.ece.security_service.integration.keycloak.KeycloakAdminSessionClient;
import fr.ece.security_service.integration.keycloak.KeycloakSessionRecord;
import fr.ece.security_service.integration.keycloak.SessionUnavailableException;
import fr.ece.security_service.session.dtos.response.SessionResponse;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

/** Tests unitaires du mapping sessions: client Keycloak -> DTO de reponse, delegation et refus. */
@ExtendWith(MockitoExtension.class)
class SessionServiceProviderTest {

  @Mock private KeycloakAdminSessionClient sessionClient;
  @InjectMocks private SessionServiceProvider provider;

  @Test
  void mapsClientSessionsToResponses() {
    Instant start = Instant.parse("2026-01-01T10:00:00Z");
    Instant lastAccess = Instant.parse("2026-01-01T10:30:00Z");
    when(sessionClient.listSessions("user-1"))
        .thenReturn(List.of(new KeycloakSessionRecord("s-1", "10.0.0.1", start, lastAccess)));

    List<SessionResponse> sessions = provider.list("user-1");

    assertThat(sessions).hasSize(1);
    SessionResponse session = sessions.get(0);
    assertThat(session.id()).isEqualTo("s-1");
    assertThat(session.ipAddress()).isEqualTo("10.0.0.1");
    assertThat(session.start()).isEqualTo(start);
    assertThat(session.lastAccess()).isEqualTo(lastAccess);
  }

  @Test
  void returnsEmptyListWhenNoSession() {
    when(sessionClient.listSessions("user-2")).thenReturn(List.of());

    assertThat(provider.list("user-2")).isEmpty();
  }

  @Test
  void delegatesLogoutToClient() {
    provider.logout("user-1");

    verify(sessionClient).logout("user-1");
  }

  @Test
  void propagatesUnavailableDependency() {
    when(sessionClient.listSessions("user-1"))
        .thenThrow(new SessionUnavailableException("Keycloak indisponible"));

    assertThatThrownBy(() -> provider.list("user-1"))
        .isInstanceOf(SessionUnavailableException.class);
  }
}
