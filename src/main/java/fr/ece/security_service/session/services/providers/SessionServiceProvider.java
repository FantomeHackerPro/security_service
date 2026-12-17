package fr.ece.security_service.session.services.providers;

import fr.ece.security_service.integration.keycloak.KeycloakAdminSessionClient;
import fr.ece.security_service.session.dtos.response.SessionResponse;
import fr.ece.security_service.session.services.SessionService;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Implementation des sessions: contexte transitoire, sans persistance (Keycloak reste l'autorite).
 * La consultation et la deconnexion sont deleguees a l'autorite; aucune promesse de revocation
 * immediate n'est faite.
 */
@Service
public class SessionServiceProvider implements SessionService {

  private final KeycloakAdminSessionClient sessionClient;

  public SessionServiceProvider(KeycloakAdminSessionClient sessionClient) {
    this.sessionClient = sessionClient;
  }

  @Override
  public List<SessionResponse> list(String subject) {
    return sessionClient.listSessions(subject).stream()
        .map(
            session ->
                new SessionResponse(
                    session.id(), session.ipAddress(), session.start(), session.lastAccess()))
        .toList();
  }

  @Override
  public void logout(String subject) {
    sessionClient.logout(subject);
  }
}
