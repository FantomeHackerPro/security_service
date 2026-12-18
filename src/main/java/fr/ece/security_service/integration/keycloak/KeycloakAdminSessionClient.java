package fr.ece.security_service.integration.keycloak;

import java.util.List;

/**
 * Port d'acces aux sessions Keycloak de l'utilisateur (API Admin). Aucune persistance: Keycloak
 * reste l'autorite des sessions.
 */
public interface KeycloakAdminSessionClient {

  /** Sessions actives du sujet donne (identifiant Keycloak). */
  List<KeycloakSessionRecord> listSessions(String subject);

  /** Demande a l'autorite Keycloak la deconnexion de toutes les sessions du sujet. */
  void logout(String subject);
}
