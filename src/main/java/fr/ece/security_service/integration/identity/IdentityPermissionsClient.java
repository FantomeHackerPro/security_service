package fr.ece.security_service.integration.identity;

import java.util.List;

/**
 * Contrat client vers Identity Service pour la republication des codes de permission d'un sujet
 * (attribut utilisateur Keycloak {@code permissions} → claim JWT).
 */
public interface IdentityPermissionsClient {

  /**
   * Remplace l'ensemble des codes de permission du sujet {@code sub} Keycloak. Une liste vide
   * retire l'attribut.
   *
   * @throws IdentityIntegrationException si Identity est injoignable ou rejette la requete
   */
  void publishPermissions(String subject, List<String> permissionCodes);
}
