package fr.ece.security_service.integration.identity;

import fr.ece.security_service.integration.identity.dtos.response.PermissionsResyncResponse;
import java.util.UUID;

/**
 * Contrat de republication des permissions effectives (portee {@code PLATFORM}) vers Identity
 * Service. Appelee apres commit via les evenements du module, ou directement pour la
 * resynchronisation globale. Best-effort : un echec n'interrompt jamais l'operation metier
 * declenchante.
 */
public interface PermissionsSyncService {

  /** Republication pour un seul sujet ({@code sub} Keycloak). */
  void publishForSubject(String subjectId);

  /** Republication pour tous les sujets ayant une affectation active du role donne. */
  void publishForRole(UUID roleId);

  /**
   * Republication pour tous les sujets ayant au moins une affectation active.
   *
   * @return statistiques de la resynchronisation
   */
  PermissionsResyncResponse resyncAll();
}
