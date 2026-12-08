package fr.ece.security_service.integration.identity;

/**
 * Contrat d'integration vers Identity Service pour confirmer le statut actif du compte lors d'une
 * decision sensible (SEC-F-021, `OPEN-SEC-03` option 3). Isole la dependance reseau : aucune
 * lecture directe de `identity_db`, aucun cycle de dependance entre services (PRD §20). Le contrat
 * REST reel sera branche des reception de `docs/contrats/security-service.md` (`DEC-ALIGN-01`).
 */
public interface AccountStatusVerifier {

  /**
   * Confirme que le compte de l'acteur est actif.
   *
   * @return {@code true} si le compte est actif, {@code false} s'il est confirme inactif
   * @throws AccountStatusUnavailableException si le statut ne peut pas etre confirme (reseau,
   *     timeout, contrat indisponible) : l'appelant doit alors refuser (fail-closed, SEC-NF-003)
   */
  boolean isActive(String actorId);
}
