package fr.ece.security_service.policy.services.providers;

import java.util.List;

/**
 * Regle d'autorisation interpretee (DEC-S8-01). Modele technique interne au moteur d'evaluation :
 * jamais expose en HTTP, derive de la colonne opaque {@code definition} d'une politique ({@code
 * schemaVersion=1}). Une regle ne peut que <b>restreindre</b> un droit deja accorde par le RBAC
 * (DEC-S8-02).
 */
public record PolicyRule(
    int schemaVersion, Effect effect, List<String> actions, List<PolicyCondition> conditions) {

  /**
   * Seule version de schema supportee (DEC-S8-01) ; toute autre valeur rend la definition invalide.
   */
  public static final int SUPPORTED_SCHEMA_VERSION = 1;

  /** Effet d'une regle correspondante (DEC-S8-02). */
  public enum Effect {
    ALLOW,
    DENY
  }

  /** Operateur de comparaison textuelle d'une condition (DEC-S8-01). */
  public enum Operator {
    EQUALS,
    NOT_EQUALS,
    IN,
    NOT_IN
  }

  /**
   * Predicat simple sur le contexte de la requete : comparaison textuelle d'une valeur attendue.
   */
  public record PolicyCondition(String key, Operator operator, List<String> values) {}

  /** Vrai si la regle s'applique a l'action demandee (liste vide = toutes les actions). */
  public boolean matchesAction(String action) {
    return actions.isEmpty() || actions.contains(action);
  }
}
