package fr.ece.security_service.enums;

import java.util.Locale;

/** Type de portee d'une decision ou d'une affectation (SEC-F-005). Enum technique partage. */
public enum ScopeType {
  PLATFORM,
  ORGANIZATION,
  PROJECT;

  /** Parse une portee a partir d'un libelle textuel, sans jamais deviner en cas d'inconnu (R16). */
  public static ScopeType fromLabel(String label) {
    if (label == null || label.isBlank()) {
      return null;
    }
    return ScopeType.valueOf(label.trim().toUpperCase(Locale.ROOT));
  }
}
