package fr.ece.security_service.audit.entities;

/** Nature d'un changement de droits trace. Enum technique propre au module audit. */
public enum ChangeType {
  CREATION,
  UPDATE,
  ASSIGNMENT,
  REVOCATION,
  DEACTIVATION
}
