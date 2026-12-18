package fr.ece.security_service.audit.entities;

/** Nature de l'objet dont le changement est trace. Enum technique propre au module audit. */
public enum AuditTargetType {
  ROLE,
  PERMISSION,
  POLICY,
  ASSIGNMENT,
  SUBJECT
}
