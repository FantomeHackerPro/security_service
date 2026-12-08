package fr.ece.security_service.audit.entities;

import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Audit des decisions d'autorisation sensibles (SEC-F-015, SEC-NF-008) : acteur, service appelant,
 * action, ressource, resultat, motif et correlation. Ligne append-only ; jamais de secret, ni
 * token, ni payload complet (R33). Aucune donnee personnelle superflue n'est stockee.
 */
@Entity
@Table(name = "authorization_decision_audit")
@Getter
@Setter
@NoArgsConstructor
public class AuthorizationDecisionAudit {

  @Id
  @Column(name = "id", nullable = false, updatable = false)
  private UUID id;

  @Column(name = "decision_id", length = 64)
  private String decisionId;

  @Column(name = "actor_id", nullable = false, length = 128)
  private String actorId;

  @Column(name = "client_service", length = 128)
  private String clientService;

  @Column(name = "action", nullable = false, length = 128)
  private String action;

  @Column(name = "resource_type", length = 64)
  private String resourceType;

  @Column(name = "resource_id", length = 128)
  private String resourceId;

  @Enumerated(EnumType.STRING)
  @Column(name = "scope_type", length = 32)
  private ScopeType scopeType;

  @Column(name = "scope_id", length = 128)
  private String scopeId;

  @Enumerated(EnumType.STRING)
  @Column(name = "decision", nullable = false, length = 8)
  private Decision decision;

  @Column(name = "reason_code", nullable = false, length = 64)
  private String reasonCode;

  @Column(name = "policy_version", length = 32)
  private String policyVersion;

  @Column(name = "correlation_id", length = 64)
  private String correlationId;

  @Column(name = "evaluated_at", nullable = false)
  private Instant evaluatedAt;

  @Builder
  public AuthorizationDecisionAudit(
      UUID id,
      String decisionId,
      String actorId,
      String clientService,
      String action,
      String resourceType,
      String resourceId,
      ScopeType scopeType,
      String scopeId,
      Decision decision,
      String reasonCode,
      String policyVersion,
      String correlationId,
      Instant evaluatedAt) {
    this.id = id;
    this.decisionId = decisionId;
    this.actorId = actorId;
    this.clientService = clientService;
    this.action = action;
    this.resourceType = resourceType;
    this.resourceId = resourceId;
    this.scopeType = scopeType;
    this.scopeId = scopeId;
    this.decision = decision;
    this.reasonCode = reasonCode;
    this.policyVersion = policyVersion;
    this.correlationId = correlationId;
    this.evaluatedAt = evaluatedAt;
  }
}
