package fr.ece.security_service.audit.entities;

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
 * Historique des changements de droits : roles, permissions, politiques et affectations (SEC-F-014,
 * SEC-NF-008). Ligne append-only : jamais modifiee ni supprimee. {@code beforeState}/{@code
 * afterState} contiennent un diff expurge (SEC-F-015, R33), jamais de payload complet.
 */
@Entity
@Table(name = "security_change_audit")
@Getter
@Setter
@NoArgsConstructor
public class SecurityChangeAudit {

  @Id
  @Column(name = "id", nullable = false, updatable = false)
  private UUID id;

  @Enumerated(EnumType.STRING)
  @Column(name = "change_type", nullable = false, length = 32)
  private ChangeType changeType;

  @Enumerated(EnumType.STRING)
  @Column(name = "target_type", nullable = false, length = 32)
  private AuditTargetType targetType;

  @Column(name = "target_id", length = 128)
  private String targetId;

  @Enumerated(EnumType.STRING)
  @Column(name = "scope_type", length = 32)
  private ScopeType scopeType;

  @Column(name = "scope_id", length = 128)
  private String scopeId;

  @Column(name = "actor_id", nullable = false, length = 128)
  private String actorId;

  @Column(name = "client_service", length = 128)
  private String clientService;

  @Column(name = "before_state")
  private String beforeState;

  @Column(name = "after_state")
  private String afterState;

  @Column(name = "correlation_id", length = 64)
  private String correlationId;

  @Column(name = "occurred_at", nullable = false)
  private Instant occurredAt;

  @Builder
  public SecurityChangeAudit(
      UUID id,
      ChangeType changeType,
      AuditTargetType targetType,
      String targetId,
      ScopeType scopeType,
      String scopeId,
      String actorId,
      String clientService,
      String beforeState,
      String afterState,
      String correlationId,
      Instant occurredAt) {
    this.id = id;
    this.changeType = changeType;
    this.targetType = targetType;
    this.targetId = targetId;
    this.scopeType = scopeType;
    this.scopeId = scopeId;
    this.actorId = actorId;
    this.clientService = clientService;
    this.beforeState = beforeState;
    this.afterState = afterState;
    this.correlationId = correlationId;
    this.occurredAt = occurredAt;
  }
}
