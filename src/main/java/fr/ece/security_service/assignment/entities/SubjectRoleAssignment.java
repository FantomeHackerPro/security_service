package fr.ece.security_service.assignment.entities;

import fr.ece.security_service.enums.ScopeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Affectation d'un role a un acteur dans une portee (SEC-F-004, SEC-F-005, PRD §14). L'acteur et la
 * portee sont des references logiques externes (aucune FK, AGENTS.md §1) ; seul le role est
 * reference par {@code role_id} (FK locale). Une affectation porte une **portee unique** (decision
 * S4, `OPEN-SEC-05`) : {@code scopeId} est nul pour {@link ScopeType#PLATFORM}, obligatoire sinon.
 * Aucune suppression physique (R21) : {@link AssignmentState}. L'unicite (acteur, role, portee)
 * garantit l'idempotence (R14, SEC-F-018).
 */
@Entity
@Table(name = "security_subject_role_assignment")
@Getter
@Setter
@NoArgsConstructor
public class SubjectRoleAssignment {

  @Id
  @Column(name = "id", nullable = false, updatable = false)
  private UUID id;

  @Column(name = "subject_id", nullable = false, length = 128)
  private String subjectId;

  @Column(name = "role_id", nullable = false)
  private UUID roleId;

  @Enumerated(EnumType.STRING)
  @Column(name = "scope_type", nullable = false, length = 16)
  private ScopeType scopeType;

  @Column(name = "scope_id", length = 128)
  private String scopeId;

  @Enumerated(EnumType.STRING)
  @Column(name = "state", nullable = false, length = 16)
  private AssignmentState state;

  @Column(name = "valid_from")
  private Instant validFrom;

  @Column(name = "valid_until")
  private Instant validUntil;

  @Column(name = "granted_by", length = 128)
  private String grantedBy;

  @Column(name = "granted_at", nullable = false)
  private Instant grantedAt;

  @Version
  @Column(name = "version", nullable = false)
  private Long version;

  @Column(name = "created_at", nullable = false, updatable = false)
  private Instant createdAt;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Builder
  public SubjectRoleAssignment(
      UUID id,
      String subjectId,
      UUID roleId,
      ScopeType scopeType,
      String scopeId,
      AssignmentState state,
      Instant validFrom,
      Instant validUntil,
      String grantedBy,
      Instant grantedAt,
      Long version,
      Instant createdAt,
      Instant updatedAt) {
    this.id = id;
    this.subjectId = subjectId;
    this.roleId = roleId;
    this.scopeType = scopeType;
    this.scopeId = scopeId;
    this.state = state;
    this.validFrom = validFrom;
    this.validUntil = validUntil;
    this.grantedBy = grantedBy;
    this.grantedAt = grantedAt;
    this.version = version;
    this.createdAt = createdAt;
    this.updatedAt = updatedAt;
  }
}
