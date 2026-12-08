package fr.ece.security_service.role.entities;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import java.time.Instant;
import java.util.UUID;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Association role ↔ permission (SEC-F-003, PRD §14). La permission est referencee par son
 * identifiant logique : aucun acces au repository du module permission (R5), la resolution du code
 * passe par l'interface {@code PermissionService}. L'unicite (role_id, permission_id) garantit
 * l'idempotence des affectations (R14).
 */
@Entity
@Table(
    name = "security_role_permission",
    uniqueConstraints =
        @UniqueConstraint(
            name = "uq_security_role_permission",
            columnNames = {"role_id", "permission_id"}))
@Getter
@Setter
@NoArgsConstructor
public class RolePermission {

  @Id
  @Column(name = "id", nullable = false, updatable = false)
  private UUID id;

  @Column(name = "role_id", nullable = false)
  private UUID roleId;

  @Column(name = "permission_id", nullable = false)
  private UUID permissionId;

  @Column(name = "granted_by", length = 128)
  private String grantedBy;

  @Column(name = "granted_at", nullable = false)
  private Instant grantedAt;

  @Builder
  public RolePermission(
      UUID id, UUID roleId, UUID permissionId, String grantedBy, Instant grantedAt) {
    this.id = id;
    this.roleId = roleId;
    this.permissionId = permissionId;
    this.grantedBy = grantedBy;
    this.grantedAt = grantedAt;
  }
}
