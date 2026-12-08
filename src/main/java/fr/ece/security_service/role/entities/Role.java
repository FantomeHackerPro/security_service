package fr.ece.security_service.role.entities;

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
 * Role ASPEN (SEC-F-001, PRD §14). Les roles sont des donnees, pas un enum faisant autorite
 * (DEC-ARB-02). Le code est l'identifiant fonctionnel stable et unique. La portee eventuelle du
 * role (PRD §14) est volontairement differee a l'arbitrage du modele de portees (OPEN-SEC-05),
 * decision S3 : aucune colonne de portee a ce stade. Aucune suppression physique (R21) : etat
 * {@link RoleState}.
 */
@Entity
@Table(name = "security_role")
@Getter
@Setter
@NoArgsConstructor
public class Role {

  @Id
  @Column(name = "id", nullable = false, updatable = false)
  private UUID id;

  @Column(name = "code", nullable = false, unique = true, length = 128)
  private String code;

  @Column(name = "name", nullable = false, length = 128)
  private String name;

  @Column(name = "description", length = 1024)
  private String description;

  @Enumerated(EnumType.STRING)
  @Column(name = "state", nullable = false, length = 16)
  private RoleState state;

  @Version
  @Column(name = "version", nullable = false)
  private Long version;

  @Column(name = "created_at", nullable = false, updatable = false)
  private Instant createdAt;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Builder
  public Role(
      UUID id,
      String code,
      String name,
      String description,
      RoleState state,
      Long version,
      Instant createdAt,
      Instant updatedAt) {
    this.id = id;
    this.code = code;
    this.name = name;
    this.description = description;
    this.state = state;
    this.version = version;
    this.createdAt = createdAt;
    this.updatedAt = updatedAt;
  }
}
