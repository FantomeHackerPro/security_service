package fr.ece.security_service.permission.entities;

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
 * Catalogue des permissions atomiques (SEC-F-002, PRD §10/§14). Les permissions sont des donnees,
 * pas un enum faisant autorite (DEC-ARB-02). Le code est l'identifiant fonctionnel stable et unique
 * ; le caractere Owner-only est une donnee (OPEN-SEC-02). Aucune suppression physique (R21) : etat
 * {@link PermissionState}.
 */
@Entity
@Table(name = "security_permission")
@Getter
@Setter
@NoArgsConstructor
public class Permission {

  @Id
  @Column(name = "id", nullable = false, updatable = false)
  private UUID id;

  @Column(name = "code", nullable = false, unique = true, length = 128)
  private String code;

  @Column(name = "domain", nullable = false, length = 64)
  private String domain;

  @Column(name = "action", nullable = false, length = 64)
  private String action;

  @Column(name = "resource", length = 128)
  private String resource;

  @Column(name = "description", length = 1024)
  private String description;

  @Enumerated(EnumType.STRING)
  @Column(name = "criticality", nullable = false, length = 16)
  private PermissionCriticality criticality;

  @Column(name = "owner_only", nullable = false)
  private boolean ownerOnly;

  @Enumerated(EnumType.STRING)
  @Column(name = "state", nullable = false, length = 16)
  private PermissionState state;

  @Version
  @Column(name = "version", nullable = false)
  private Long version;

  @Column(name = "created_at", nullable = false, updatable = false)
  private Instant createdAt;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Builder
  public Permission(
      UUID id,
      String code,
      String domain,
      String action,
      String resource,
      String description,
      PermissionCriticality criticality,
      boolean ownerOnly,
      PermissionState state,
      Long version,
      Instant createdAt,
      Instant updatedAt) {
    this.id = id;
    this.code = code;
    this.domain = domain;
    this.action = action;
    this.resource = resource;
    this.description = description;
    this.criticality = criticality;
    this.ownerOnly = ownerOnly;
    this.state = state;
    this.version = version;
    this.createdAt = createdAt;
    this.updatedAt = updatedAt;
  }
}
