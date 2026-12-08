package fr.ece.security_service.policy.entities;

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
 * Politique d'autorisation ASPEN (SEC-F-020, PRD §14 « authorization_policy »). Les politiques sont
 * des donnees, jamais un enum faisant autorite (DEC-ARB-02). Le code est l'identifiant fonctionnel
 * stable et unique.
 *
 * <p>Modele retenu en S6 (DEC-POLICY-01/03) : la regle est stockee de maniere <b>opaque</b> dans
 * {@code definition} (texte/JSON non interprete au MVP) ; seules les metadonnees sont structurees
 * (code, nom, description, etat, priorite, portee). Aucun moteur d'evaluation n'est branche en S6
 * (DEC-POLICY-02) : {@code definition} n'est jamais lue par le module decision.
 *
 * <p>Une politique porte une portee unique (OPEN-SEC-05) : {@code scopeId} est nul pour {@code
 * PLATFORM}, obligatoire sinon. Aucune suppression physique (R21) : etat {@link PolicyState}.
 * Aucune FK vers identity_db/project_db (references logiques externes).
 */
@Entity
@Table(name = "authorization_policy")
@Getter
@Setter
@NoArgsConstructor
public class AuthorizationPolicy {

  @Id
  @Column(name = "id", nullable = false, updatable = false)
  private UUID id;

  @Column(name = "code", nullable = false, unique = true, length = 128)
  private String code;

  @Column(name = "name", nullable = false, length = 128)
  private String name;

  @Column(name = "description", length = 1024)
  private String description;

  /**
   * Definition de la regle, opaque au MVP (DEC-POLICY-01) : conservee telle quelle, non
   * interpretee.
   */
  @Column(name = "definition")
  private String definition;

  @Column(name = "priority", nullable = false)
  private int priority;

  @Enumerated(EnumType.STRING)
  @Column(name = "scope_type", nullable = false, length = 16)
  private ScopeType scopeType;

  @Column(name = "scope_id", length = 128)
  private String scopeId;

  @Enumerated(EnumType.STRING)
  @Column(name = "state", nullable = false, length = 16)
  private PolicyState state;

  @Version
  @Column(name = "version", nullable = false)
  private Long version;

  @Column(name = "created_at", nullable = false, updatable = false)
  private Instant createdAt;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Builder
  public AuthorizationPolicy(
      UUID id,
      String code,
      String name,
      String description,
      String definition,
      int priority,
      ScopeType scopeType,
      String scopeId,
      PolicyState state,
      Long version,
      Instant createdAt,
      Instant updatedAt) {
    this.id = id;
    this.code = code;
    this.name = name;
    this.description = description;
    this.definition = definition;
    this.priority = priority;
    this.scopeType = scopeType;
    this.scopeId = scopeId;
    this.state = state;
    this.version = version;
    this.createdAt = createdAt;
    this.updatedAt = updatedAt;
  }
}
