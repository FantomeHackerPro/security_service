package fr.ece.security_service.policy.repository;

import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.policy.entities.AuthorizationPolicy;
import fr.ece.security_service.policy.entities.PolicyState;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/**
 * Acces aux politiques (SEC-F-020). Filtrage borne cote serveur (R9) ; aucune requete N+1 (R28).
 */
public interface AuthorizationPolicyRepository extends JpaRepository<AuthorizationPolicy, UUID> {

  /**
   * Verifie l'unicite fonctionnelle du code avant creation (courtoisie : filet = contrainte
   * UNIQUE).
   */
  boolean existsByCode(String code);

  /** Resout une politique par son code fonctionnel stable (SEC-F-020). */
  Optional<AuthorizationPolicy> findByCode(String code);

  /** Recherche paginee avec filtre optionnel sur l'etat (R9). */
  @Query(
      """
      select p from AuthorizationPolicy p
      where (:state is null or p.state = :state)
      """)
  Page<AuthorizationPolicy> search(@Param("state") PolicyState state, Pageable pageable);

  /**
   * Politiques applicables a une cible (DEC-S8-03) : etat donne, et portee {@code PLATFORM} ou
   * identique a la portee demandee. Le tri deterministe d'application est applique par le moteur.
   */
  @Query(
      """
      select p from AuthorizationPolicy p
      where p.state = :state
        and (p.scopeType = :platform or (p.scopeType = :scopeType and p.scopeId = :scopeId))
      """)
  List<AuthorizationPolicy> findApplicable(
      @Param("state") PolicyState state,
      @Param("platform") ScopeType platform,
      @Param("scopeType") ScopeType scopeType,
      @Param("scopeId") String scopeId);
}
