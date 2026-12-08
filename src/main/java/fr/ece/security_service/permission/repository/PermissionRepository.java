package fr.ece.security_service.permission.repository;

import fr.ece.security_service.permission.entities.Permission;
import fr.ece.security_service.permission.entities.PermissionState;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/**
 * Acces aux permissions (SEC-F-002). Filtrage borne cote serveur (R9) ; aucune requete N+1 (R28).
 */
public interface PermissionRepository extends JpaRepository<Permission, UUID> {

  /**
   * Verifie l'unicite fonctionnelle du code avant creation (courtoisie : filet = contrainte
   * UNIQUE).
   */
  boolean existsByCode(String code);

  /** Resout une permission par son code fonctionnel stable (R5, SEC-F-003). */
  Optional<Permission> findByCode(String code);

  /** Recherche paginee avec filtres optionnels sur le domaine et l'etat (R9). */
  @Query(
      """
      select p from Permission p
      where (:domain is null or p.domain = :domain)
        and (:state is null or p.state = :state)
      """)
  Page<Permission> search(
      @Param("domain") String domain, @Param("state") PermissionState state, Pageable pageable);
}
