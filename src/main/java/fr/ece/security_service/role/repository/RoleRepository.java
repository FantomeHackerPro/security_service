package fr.ece.security_service.role.repository;

import fr.ece.security_service.role.entities.Role;
import fr.ece.security_service.role.entities.RoleState;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Acces aux roles (SEC-F-001). Filtrage borne cote serveur (R9) ; aucune requete N+1 (R28). */
public interface RoleRepository extends JpaRepository<Role, UUID> {

  /**
   * Verifie l'unicite fonctionnelle du code avant creation (courtoisie : filet = contrainte
   * UNIQUE).
   */
  boolean existsByCode(String code);

  /** Resout un role par son code fonctionnel stable (SEC-F-003/004, R5). */
  Optional<Role> findByCode(String code);

  /** Recherche paginee avec filtre optionnel sur l'etat (R9). */
  @Query(
      """
      select r from Role r
      where (:state is null or r.state = :state)
      """)
  Page<Role> search(@Param("state") RoleState state, Pageable pageable);
}
