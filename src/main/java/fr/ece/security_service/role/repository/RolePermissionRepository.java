package fr.ece.security_service.role.repository;

import fr.ece.security_service.role.entities.RolePermission;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Acces aux associations role ↔ permission. Les operations d'affectation/revocation sont
 * idempotentes: la lecture d'une association existante precede toute ecriture.
 */
public interface RolePermissionRepository extends JpaRepository<RolePermission, UUID> {

  /** Associations d'un role (bornees par le nombre de permissions du catalogue). */
  List<RolePermission> findByRoleId(UUID roleId);

  /** Associations de plusieurs roles en une requete (droits effectifs). */
  List<RolePermission> findByRoleIdIn(Collection<UUID> roleIds);

  /** Association precise, support de l'idempotence. */
  Optional<RolePermission> findByRoleIdAndPermissionId(UUID roleId, UUID permissionId);
}
