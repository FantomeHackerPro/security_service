package fr.ece.security_service.assignment.repository;

import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import fr.ece.security_service.enums.ScopeType;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/**
 * Acces aux affectations de roles. Filtrage borne cote serveur; l'idempotence s'appuie sur {@code
 * findExisting}; les droits effectifs d'un acteur s'appuient sur {@code findEffective} (portee
 * cible + portee globale PLATFORM). Aucune requete N+1.
 */
public interface SubjectRoleAssignmentRepository
    extends JpaRepository<SubjectRoleAssignment, UUID> {

  /**
   * Affectation precise (acteur, role, portee), support de l'idempotence. Le predicat gere
   * explicitement le {@code scope_id} nul de la portee PLATFORM.
   */
  @Query(
      """
      select a from SubjectRoleAssignment a
      where a.subjectId = :subjectId
        and a.roleId = :roleId
        and a.scopeType = :scopeType
        and ((:scopeId is null and a.scopeId is null) or a.scopeId = :scopeId)
      """)
  Optional<SubjectRoleAssignment> findExisting(
      @Param("subjectId") String subjectId,
      @Param("roleId") UUID roleId,
      @Param("scopeType") ScopeType scopeType,
      @Param("scopeId") String scopeId);

  /**
   * Affectations actives contribuant aux droits effectifs d'un acteur pour une portee cible: la
   * portee globale {@code PLATFORM} et la portee strictement identique a la cible.
   */
  @Query(
      """
      select a from SubjectRoleAssignment a
      where a.subjectId = :subjectId
        and a.state = :activeState
        and (a.scopeType = :platform
             or (a.scopeType = :scopeType and a.scopeId = :scopeId))
      """)
  List<SubjectRoleAssignment> findEffective(
      @Param("subjectId") String subjectId,
      @Param("scopeType") ScopeType scopeType,
      @Param("scopeId") String scopeId,
      @Param("platform") ScopeType platform,
      @Param("activeState") AssignmentState activeState);

  /** Sujets distincts avec une affectation active du role donne (toutes portees). */
  @Query(
      """
      select distinct a.subjectId from SubjectRoleAssignment a
      where a.roleId = :roleId and a.state = :state
      """)
  List<String> findDistinctSubjectIdsByRoleIdAndState(
      @Param("roleId") UUID roleId, @Param("state") AssignmentState state);

  /** Sujets distincts avec au moins une affectation active (toutes portees). */
  @Query(
      """
      select distinct a.subjectId from SubjectRoleAssignment a
      where a.state = :state
      """)
  List<String> findDistinctSubjectIdsByState(@Param("state") AssignmentState state);

  /** Recherche paginee avec filtres optionnels. */
  @Query(
      """
      select a from SubjectRoleAssignment a
      where (:subjectId is null or a.subjectId = :subjectId)
        and (:scopeType is null or a.scopeType = :scopeType)
        and (:scopeId is null or a.scopeId = :scopeId)
        and (:state is null or a.state = :state)
      """)
  Page<SubjectRoleAssignment> search(
      @Param("subjectId") String subjectId,
      @Param("scopeType") ScopeType scopeType,
      @Param("scopeId") String scopeId,
      @Param("state") AssignmentState state,
      Pageable pageable);
}
