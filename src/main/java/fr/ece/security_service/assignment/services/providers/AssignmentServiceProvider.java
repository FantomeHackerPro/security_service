package fr.ece.security_service.assignment.services.providers;

import fr.ece.security_service.assignment.dtos.request.RoleAssignmentCreateRequest;
import fr.ece.security_service.assignment.dtos.response.AssignmentResponse;
import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import fr.ece.security_service.assignment.mapper.AssignmentMapper;
import fr.ece.security_service.assignment.repository.SubjectRoleAssignmentRepository;
import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.configs.InvalidRequestException;
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.services.RoleService;
import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Implementation de la gestion des affectations. Transactions courtes ; lecture bornee ; aucune
 * suppression physique ; chaque mutation est journalisee via l'interface {@code AuditService}. Le
 * role et ses permissions sont resolus via l'interface {@code RoleService}. Anti-escalade et
 * protection Owner : un acteur ne peut affecter/retirer une affectation que si toutes les
 * permissions du role sont incluses dans ses droits effectifs a la portee visee.
 */
@Service
public class AssignmentServiceProvider implements AssignmentService {

  private static final int MIN_PAGE_SIZE = 1;
  private static final int MAX_PAGE_SIZE = 100;
  private static final int DEFAULT_PAGE_SIZE = 20;

  private final SubjectRoleAssignmentRepository repository;
  private final RoleService roleService;
  private final AssignmentMapper mapper;
  private final AuditService auditService;
  private final Clock clock;
  private final org.springframework.context.ApplicationEventPublisher eventPublisher;

  public AssignmentServiceProvider(
      SubjectRoleAssignmentRepository repository,
      RoleService roleService,
      AssignmentMapper mapper,
      AuditService auditService,
      Clock clock,
      org.springframework.context.ApplicationEventPublisher eventPublisher) {
    this.repository = repository;
    this.roleService = roleService;
    this.mapper = mapper;
    this.auditService = auditService;
    this.clock = clock;
    this.eventPublisher = eventPublisher;
  }

  @Override
  @Transactional
  public AssignmentResponse create(RoleAssignmentCreateRequest request, String actorId) {
    Objects.requireNonNull(request, "request");
    String scopeId = normalizeScopeId(request.scopeType(), request.scopeId());
    RoleResponse role = roleService.findByCode(request.roleCode());
    assertActorHolds(actorId, request.scopeType(), scopeId, role);
    SubjectRoleAssignment existing =
        repository
            .findExisting(request.subjectId(), role.id(), request.scopeType(), scopeId)
            .orElse(null);
    if (existing != null && existing.getState() == AssignmentState.ACTIVE) {
      // Idempotence: aucun doublon, aucun nouvel audit.
      return mapper.toResponse(existing, role.code());
    }
    Instant now = clock.instant();
    SubjectRoleAssignment entity =
        existing == null
            ? SubjectRoleAssignment.builder()
                .id(UUID.randomUUID())
                .subjectId(request.subjectId())
                .roleId(role.id())
                .scopeType(request.scopeType())
                .scopeId(scopeId)
                .state(AssignmentState.ACTIVE)
                .validFrom(request.validFrom())
                .validUntil(request.validUntil())
                .grantedBy(actorId)
                .grantedAt(now)
                .createdAt(now)
                .updatedAt(now)
                .build()
            : existing;
    Map<String, Object> before = existing == null ? null : stateOf(existing);
    entity.setState(AssignmentState.ACTIVE);
    entity.setUpdatedAt(now);
    SubjectRoleAssignment saved = repository.save(entity);
    record(ChangeType.ASSIGNMENT, saved, role.code(), before, stateOf(saved), actorId);
    eventPublisher.publishEvent(
        new fr.ece.security_service.integration.identity.events.SubjectPermissionsChangedEvent(
            request.subjectId()));
    return mapper.toResponse(saved, role.code());
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<AssignmentResponse> findAll(
      int page,
      int size,
      String subjectId,
      ScopeType scopeType,
      String scopeId,
      AssignmentState state) {
    Pageable pageable = pageable(page, size, "createdAt");
    Page<SubjectRoleAssignment> result =
        repository.search(subjectId, scopeType, scopeId, state, pageable);
    Map<UUID, String> roleCodeById = roleCodes(result.getContent());
    List<AssignmentResponse> content =
        result.getContent().stream()
            .map(
                assignment ->
                    mapper.toResponse(assignment, roleCodeById.get(assignment.getRoleId())))
            .toList();
    return new PagedResponse<>(
        content,
        result.getNumber(),
        result.getSize(),
        result.getTotalElements(),
        result.getTotalPages());
  }

  @Override
  @Transactional(readOnly = true)
  public AssignmentResponse findById(UUID id) {
    SubjectRoleAssignment entity = load(id);
    RoleResponse role = roleService.findById(entity.getRoleId());
    return mapper.toResponse(entity, role.code());
  }

  @Override
  @Transactional
  public AssignmentResponse changeState(UUID id, AssignmentState state, String actorId) {
    Objects.requireNonNull(state, "state");
    SubjectRoleAssignment entity = load(id);
    RoleResponse role = roleService.findById(entity.getRoleId());
    assertActorHolds(actorId, entity.getScopeType(), entity.getScopeId(), role);
    Map<String, Object> before = stateOf(entity);
    entity.setState(state);
    entity.setUpdatedAt(clock.instant());
    SubjectRoleAssignment saved = repository.save(entity);
    ChangeType changeType =
        state == AssignmentState.INACTIVE ? ChangeType.REVOCATION : ChangeType.ASSIGNMENT;
    record(changeType, saved, role.code(), before, stateOf(saved), actorId);
    eventPublisher.publishEvent(
        new fr.ece.security_service.integration.identity.events.SubjectPermissionsChangedEvent(
            entity.getSubjectId()));
    return mapper.toResponse(saved, role.code());
  }

  @Override
  @Transactional(readOnly = true)
  public SubjectEffectiveRightsResponse effectiveRights(
      String subjectId, ScopeType scopeType, String scopeId) {
    if (subjectId == null || subjectId.isBlank()) {
      throw new InvalidRequestException("subjectId est obligatoire");
    }
    if (scopeType == null) {
      throw new InvalidRequestException("scopeType est obligatoire");
    }
    String normalizedScopeId = normalizeScopeId(scopeType, scopeId);
    List<SubjectRoleAssignment> assignments = effective(subjectId, scopeType, normalizedScopeId);
    List<UUID> roleIds =
        assignments.stream().map(SubjectRoleAssignment::getRoleId).distinct().toList();
    List<String> roleCodes =
        roleService.findAllByIds(roleIds).stream()
            .map(RoleResponse::code)
            .sorted()
            .distinct()
            .toList();
    Map<UUID, List<String>> codesByRole = roleService.findPermissionCodesByRoleIds(roleIds);
    List<String> permissionCodes =
        codesByRole.values().stream()
            .flatMap(List::stream)
            .collect(Collectors.toCollection(TreeSet::new))
            .stream()
            .toList();
    return new SubjectEffectiveRightsResponse(
        subjectId, scopeType, normalizedScopeId, roleCodes, permissionCodes);
  }

  @Override
  @Transactional(readOnly = true)
  public List<String> findActiveSubjectIdsByRoleId(UUID roleId) {
    Objects.requireNonNull(roleId, "roleId");
    return repository.findDistinctSubjectIdsByRoleIdAndState(roleId, AssignmentState.ACTIVE);
  }

  @Override
  @Transactional(readOnly = true)
  public List<String> findAllActiveSubjectIds() {
    return repository.findDistinctSubjectIdsByState(AssignmentState.ACTIVE);
  }

  private void assertActorHolds(
      String actorId, ScopeType scopeType, String scopeId, RoleResponse role) {
    Set<String> held = heldPermissionCodes(actorId, scopeType, scopeId);
    List<String> required = roleService.findPermissions(role.id()).permissionCodes();
    if (!held.containsAll(required)) {
      // Anti-escalade et protection Owner: refus d'un droit non detenu.
      throw new AccessDeniedException(
          "L'acteur ne detient pas toutes les permissions du role " + role.code());
    }
  }

  private Set<String> heldPermissionCodes(String actorId, ScopeType scopeType, String scopeId) {
    if (actorId == null || actorId.isBlank()) {
      return Set.of();
    }
    List<UUID> roleIds =
        effective(actorId, scopeType, scopeId).stream()
            .map(SubjectRoleAssignment::getRoleId)
            .distinct()
            .toList();
    if (roleIds.isEmpty()) {
      return Set.of();
    }
    Set<String> held = new HashSet<>();
    roleService.findPermissionCodesByRoleIds(roleIds).values().forEach(held::addAll);
    return held;
  }

  private List<SubjectRoleAssignment> effective(
      String subjectId, ScopeType scopeType, String scopeId) {
    return repository.findEffective(
        subjectId, scopeType, scopeId, ScopeType.PLATFORM, AssignmentState.ACTIVE);
  }

  private Map<UUID, String> roleCodes(List<SubjectRoleAssignment> assignments) {
    List<UUID> roleIds =
        assignments.stream().map(SubjectRoleAssignment::getRoleId).distinct().toList();
    return roleService.findAllByIds(roleIds).stream()
        .collect(Collectors.toMap(RoleResponse::id, RoleResponse::code));
  }

  private SubjectRoleAssignment load(UUID id) {
    Objects.requireNonNull(id, "id");
    return repository
        .findById(id)
        .orElseThrow(() -> new ResourceNotFoundException("Affectation introuvable: " + id));
  }

  private void record(
      ChangeType changeType,
      SubjectRoleAssignment assignment,
      String roleCode,
      Map<String, Object> before,
      Map<String, Object> after,
      String actorId) {
    auditService.recordChange(
        new SecurityChangeAuditCommand(
            changeType,
            AuditTargetType.ASSIGNMENT,
            assignment.getId().toString(),
            assignment.getScopeType(),
            assignment.getScopeId(),
            actorId,
            null,
            before,
            after,
            null));
  }

  private Map<String, Object> stateOf(SubjectRoleAssignment assignment) {
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("subjectId", assignment.getSubjectId());
    state.put("roleId", assignment.getRoleId() == null ? null : assignment.getRoleId().toString());
    state.put(
        "scopeType", assignment.getScopeType() == null ? null : assignment.getScopeType().name());
    state.put("scopeId", assignment.getScopeId());
    state.put("state", assignment.getState() == null ? null : assignment.getState().name());
    return state;
  }

  /**
   * Coherence de la portee: {@code scopeId} nul pour {@code PLATFORM}, obligatoire sinon. Renvoie
   * l'identifiant normalise.
   */
  private String normalizeScopeId(ScopeType scopeType, String scopeId) {
    Objects.requireNonNull(scopeType, "scopeType");
    boolean blank = scopeId == null || scopeId.isBlank();
    if (scopeType == ScopeType.PLATFORM) {
      if (!blank) {
        throw new InvalidRequestException("scopeId doit etre absent pour la portee PLATFORM");
      }
      return null;
    }
    if (blank) {
      throw new InvalidRequestException("scopeId est obligatoire pour la portee " + scopeType);
    }
    return scopeId;
  }

  private Pageable pageable(int page, int size, String sortProperty) {
    if (page < 0) {
      throw new IllegalArgumentException("page must be >= 0");
    }
    int boundedSize = size < MIN_PAGE_SIZE ? DEFAULT_PAGE_SIZE : Math.min(size, MAX_PAGE_SIZE);
    return PageRequest.of(page, boundedSize, Sort.by(Sort.Direction.ASC, sortProperty));
  }
}
