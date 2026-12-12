package fr.ece.security_service.role.services.providers;

import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.configs.DuplicateResourceException;
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.services.PermissionService;
import fr.ece.security_service.role.dtos.request.RoleCreateRequest;
import fr.ece.security_service.role.dtos.request.RoleUpdateRequest;
import fr.ece.security_service.role.dtos.response.RolePermissionsResponse;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.entities.Role;
import fr.ece.security_service.role.entities.RolePermission;
import fr.ece.security_service.role.entities.RoleState;
import fr.ece.security_service.role.mapper.RoleMapper;
import fr.ece.security_service.role.repository.RolePermissionRepository;
import fr.ece.security_service.role.repository.RoleRepository;
import fr.ece.security_service.role.services.RoleService;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Implementation de la gestion des roles. Transactions courtes; lecture bornee; aucune suppression
 * physique; chaque mutation est journalisee via l'interface {@code AuditService}; les permissions
 * sont resolues via l'interface {@code PermissionService}. Le controle des privileges de l'acteur
 * est differe a l'assignation des roles.
 */
@Service
public class RoleServiceProvider implements RoleService {

  private static final int MIN_PAGE_SIZE = 1;
  private static final int MAX_PAGE_SIZE = 100;
  private static final int DEFAULT_PAGE_SIZE = 20;

  private final RoleRepository repository;
  private final RolePermissionRepository rolePermissionRepository;
  private final RoleMapper mapper;
  private final PermissionService permissionService;
  private final AuditService auditService;
  private final Clock clock;
  private final org.springframework.context.ApplicationEventPublisher eventPublisher;

  public RoleServiceProvider(
      RoleRepository repository,
      RolePermissionRepository rolePermissionRepository,
      RoleMapper mapper,
      PermissionService permissionService,
      AuditService auditService,
      Clock clock,
      org.springframework.context.ApplicationEventPublisher eventPublisher) {
    this.repository = repository;
    this.rolePermissionRepository = rolePermissionRepository;
    this.mapper = mapper;
    this.permissionService = permissionService;
    this.auditService = auditService;
    this.clock = clock;
    this.eventPublisher = eventPublisher;
  }

  @Override
  @Transactional
  public RoleResponse create(RoleCreateRequest request, String actorId) {
    Objects.requireNonNull(request, "request");
    if (repository.existsByCode(request.code())) {
      throw new DuplicateResourceException("Role deja existant: " + request.code());
    }
    Instant now = clock.instant();
    Role entity =
        Role.builder()
            .id(UUID.randomUUID())
            .code(request.code())
            .name(request.name())
            .description(request.description())
            .state(RoleState.ACTIVE)
            .createdAt(now)
            .updatedAt(now)
            .build();
    Role saved = repository.save(entity);
    record(ChangeType.CREATION, saved.getId(), null, stateOf(saved), actorId);
    return mapper.toResponse(saved);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<RoleResponse> findAll(int page, int size, RoleState state) {
    Pageable pageable = pageable(page, size, "code");
    Page<Role> result = repository.search(state, pageable);
    List<RoleResponse> content = result.getContent().stream().map(mapper::toResponse).toList();
    return new PagedResponse<>(
        content,
        result.getNumber(),
        result.getSize(),
        result.getTotalElements(),
        result.getTotalPages());
  }

  @Override
  @Transactional(readOnly = true)
  public RoleResponse findById(UUID id) {
    return mapper.toResponse(load(id));
  }

  @Override
  @Transactional(readOnly = true)
  public RoleResponse findByCode(String code) {
    Objects.requireNonNull(code, "code");
    return repository
        .findByCode(code)
        .map(mapper::toResponse)
        .orElseThrow(() -> new ResourceNotFoundException("Role introuvable: " + code));
  }

  @Override
  @Transactional(readOnly = true)
  public List<RoleResponse> findAllByIds(Collection<UUID> ids) {
    Objects.requireNonNull(ids, "ids");
    if (ids.isEmpty()) {
      return List.of();
    }
    return repository.findAllById(ids).stream().map(mapper::toResponse).toList();
  }

  @Override
  @Transactional
  public RoleResponse update(UUID id, RoleUpdateRequest request, String actorId) {
    Objects.requireNonNull(request, "request");
    Role entity = load(id);
    Map<String, Object> before = stateOf(entity);
    entity.setName(request.name());
    entity.setDescription(request.description());
    entity.setUpdatedAt(clock.instant());
    Role saved = repository.save(entity);
    record(ChangeType.UPDATE, saved.getId(), before, stateOf(saved), actorId);
    return mapper.toResponse(saved);
  }

  @Override
  @Transactional
  public RoleResponse changeState(UUID id, RoleState state, String actorId) {
    Objects.requireNonNull(state, "state");
    Role entity = load(id);
    Map<String, Object> before = stateOf(entity);
    entity.setState(state);
    entity.setUpdatedAt(clock.instant());
    Role saved = repository.save(entity);
    ChangeType changeType =
        state == RoleState.INACTIVE ? ChangeType.DEACTIVATION : ChangeType.UPDATE;
    record(changeType, saved.getId(), before, stateOf(saved), actorId);
    eventPublisher.publishEvent(
        new fr.ece.security_service.integration.identity.events.RolePermissionsChangedEvent(
            saved.getId()));
    return mapper.toResponse(saved);
  }

  @Override
  @Transactional(readOnly = true)
  public RolePermissionsResponse findPermissions(UUID id) {
    Role role = load(id);
    return new RolePermissionsResponse(role.getId(), currentCodes(role.getId()));
  }

  @Override
  @Transactional(readOnly = true)
  public Map<UUID, List<String>> findPermissionCodesByRoleIds(Collection<UUID> roleIds) {
    Objects.requireNonNull(roleIds, "roleIds");
    if (roleIds.isEmpty()) {
      return Map.of();
    }
    List<RolePermission> links = rolePermissionRepository.findByRoleIdIn(roleIds);
    Map<UUID, String> codeById =
        permissionService
            .findAllByIds(links.stream().map(RolePermission::getPermissionId).distinct().toList())
            .stream()
            .collect(Collectors.toMap(PermissionResponse::id, PermissionResponse::code));
    Map<UUID, List<String>> result = new LinkedHashMap<>();
    roleIds.forEach(roleId -> result.put(roleId, new ArrayList<>()));
    for (RolePermission link : links) {
      String code = codeById.get(link.getPermissionId());
      if (code != null) {
        result.get(link.getRoleId()).add(code);
      }
    }
    result.replaceAll((roleId, codes) -> codes.stream().sorted().toList());
    return result;
  }

  @Override
  @Transactional
  public RolePermissionsResponse grantPermission(UUID id, String permissionCode, String actorId) {
    Objects.requireNonNull(permissionCode, "permissionCode");
    Role role = load(id);
    PermissionResponse permission = permissionService.findByCode(permissionCode);
    boolean alreadyLinked =
        rolePermissionRepository
            .findByRoleIdAndPermissionId(role.getId(), permission.id())
            .isPresent();
    if (alreadyLinked) {
      // Idempotence: aucun doublon, aucun nouvel audit.
      return new RolePermissionsResponse(role.getId(), currentCodes(role.getId()));
    }
    rolePermissionRepository.save(
        RolePermission.builder()
            .id(UUID.randomUUID())
            .roleId(role.getId())
            .permissionId(permission.id())
            .grantedBy(actorId)
            .grantedAt(clock.instant())
            .build());
    record(
        ChangeType.ASSIGNMENT,
        role.getId(),
        null,
        permissionState(permission.code(), role),
        actorId);
    eventPublisher.publishEvent(
        new fr.ece.security_service.integration.identity.events.RolePermissionsChangedEvent(
            role.getId()));
    return new RolePermissionsResponse(role.getId(), currentCodes(role.getId()));
  }

  @Override
  @Transactional
  public RolePermissionsResponse revokePermission(UUID id, String permissionCode, String actorId) {
    Objects.requireNonNull(permissionCode, "permissionCode");
    Role role = load(id);
    PermissionResponse permission = permissionService.findByCode(permissionCode);
    RolePermission link =
        rolePermissionRepository
            .findByRoleIdAndPermissionId(role.getId(), permission.id())
            .orElse(null);
    if (link == null) {
      // Idempotence: rien a revoquer, aucun nouvel audit.
      return new RolePermissionsResponse(role.getId(), currentCodes(role.getId()));
    }
    rolePermissionRepository.delete(link);
    record(
        ChangeType.REVOCATION,
        role.getId(),
        permissionState(permission.code(), role),
        null,
        actorId);
    eventPublisher.publishEvent(
        new fr.ece.security_service.integration.identity.events.RolePermissionsChangedEvent(
            role.getId()));
    return new RolePermissionsResponse(role.getId(), currentCodes(role.getId()));
  }

  private Role load(UUID id) {
    Objects.requireNonNull(id, "id");
    return repository
        .findById(id)
        .orElseThrow(() -> new ResourceNotFoundException("Role introuvable: " + id));
  }

  private List<String> currentCodes(UUID roleId) {
    List<UUID> permissionIds =
        rolePermissionRepository.findByRoleId(roleId).stream()
            .map(RolePermission::getPermissionId)
            .toList();
    return permissionService.findAllByIds(permissionIds).stream()
        .map(PermissionResponse::code)
        .sorted()
        .toList();
  }

  private void record(
      ChangeType changeType,
      UUID targetId,
      Map<String, Object> before,
      Map<String, Object> after,
      String actorId) {
    auditService.recordChange(
        new SecurityChangeAuditCommand(
            changeType,
            AuditTargetType.ROLE,
            targetId.toString(),
            null,
            null,
            actorId,
            null,
            before,
            after,
            null));
  }

  private Map<String, Object> stateOf(Role role) {
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("code", role.getCode());
    state.put("name", role.getName());
    state.put("description", role.getDescription());
    state.put("state", role.getState() == null ? null : role.getState().name());
    return state;
  }

  private Map<String, Object> permissionState(String permissionCode, Role role) {
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("roleCode", role.getCode());
    state.put("permissionCode", permissionCode);
    return state;
  }

  private Pageable pageable(int page, int size, String sortProperty) {
    if (page < 0) {
      throw new IllegalArgumentException("page must be >= 0");
    }
    int boundedSize = size < MIN_PAGE_SIZE ? DEFAULT_PAGE_SIZE : Math.min(size, MAX_PAGE_SIZE);
    return PageRequest.of(page, boundedSize, Sort.by(Sort.Direction.ASC, sortProperty));
  }
}
