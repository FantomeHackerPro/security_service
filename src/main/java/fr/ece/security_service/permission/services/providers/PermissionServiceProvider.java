package fr.ece.security_service.permission.services.providers;

import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.configs.DuplicateResourceException;
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.permission.dtos.request.PermissionCreateRequest;
import fr.ece.security_service.permission.dtos.request.PermissionUpdateRequest;
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.Permission;
import fr.ece.security_service.permission.entities.PermissionState;
import fr.ece.security_service.permission.mapper.PermissionMapper;
import fr.ece.security_service.permission.repository.PermissionRepository;
import fr.ece.security_service.permission.services.PermissionService;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/**
 * Implementation du catalogue de permissions (SEC-F-002). Transactions courtes (R7) ; lecture
 * bornee (R9) ; aucune suppression physique (R21) ; toute mutation est journalisee via l'interface
 * {@code AuditService} du module audit (R5, SEC-F-019).
 */
@Service
public class PermissionServiceProvider implements PermissionService {

  private static final int MIN_PAGE_SIZE = 1;
  private static final int MAX_PAGE_SIZE = 100;
  private static final int DEFAULT_PAGE_SIZE = 20;

  private final PermissionRepository repository;
  private final PermissionMapper mapper;
  private final AuditService auditService;
  private final Clock clock;

  public PermissionServiceProvider(
      PermissionRepository repository,
      PermissionMapper mapper,
      AuditService auditService,
      Clock clock) {
    this.repository = repository;
    this.mapper = mapper;
    this.auditService = auditService;
    this.clock = clock;
  }

  @Override
  @Transactional
  public PermissionResponse create(PermissionCreateRequest request, String actorId) {
    Objects.requireNonNull(request, "request");
    if (repository.existsByCode(request.code())) {
      throw new DuplicateResourceException("Permission deja existante: " + request.code());
    }
    Instant now = clock.instant();
    Permission entity =
        Permission.builder()
            .id(UUID.randomUUID())
            .code(request.code())
            .domain(request.domain())
            .action(request.action())
            .resource(request.resource())
            .description(request.description())
            .criticality(request.criticality())
            .ownerOnly(request.ownerOnly())
            .state(PermissionState.ACTIVE)
            .createdAt(now)
            .updatedAt(now)
            .build();
    Permission saved = repository.save(entity);
    record(ChangeType.CREATION, saved, null, actorId);
    return mapper.toResponse(saved);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<PermissionResponse> findAll(
      int page, int size, String domain, PermissionState state) {
    Pageable pageable = pageable(page, size, "code");
    Page<Permission> result = repository.search(normalize(domain), state, pageable);
    List<PermissionResponse> content =
        result.getContent().stream().map(mapper::toResponse).toList();
    return toPagedResponse(result, content);
  }

  @Override
  @Transactional(readOnly = true)
  public PermissionResponse findById(UUID id) {
    return mapper.toResponse(load(id));
  }

  @Override
  @Transactional(readOnly = true)
  public PermissionResponse findByCode(String code) {
    Objects.requireNonNull(code, "code");
    return repository
        .findByCode(code)
        .map(mapper::toResponse)
        .orElseThrow(() -> new ResourceNotFoundException("Permission introuvable: " + code));
  }

  @Override
  @Transactional(readOnly = true)
  public List<PermissionResponse> findAllByIds(Collection<UUID> ids) {
    Objects.requireNonNull(ids, "ids");
    if (ids.isEmpty()) {
      return List.of();
    }
    return repository.findAllById(ids).stream().map(mapper::toResponse).toList();
  }

  @Override
  @Transactional
  public PermissionResponse update(UUID id, PermissionUpdateRequest request, String actorId) {
    Objects.requireNonNull(request, "request");
    Permission entity = load(id);
    Map<String, Object> before = stateOf(entity);
    entity.setResource(request.resource());
    entity.setDescription(request.description());
    entity.setCriticality(request.criticality());
    entity.setOwnerOnly(request.ownerOnly());
    entity.setUpdatedAt(clock.instant());
    Permission saved = repository.save(entity);
    record(ChangeType.UPDATE, saved, before, actorId);
    return mapper.toResponse(saved);
  }

  @Override
  @Transactional
  public PermissionResponse changeState(UUID id, PermissionState state, String actorId) {
    Objects.requireNonNull(state, "state");
    Permission entity = load(id);
    Map<String, Object> before = stateOf(entity);
    entity.setState(state);
    entity.setUpdatedAt(clock.instant());
    Permission saved = repository.save(entity);
    ChangeType changeType =
        state == PermissionState.INACTIVE ? ChangeType.DEACTIVATION : ChangeType.UPDATE;
    record(changeType, saved, before, actorId);
    return mapper.toResponse(saved);
  }

  private Permission load(UUID id) {
    Objects.requireNonNull(id, "id");
    return repository
        .findById(id)
        .orElseThrow(() -> new ResourceNotFoundException("Permission introuvable: " + id));
  }

  private void record(
      ChangeType changeType, Permission permission, Map<String, Object> before, String actorId) {
    auditService.recordChange(
        new SecurityChangeAuditCommand(
            changeType,
            AuditTargetType.PERMISSION,
            permission.getId() == null ? null : permission.getId().toString(),
            null,
            null,
            actorId,
            null,
            before,
            stateOf(permission),
            null));
  }

  private Map<String, Object> stateOf(Permission permission) {
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("code", permission.getCode());
    state.put("domain", permission.getDomain());
    state.put("action", permission.getAction());
    state.put("resource", permission.getResource());
    state.put("description", permission.getDescription());
    state.put(
        "criticality",
        permission.getCriticality() == null ? null : permission.getCriticality().name());
    state.put("ownerOnly", permission.isOwnerOnly());
    state.put("state", permission.getState() == null ? null : permission.getState().name());
    return state;
  }

  private String normalize(String value) {
    return StringUtils.hasText(value) ? value.trim() : null;
  }

  private Pageable pageable(int page, int size, String sortProperty) {
    if (page < 0) {
      throw new IllegalArgumentException("page must be >= 0");
    }
    int boundedSize = size < MIN_PAGE_SIZE ? DEFAULT_PAGE_SIZE : Math.min(size, MAX_PAGE_SIZE);
    return PageRequest.of(page, boundedSize, Sort.by(Sort.Direction.ASC, sortProperty));
  }

  private <T> PagedResponse<T> toPagedResponse(Page<?> result, List<T> content) {
    return new PagedResponse<>(
        content,
        result.getNumber(),
        result.getSize(),
        result.getTotalElements(),
        result.getTotalPages());
  }
}
