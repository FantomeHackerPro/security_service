package fr.ece.security_service.policy.services.providers;

import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.configs.DuplicateResourceException;
import fr.ece.security_service.configs.InvalidRequestException;
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.policy.dtos.request.PolicyCreateRequest;
import fr.ece.security_service.policy.dtos.request.PolicyUpdateRequest;
import fr.ece.security_service.policy.dtos.response.PolicyResponse;
import fr.ece.security_service.policy.entities.AuthorizationPolicy;
import fr.ece.security_service.policy.entities.PolicyState;
import fr.ece.security_service.policy.mapper.PolicyMapper;
import fr.ece.security_service.policy.repository.AuthorizationPolicyRepository;
import fr.ece.security_service.policy.services.PolicyService;
import java.time.Clock;
import java.time.Instant;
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

/**
 * Implementation de l'administration des politiques (SEC-F-020, SEC-F-019). Transactions courtes
 * (R7) ; lecture bornee (R9) ; aucune suppression physique (R21) ; chaque mutation est journalisee
 * via l'interface {@code AuditService} (R5). La {@code definition} est validee a l'ecriture (400 si
 * non vide et invalide, DEC-S8-01) ; son interpretation appartient au moteur d'evaluation ({@code
 * PolicyEvaluationServiceProvider}). Une politique porte une portee unique (OPEN-SEC-05) : {@code
 * scopeId} nul pour {@code PLATFORM}, obligatoire sinon (R16).
 */
@Service
public class PolicyServiceProvider implements PolicyService {

  private static final int MIN_PAGE_SIZE = 1;
  private static final int MAX_PAGE_SIZE = 100;
  private static final int DEFAULT_PAGE_SIZE = 20;

  private final AuthorizationPolicyRepository repository;
  private final PolicyMapper mapper;
  private final AuditService auditService;
  private final PolicyDefinitionParser definitionParser;
  private final Clock clock;

  public PolicyServiceProvider(
      AuthorizationPolicyRepository repository,
      PolicyMapper mapper,
      AuditService auditService,
      PolicyDefinitionParser definitionParser,
      Clock clock) {
    this.repository = repository;
    this.mapper = mapper;
    this.auditService = auditService;
    this.definitionParser = definitionParser;
    this.clock = clock;
  }

  @Override
  @Transactional
  public PolicyResponse create(PolicyCreateRequest request, String actorId) {
    Objects.requireNonNull(request, "request");
    if (repository.existsByCode(request.code())) {
      throw new DuplicateResourceException("Politique deja existante: " + request.code());
    }
    definitionParser.validate(request.definition());
    ScopeType scopeType = effectiveScopeType(request.scopeType());
    String scopeId = normalizeScopeId(scopeType, request.scopeId());
    Instant now = clock.instant();
    AuthorizationPolicy entity =
        AuthorizationPolicy.builder()
            .id(UUID.randomUUID())
            .code(request.code())
            .name(request.name())
            .description(request.description())
            .definition(request.definition())
            .priority(request.priority() == null ? 0 : request.priority())
            .scopeType(scopeType)
            .scopeId(scopeId)
            .state(PolicyState.DRAFT)
            .createdAt(now)
            .updatedAt(now)
            .build();
    AuthorizationPolicy saved = repository.save(entity);
    record(ChangeType.CREATION, saved, null, stateOf(saved), actorId);
    return mapper.toResponse(saved);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<PolicyResponse> findAll(int page, int size, PolicyState state) {
    Pageable pageable = pageable(page, size, "code");
    Page<AuthorizationPolicy> result = repository.search(state, pageable);
    List<PolicyResponse> content = result.getContent().stream().map(mapper::toResponse).toList();
    return new PagedResponse<>(
        content,
        result.getNumber(),
        result.getSize(),
        result.getTotalElements(),
        result.getTotalPages());
  }

  @Override
  @Transactional(readOnly = true)
  public PolicyResponse findById(UUID id) {
    return mapper.toResponse(load(id));
  }

  @Override
  @Transactional
  public PolicyResponse update(UUID id, PolicyUpdateRequest request, String actorId) {
    Objects.requireNonNull(request, "request");
    AuthorizationPolicy entity = load(id);
    definitionParser.validate(request.definition());
    ScopeType scopeType = effectiveScopeType(request.scopeType());
    String scopeId = normalizeScopeId(scopeType, request.scopeId());
    Map<String, Object> before = stateOf(entity);
    entity.setName(request.name());
    entity.setDescription(request.description());
    entity.setDefinition(request.definition());
    entity.setPriority(request.priority() == null ? 0 : request.priority());
    entity.setScopeType(scopeType);
    entity.setScopeId(scopeId);
    entity.setUpdatedAt(clock.instant());
    AuthorizationPolicy saved = repository.save(entity);
    record(ChangeType.UPDATE, saved, before, stateOf(saved), actorId);
    return mapper.toResponse(saved);
  }

  @Override
  @Transactional
  public PolicyResponse changeState(UUID id, PolicyState state, String actorId) {
    Objects.requireNonNull(state, "state");
    AuthorizationPolicy entity = load(id);
    Map<String, Object> before = stateOf(entity);
    entity.setState(state);
    entity.setUpdatedAt(clock.instant());
    AuthorizationPolicy saved = repository.save(entity);
    ChangeType changeType =
        state == PolicyState.INACTIVE ? ChangeType.DEACTIVATION : ChangeType.UPDATE;
    record(changeType, saved, before, stateOf(saved), actorId);
    return mapper.toResponse(saved);
  }

  private AuthorizationPolicy load(UUID id) {
    Objects.requireNonNull(id, "id");
    return repository
        .findById(id)
        .orElseThrow(() -> new ResourceNotFoundException("Politique introuvable: " + id));
  }

  private ScopeType effectiveScopeType(ScopeType scopeType) {
    return scopeType == null ? ScopeType.PLATFORM : scopeType;
  }

  /**
   * Coherence de portee (OPEN-SEC-05, R16) : {@code PLATFORM} n'accepte pas de {@code scopeId} ;
   * {@code ORGANIZATION}/{@code PROJECT} l'exigent. Toute incoherence -> 400, jamais stockee.
   */
  private String normalizeScopeId(ScopeType scopeType, String scopeId) {
    if (scopeType == ScopeType.PLATFORM) {
      if (scopeId != null && !scopeId.isBlank()) {
        throw new InvalidRequestException("PLATFORM ne porte pas de scopeId");
      }
      return null;
    }
    if (scopeId == null || scopeId.isBlank()) {
      throw new InvalidRequestException(scopeType + " exige un scopeId");
    }
    return scopeId;
  }

  private void record(
      ChangeType changeType,
      AuthorizationPolicy policy,
      Map<String, Object> before,
      Map<String, Object> after,
      String actorId) {
    auditService.recordChange(
        new SecurityChangeAuditCommand(
            changeType,
            AuditTargetType.POLICY,
            policy.getId().toString(),
            policy.getScopeType(),
            policy.getScopeId(),
            actorId,
            null,
            before,
            after,
            null));
  }

  private Map<String, Object> stateOf(AuthorizationPolicy policy) {
    Map<String, Object> state = new LinkedHashMap<>();
    state.put("code", policy.getCode());
    state.put("name", policy.getName());
    state.put("description", policy.getDescription());
    state.put("definition", policy.getDefinition());
    state.put("priority", policy.getPriority());
    state.put("scopeType", policy.getScopeType() == null ? null : policy.getScopeType().name());
    state.put("scopeId", policy.getScopeId());
    state.put("state", policy.getState() == null ? null : policy.getState().name());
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
