package fr.ece.security_service.audit.services.providers;

import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.dtos.response.AuthorizationDecisionAuditResponse;
import fr.ece.security_service.audit.dtos.response.SecurityChangeAuditResponse;
import fr.ece.security_service.audit.dtos.response.SecuritySignalResponse;
import fr.ece.security_service.audit.entities.AuthorizationDecisionAudit;
import fr.ece.security_service.audit.entities.SecurityChangeAudit;
import fr.ece.security_service.audit.entities.SecuritySignalType;
import fr.ece.security_service.audit.events.SecuritySignalPublishedEvent;
import fr.ece.security_service.audit.mapper.AuthorizationDecisionAuditMapper;
import fr.ece.security_service.audit.mapper.SecurityChangeAuditMapper;
import fr.ece.security_service.audit.repository.AuthorizationDecisionAuditRepository;
import fr.ece.security_service.audit.repository.SecurityChangeAuditRepository;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.configs.CorrelationIdFilter;
import fr.ece.security_service.enums.Decision;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/**
 * Implementation du service d'audit. Transactions courtes, sans appel reseau ; ecriture append-only
 * ; consultation bornee.
 */
@Service
public class AuditServiceProvider implements AuditService {

  private static final int MIN_PAGE_SIZE = 1;
  private static final int MAX_PAGE_SIZE = 100;
  private static final int DEFAULT_PAGE_SIZE = 20;

  /**
   * Ordre du flux federe: du plus recent au plus ancien, tie-break deterministe par identifiant.
   */
  private static final Comparator<SecuritySignalResponse> SIGNAL_ORDER =
      Comparator.comparing(SecuritySignalResponse::occurredAt)
          .thenComparing(SecuritySignalResponse::id)
          .reversed();

  private final SecurityChangeAuditRepository changeRepository;
  private final AuthorizationDecisionAuditRepository decisionRepository;
  private final SecurityChangeAuditMapper changeMapper;
  private final AuthorizationDecisionAuditMapper decisionMapper;
  private final AuditSanitizer sanitizer;
  private final Clock clock;
  private final ApplicationEventPublisher eventPublisher;

  public AuditServiceProvider(
      SecurityChangeAuditRepository changeRepository,
      AuthorizationDecisionAuditRepository decisionRepository,
      SecurityChangeAuditMapper changeMapper,
      AuthorizationDecisionAuditMapper decisionMapper,
      AuditSanitizer sanitizer,
      Clock clock,
      ApplicationEventPublisher eventPublisher) {
    this.changeRepository = changeRepository;
    this.decisionRepository = decisionRepository;
    this.changeMapper = changeMapper;
    this.decisionMapper = decisionMapper;
    this.sanitizer = sanitizer;
    this.clock = clock;
    this.eventPublisher = eventPublisher;
  }

  @Override
  @Transactional
  public void recordChange(SecurityChangeAuditCommand command) {
    Objects.requireNonNull(command, "command");
    Objects.requireNonNull(command.changeType(), "changeType");
    Objects.requireNonNull(command.targetType(), "targetType");
    Objects.requireNonNull(command.actorId(), "actorId");
    SecurityChangeAudit entity =
        SecurityChangeAudit.builder()
            .id(UUID.randomUUID())
            .changeType(command.changeType())
            .targetType(command.targetType())
            .targetId(command.targetId())
            .scopeType(command.scopeType())
            .scopeId(command.scopeId())
            .actorId(command.actorId())
            .clientService(command.clientService())
            .beforeState(sanitizer.toSanitizedJson(command.beforeState()))
            .afterState(sanitizer.toSanitizedJson(command.afterState()))
            .correlationId(resolveCorrelationId(command.correlationId()))
            .occurredAt(clock.instant())
            .build();
    changeRepository.save(entity);
    eventPublisher.publishEvent(new SecuritySignalPublishedEvent(toSignal(entity)));
  }

  @Override
  @Transactional
  public void recordDecision(AuthorizationDecisionAuditCommand command) {
    Objects.requireNonNull(command, "command");
    Objects.requireNonNull(command.actorId(), "actorId");
    Objects.requireNonNull(command.action(), "action");
    Objects.requireNonNull(command.decision(), "decision");
    Objects.requireNonNull(command.reasonCode(), "reasonCode");
    AuthorizationDecisionAudit entity =
        AuthorizationDecisionAudit.builder()
            .id(UUID.randomUUID())
            .decisionId(command.decisionId())
            .actorId(command.actorId())
            .clientService(command.clientService())
            .action(command.action())
            .resourceType(command.resourceType())
            .resourceId(command.resourceId())
            .scopeType(command.scopeType())
            .scopeId(command.scopeId())
            .decision(command.decision())
            .reasonCode(command.reasonCode())
            .policyVersion(command.policyVersion())
            .correlationId(resolveCorrelationId(command.correlationId()))
            .evaluatedAt(clock.instant())
            .build();
    decisionRepository.save(entity);
    eventPublisher.publishEvent(new SecuritySignalPublishedEvent(toSignal(entity)));
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<SecurityChangeAuditResponse> findChanges(int page, int size) {
    Pageable pageable = pageable(page, size, "occurredAt");
    Page<SecurityChangeAudit> result = changeRepository.findAll(pageable);
    List<SecurityChangeAuditResponse> content =
        result.getContent().stream().map(changeMapper::toResponse).toList();
    return toPagedResponse(result, content);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<AuthorizationDecisionAuditResponse> findDecisions(int page, int size) {
    Pageable pageable = pageable(page, size, "evaluatedAt");
    Page<AuthorizationDecisionAudit> result = decisionRepository.findAll(pageable);
    List<AuthorizationDecisionAuditResponse> content =
        result.getContent().stream().map(decisionMapper::toResponse).toList();
    return toPagedResponse(result, content);
  }

  @Override
  @Transactional(readOnly = true)
  public long countDecisions(Decision decision) {
    Objects.requireNonNull(decision, "decision");
    return decisionRepository.countByDecision(decision);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<SecuritySignalResponse> findSignals(int page, int size) {
    if (page < 0) {
      throw new IllegalArgumentException("page must be >= 0");
    }
    int boundedSize = size < MIN_PAGE_SIZE ? DEFAULT_PAGE_SIZE : Math.min(size, MAX_PAGE_SIZE);
    // Fusion de deux sources triees par date decroissante: charger les (page+1)*size premiers
    // elements de chaque source suffit pour reconstituer la tranche demandee du flux global.
    int fetch = (page + 1) * boundedSize;
    Pageable changePageable = PageRequest.of(0, fetch, Sort.by(Sort.Direction.DESC, "occurredAt"));
    Pageable decisionPageable =
        PageRequest.of(0, fetch, Sort.by(Sort.Direction.DESC, "evaluatedAt"));
    List<SecuritySignalResponse> merged = new ArrayList<>(fetch * 2);
    changeRepository.findAll(changePageable).forEach(change -> merged.add(toSignal(change)));
    decisionRepository
        .findAll(decisionPageable)
        .forEach(decision -> merged.add(toSignal(decision)));
    merged.sort(SIGNAL_ORDER);
    long total = changeRepository.count() + decisionRepository.count();
    int from = page * boundedSize;
    List<SecuritySignalResponse> content =
        from >= merged.size()
            ? List.of()
            : List.copyOf(merged.subList(from, Math.min(from + boundedSize, merged.size())));
    int totalPages = (int) ((total + boundedSize - 1) / boundedSize);
    return new PagedResponse<>(content, page, boundedSize, total, totalPages);
  }

  private SecuritySignalResponse toSignal(SecurityChangeAudit entity) {
    return new SecuritySignalResponse(
        SecuritySignalType.ACCESS_CHANGE,
        entity.getId(),
        entity.getOccurredAt(),
        entity.getActorId(),
        entity.getClientService(),
        entity.getScopeType(),
        entity.getScopeId(),
        entity.getChangeType(),
        entity.getTargetType(),
        entity.getTargetId(),
        null,
        null,
        entity.getCorrelationId());
  }

  private SecuritySignalResponse toSignal(AuthorizationDecisionAudit entity) {
    return new SecuritySignalResponse(
        SecuritySignalType.AUTHORIZATION_DECISION,
        entity.getId(),
        entity.getEvaluatedAt(),
        entity.getActorId(),
        entity.getClientService(),
        entity.getScopeType(),
        entity.getScopeId(),
        null,
        null,
        null,
        entity.getDecision(),
        entity.getReasonCode(),
        entity.getCorrelationId());
  }

  private Pageable pageable(int page, int size, String sortProperty) {
    if (page < 0) {
      throw new IllegalArgumentException("page must be >= 0");
    }
    int boundedSize = size < MIN_PAGE_SIZE ? DEFAULT_PAGE_SIZE : Math.min(size, MAX_PAGE_SIZE);
    return PageRequest.of(page, boundedSize, Sort.by(Sort.Direction.DESC, sortProperty));
  }

  private <T> PagedResponse<T> toPagedResponse(Page<?> result, List<T> content) {
    return new PagedResponse<>(
        content,
        result.getNumber(),
        result.getSize(),
        result.getTotalElements(),
        result.getTotalPages());
  }

  private String resolveCorrelationId(String provided) {
    if (StringUtils.hasText(provided)) {
      return provided;
    }
    return MDC.get(CorrelationIdFilter.MDC_KEY);
  }
}
