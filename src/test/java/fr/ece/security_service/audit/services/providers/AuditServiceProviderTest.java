package fr.ece.security_service.audit.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.dtos.response.SecuritySignalResponse;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.AuthorizationDecisionAudit;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.entities.SecurityChangeAudit;
import fr.ece.security_service.audit.entities.SecuritySignalType;
import fr.ece.security_service.audit.events.SecuritySignalPublishedEvent;
import fr.ece.security_service.audit.mapper.AuthorizationDecisionAuditMapper;
import fr.ece.security_service.audit.mapper.SecurityChangeAuditMapper;
import fr.ece.security_service.audit.repository.AuthorizationDecisionAuditRepository;
import fr.ece.security_service.audit.repository.SecurityChangeAuditRepository;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import tools.jackson.databind.ObjectMapper;

/** Tests unitaires du service d'audit. */
@ExtendWith(MockitoExtension.class)
class AuditServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-08T10:00:00Z");

  @Mock private SecurityChangeAuditRepository changeRepository;
  @Mock private AuthorizationDecisionAuditRepository decisionRepository;
  @Mock private SecurityChangeAuditMapper changeMapper;
  @Mock private AuthorizationDecisionAuditMapper decisionMapper;
  @Mock private ApplicationEventPublisher eventPublisher;

  private AuditServiceProvider provider;

  @BeforeEach
  void setUp() {
    provider =
        new AuditServiceProvider(
            changeRepository,
            decisionRepository,
            changeMapper,
            decisionMapper,
            new AuditSanitizer(new ObjectMapper()),
            Clock.fixed(NOW, ZoneOffset.UTC),
            eventPublisher);
  }

  @Test
  void recordChangeStampsServerFieldsAndSanitizesState() {
    SecurityChangeAuditCommand command =
        new SecurityChangeAuditCommand(
            ChangeType.CREATION,
            AuditTargetType.ROLE,
            "role-1",
            ScopeType.ORGANIZATION,
            "org-1",
            "actor-1",
            "identity-service",
            Map.of("code", "ROLE_A"),
            Map.of("code", "ROLE_B", "accessToken", "leaked"),
            null);

    provider.recordChange(command);

    ArgumentCaptor<SecurityChangeAudit> captor = ArgumentCaptor.forClass(SecurityChangeAudit.class);
    verify(changeRepository).save(captor.capture());
    SecurityChangeAudit saved = captor.getValue();
    assertThat(saved.getId()).isNotNull();
    assertThat(saved.getOccurredAt()).isEqualTo(NOW);
    assertThat(saved.getActorId()).isEqualTo("actor-1");
    assertThat(saved.getChangeType()).isEqualTo(ChangeType.CREATION);
    assertThat(saved.getBeforeState()).contains("ROLE_A");
    assertThat(saved.getAfterState()).contains("ROLE_B").doesNotContain("leaked", "token");
  }

  @Test
  void recordChangeRejectsMissingActor() {
    SecurityChangeAuditCommand command =
        new SecurityChangeAuditCommand(
            ChangeType.CREATION,
            AuditTargetType.ROLE,
            "role-1",
            null,
            null,
            null,
            null,
            null,
            null,
            null);

    assertThatThrownBy(() -> provider.recordChange(command))
        .isInstanceOf(NullPointerException.class);
    verify(changeRepository, never()).save(any());
  }

  @Test
  void recordDecisionStampsServerFields() {
    AuthorizationDecisionAuditCommand command =
        new AuthorizationDecisionAuditCommand(
            "dec-1",
            "actor-1",
            "project-management-service",
            "project.read",
            "project",
            "p-1",
            ScopeType.PROJECT,
            "p-1",
            Decision.ALLOW,
            "PERMISSION_GRANTED",
            null,
            "corr-1");

    provider.recordDecision(command);

    ArgumentCaptor<AuthorizationDecisionAudit> captor =
        ArgumentCaptor.forClass(AuthorizationDecisionAudit.class);
    verify(decisionRepository).save(captor.capture());
    AuthorizationDecisionAudit saved = captor.getValue();
    assertThat(saved.getId()).isNotNull();
    assertThat(saved.getEvaluatedAt()).isEqualTo(NOW);
    assertThat(saved.getDecision()).isEqualTo(Decision.ALLOW);
    assertThat(saved.getReasonCode()).isEqualTo("PERMISSION_GRANTED");
    assertThat(saved.getCorrelationId()).isEqualTo("corr-1");
  }

  @Test
  void findChangesRejectsNegativePage() {
    assertThatThrownBy(() -> provider.findChanges(-1, 10))
        .isInstanceOf(IllegalArgumentException.class);
    verify(changeRepository, never()).findAll(any(Pageable.class));
  }

  @Test
  void findChangesBoundsOversizedPage() {
    when(changeRepository.findAll(any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(), PageRequest.of(0, 100), 0));

    provider.findChanges(0, 1000);

    ArgumentCaptor<Pageable> captor = ArgumentCaptor.forClass(Pageable.class);
    verify(changeRepository).findAll(captor.capture());
    assertThat(captor.getValue().getPageSize()).isEqualTo(100);
    assertThat(captor.getValue().getSort().getOrderFor("occurredAt").getDirection().isDescending())
        .isTrue();
  }

  @Test
  void recordChangePublishesSecuritySignalEvent() {
    provider.recordChange(
        new SecurityChangeAuditCommand(
            ChangeType.REVOCATION,
            AuditTargetType.ASSIGNMENT,
            "assign-1",
            ScopeType.PROJECT,
            "p-1",
            "actor-1",
            "project-management-service",
            null,
            null,
            "corr-42"));

    ArgumentCaptor<SecuritySignalPublishedEvent> captor =
        ArgumentCaptor.forClass(SecuritySignalPublishedEvent.class);
    verify(eventPublisher).publishEvent(captor.capture());
    SecuritySignalResponse signal = captor.getValue().signal();
    assertThat(signal.signalType()).isEqualTo(SecuritySignalType.ACCESS_CHANGE);
    assertThat(signal.actorId()).isEqualTo("actor-1");
    assertThat(signal.changeType()).isEqualTo(ChangeType.REVOCATION);
    assertThat(signal.targetId()).isEqualTo("assign-1");
    assertThat(signal.correlationId()).isEqualTo("corr-42");
    assertThat(signal.decision()).isNull();
  }

  @Test
  void recordDecisionPublishesSecuritySignalEvent() {
    provider.recordDecision(
        new AuthorizationDecisionAuditCommand(
            "dec-7",
            "actor-2",
            "project-management-service",
            "project.update",
            "project",
            "p-1",
            ScopeType.PROJECT,
            "p-1",
            Decision.DENY,
            "MISSING_PERMISSION",
            null,
            "corr-7"));

    ArgumentCaptor<SecuritySignalPublishedEvent> captor =
        ArgumentCaptor.forClass(SecuritySignalPublishedEvent.class);
    verify(eventPublisher).publishEvent(captor.capture());
    SecuritySignalResponse signal = captor.getValue().signal();
    assertThat(signal.signalType()).isEqualTo(SecuritySignalType.AUTHORIZATION_DECISION);
    assertThat(signal.decision()).isEqualTo(Decision.DENY);
    assertThat(signal.reasonCode()).isEqualTo("MISSING_PERMISSION");
    assertThat(signal.correlationId()).isEqualTo("corr-7");
    assertThat(signal.changeType()).isNull();
  }

  @Test
  void findSignalsMergesBothSourcesInDescendingTimeOrder() {
    SecurityChangeAudit newChange = change("role-new", Instant.parse("2026-12-08T10:00:02Z"));
    SecurityChangeAudit oldChange = change("role-old", Instant.parse("2026-12-08T10:00:00Z"));
    AuthorizationDecisionAudit decision = decision(Instant.parse("2026-12-08T10:00:01Z"));
    when(changeRepository.findAll(any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(newChange, oldChange)));
    when(decisionRepository.findAll(any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(decision)));
    when(changeRepository.count()).thenReturn(2L);
    when(decisionRepository.count()).thenReturn(1L);

    PagedResponse<SecuritySignalResponse> firstPage = provider.findSignals(0, 2);

    assertThat(firstPage.page()).isZero();
    assertThat(firstPage.size()).isEqualTo(2);
    assertThat(firstPage.totalElements()).isEqualTo(3);
    assertThat(firstPage.totalPages()).isEqualTo(2);
    assertThat(firstPage.content())
        .extracting(SecuritySignalResponse::id)
        .containsExactly(newChange.getId(), decision.getId());

    PagedResponse<SecuritySignalResponse> secondPage = provider.findSignals(1, 2);

    assertThat(secondPage.content())
        .extracting(SecuritySignalResponse::id)
        .containsExactly(oldChange.getId());
  }

  @Test
  void findSignalsRejectsNegativePage() {
    assertThatThrownBy(() -> provider.findSignals(-1, 10))
        .isInstanceOf(IllegalArgumentException.class);
    verify(changeRepository, never()).findAll(any(Pageable.class));
  }

  private static SecurityChangeAudit change(String targetId, Instant occurredAt) {
    return SecurityChangeAudit.builder()
        .id(UUID.randomUUID())
        .changeType(ChangeType.CREATION)
        .targetType(AuditTargetType.ROLE)
        .targetId(targetId)
        .actorId("actor-1")
        .occurredAt(occurredAt)
        .build();
  }

  private static AuthorizationDecisionAudit decision(Instant evaluatedAt) {
    return AuthorizationDecisionAudit.builder()
        .id(UUID.randomUUID())
        .actorId("actor-2")
        .action("project.read")
        .decision(Decision.ALLOW)
        .reasonCode("PERMISSION_GRANTED")
        .evaluatedAt(evaluatedAt)
        .build();
  }
}
