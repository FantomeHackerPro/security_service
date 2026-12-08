package fr.ece.security_service.audit.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.AuthorizationDecisionAudit;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.entities.SecurityChangeAudit;
import fr.ece.security_service.audit.mapper.AuthorizationDecisionAuditMapper;
import fr.ece.security_service.audit.mapper.SecurityChangeAuditMapper;
import fr.ece.security_service.audit.repository.AuthorizationDecisionAuditRepository;
import fr.ece.security_service.audit.repository.SecurityChangeAuditRepository;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import tools.jackson.databind.ObjectMapper;

/** Tests unitaires du service d'audit (SEC-F-014, SEC-F-015). */
@ExtendWith(MockitoExtension.class)
class AuditServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-08T10:00:00Z");

  @Mock private SecurityChangeAuditRepository changeRepository;
  @Mock private AuthorizationDecisionAuditRepository decisionRepository;
  @Mock private SecurityChangeAuditMapper changeMapper;
  @Mock private AuthorizationDecisionAuditMapper decisionMapper;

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
            Clock.fixed(NOW, ZoneOffset.UTC));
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
}
