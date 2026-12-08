package fr.ece.security_service.policy.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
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
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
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

/** Tests unitaires de l'administration des politiques (SEC-F-020, SEC-F-019, R9, R16, R21). */
@ExtendWith(MockitoExtension.class)
class PolicyServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-08T10:00:00Z");
  private static final String ACTOR = "admin-1";
  private static final String VALID_DEFINITION =
      "{\"schemaVersion\":1,\"effect\":\"DENY\",\"actions\":[\"project.read\"]}";

  @Mock private AuthorizationPolicyRepository repository;
  @Mock private PolicyMapper mapper;
  @Mock private AuditService auditService;

  private PolicyServiceProvider provider;

  @BeforeEach
  void setUp() {
    provider =
        new PolicyServiceProvider(
            repository,
            mapper,
            auditService,
            new PolicyDefinitionParser(new ObjectMapper()),
            Clock.fixed(NOW, ZoneOffset.UTC));
  }

  @Test
  void createStampsServerFieldsAndAudits() {
    when(repository.existsByCode("P1")).thenReturn(false);
    when(repository.save(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.create(
        new PolicyCreateRequest("P1", "Politique 1", "desc", VALID_DEFINITION, null, null, null),
        ACTOR);

    ArgumentCaptor<AuthorizationPolicy> captor = ArgumentCaptor.forClass(AuthorizationPolicy.class);
    verify(repository).save(captor.capture());
    AuthorizationPolicy saved = captor.getValue();
    assertThat(saved.getId()).isNotNull();
    assertThat(saved.getState()).isEqualTo(PolicyState.DRAFT);
    assertThat(saved.getPriority()).isZero();
    assertThat(saved.getScopeType()).isEqualTo(ScopeType.PLATFORM);
    assertThat(saved.getScopeId()).isNull();
    assertThat(saved.getCreatedAt()).isEqualTo(NOW);
    assertThat(saved.getUpdatedAt()).isEqualTo(NOW);

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.CREATION);
    assertThat(audit.getValue().targetType()).isEqualTo(AuditTargetType.POLICY);
    assertThat(audit.getValue().targetId()).isEqualTo(saved.getId().toString());
    assertThat(audit.getValue().actorId()).isEqualTo(ACTOR);
    assertThat(audit.getValue().beforeState()).isNull();
    assertThat(audit.getValue().afterState()).containsEntry("code", "P1");
    assertThat(audit.getValue().afterState()).containsEntry("state", "DRAFT");
  }

  @Test
  void createWithOrganizationScopeStoresScopeIdAndAuditsScope() {
    when(repository.existsByCode("P2")).thenReturn(false);
    when(repository.save(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.create(
        new PolicyCreateRequest(
            "P2", "Politique 2", null, null, 5, ScopeType.ORGANIZATION, "org-1"),
        ACTOR);

    ArgumentCaptor<AuthorizationPolicy> captor = ArgumentCaptor.forClass(AuthorizationPolicy.class);
    verify(repository).save(captor.capture());
    AuthorizationPolicy saved = captor.getValue();
    assertThat(saved.getScopeType()).isEqualTo(ScopeType.ORGANIZATION);
    assertThat(saved.getScopeId()).isEqualTo("org-1");
    assertThat(saved.getPriority()).isEqualTo(5);

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().scopeType()).isEqualTo(ScopeType.ORGANIZATION);
    assertThat(audit.getValue().scopeId()).isEqualTo("org-1");
  }

  @Test
  void createRejectsDuplicateCodeWithoutSaving() {
    when(repository.existsByCode("P1")).thenReturn(true);

    assertThatThrownBy(
            () ->
                provider.create(
                    new PolicyCreateRequest("P1", "Politique 1", null, null, null, null, null),
                    ACTOR))
        .isInstanceOf(DuplicateResourceException.class);
    verify(repository, never()).save(any());
    verify(auditService, never()).recordChange(any());
  }

  @Test
  void createRejectsPlatformWithScopeId() {
    assertThatThrownBy(
            () ->
                provider.create(
                    new PolicyCreateRequest(
                        "P1", "Politique 1", null, null, null, ScopeType.PLATFORM, "org-1"),
                    ACTOR))
        .isInstanceOf(InvalidRequestException.class);
    verify(repository, never()).save(any());
  }

  @Test
  void createRejectsOrganizationWithoutScopeId() {
    assertThatThrownBy(
            () ->
                provider.create(
                    new PolicyCreateRequest(
                        "P1", "Politique 1", null, null, null, ScopeType.ORGANIZATION, null),
                    ACTOR))
        .isInstanceOf(InvalidRequestException.class);
    verify(repository, never()).save(any());
  }

  @Test
  void createRejectsInvalidDefinition() {
    when(repository.existsByCode("P1")).thenReturn(false);

    assertThatThrownBy(
            () ->
                provider.create(
                    new PolicyCreateRequest(
                        "P1", "Politique 1", null, "{\"allow\":true}", null, null, null),
                    ACTOR))
        .isInstanceOf(InvalidRequestException.class);
    verify(repository, never()).save(any());
    verify(auditService, never()).recordChange(any());
  }

  @Test
  void findByIdRejectsUnknownResource() {
    UUID id = UUID.randomUUID();
    when(repository.findById(id)).thenReturn(Optional.empty());

    assertThatThrownBy(() -> provider.findById(id)).isInstanceOf(ResourceNotFoundException.class);
  }

  @Test
  void updateAppliesFieldsAndAuditsBeforeAfter() {
    AuthorizationPolicy entity = policy(UUID.randomUUID(), "P1", ScopeType.PLATFORM, null);
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(repository.save(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.update(
        entity.getId(),
        new PolicyUpdateRequest("Nouveau nom", "modifiee", VALID_DEFINITION, 9, null, null),
        ACTOR);

    assertThat(entity.getName()).isEqualTo("Nouveau nom");
    assertThat(entity.getDescription()).isEqualTo("modifiee");
    assertThat(entity.getDefinition()).isEqualTo(VALID_DEFINITION);
    assertThat(entity.getPriority()).isEqualTo(9);
    assertThat(entity.getUpdatedAt()).isEqualTo(NOW);

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.UPDATE);
    assertThat(audit.getValue().beforeState()).containsEntry("name", "Politique P1");
    assertThat(audit.getValue().afterState()).containsEntry("name", "Nouveau nom");
  }

  @Test
  void changeStateToActiveAuditsUpdate() {
    AuthorizationPolicy entity = policy(UUID.randomUUID(), "P1", ScopeType.PLATFORM, null);
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(repository.save(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.changeState(entity.getId(), PolicyState.ACTIVE, ACTOR);

    assertThat(entity.getState()).isEqualTo(PolicyState.ACTIVE);
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.UPDATE);
    assertThat(audit.getValue().afterState()).containsEntry("state", "ACTIVE");
  }

  @Test
  void changeStateToInactiveAuditsDeactivation() {
    AuthorizationPolicy entity = policy(UUID.randomUUID(), "P1", ScopeType.PLATFORM, null);
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(repository.save(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(AuthorizationPolicy.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.changeState(entity.getId(), PolicyState.INACTIVE, ACTOR);

    assertThat(entity.getState()).isEqualTo(PolicyState.INACTIVE);
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.DEACTIVATION);
    assertThat(audit.getValue().afterState()).containsEntry("state", "INACTIVE");
  }

  @Test
  void findAllRejectsNegativePage() {
    assertThatThrownBy(() -> provider.findAll(-1, 10, null))
        .isInstanceOf(IllegalArgumentException.class);
    verify(repository, never()).search(any(), any(Pageable.class));
  }

  @Test
  void findAllBoundsOversizedPageAndSortsByCode() {
    when(repository.search(isNull(), any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(), PageRequest.of(0, 100), 0));

    provider.findAll(0, 1000, null);

    ArgumentCaptor<Pageable> captor = ArgumentCaptor.forClass(Pageable.class);
    verify(repository).search(isNull(), captor.capture());
    assertThat(captor.getValue().getPageSize()).isEqualTo(100);
    assertThat(captor.getValue().getSort().getOrderFor("code").getDirection().isAscending())
        .isTrue();
  }

  private static AuthorizationPolicy policy(
      UUID id, String code, ScopeType scopeType, String scopeId) {
    return AuthorizationPolicy.builder()
        .id(id)
        .code(code)
        .name("Politique " + code)
        .description("d")
        .definition("{}")
        .priority(0)
        .scopeType(scopeType)
        .scopeId(scopeId)
        .state(PolicyState.DRAFT)
        .createdAt(NOW)
        .updatedAt(NOW)
        .build();
  }

  private static PolicyResponse response(AuthorizationPolicy policy) {
    return new PolicyResponse(
        policy.getId(),
        policy.getCode(),
        policy.getName(),
        policy.getDescription(),
        policy.getDefinition(),
        policy.getPriority(),
        policy.getScopeType(),
        policy.getScopeId(),
        policy.getState(),
        policy.getVersion(),
        policy.getCreatedAt(),
        policy.getUpdatedAt());
  }
}
