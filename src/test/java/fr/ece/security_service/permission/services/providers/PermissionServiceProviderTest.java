package fr.ece.security_service.permission.services.providers;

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
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.permission.dtos.request.PermissionCreateRequest;
import fr.ece.security_service.permission.dtos.request.PermissionUpdateRequest;
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.Permission;
import fr.ece.security_service.permission.entities.PermissionCriticality;
import fr.ece.security_service.permission.entities.PermissionState;
import fr.ece.security_service.permission.mapper.PermissionMapper;
import fr.ece.security_service.permission.repository.PermissionRepository;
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

/** Tests unitaires du catalogue de permissions (SEC-F-002, SEC-F-019, R9, R21). */
@ExtendWith(MockitoExtension.class)
class PermissionServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-08T10:00:00Z");
  private static final String ACTOR = "admin-1";

  @Mock private PermissionRepository repository;
  @Mock private PermissionMapper mapper;
  @Mock private AuditService auditService;

  private PermissionServiceProvider provider;

  @BeforeEach
  void setUp() {
    provider =
        new PermissionServiceProvider(
            repository, mapper, auditService, Clock.fixed(NOW, ZoneOffset.UTC));
  }

  @Test
  void createStampsServerFieldsAndAudits() {
    when(repository.existsByCode("organization.custom")).thenReturn(false);
    when(repository.save(any(Permission.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(Permission.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.create(
        new PermissionCreateRequest(
            "organization.custom",
            "organization",
            "manage",
            "organization.custom",
            "Gerer une capacite personnalisee",
            PermissionCriticality.HIGH,
            true),
        ACTOR);

    ArgumentCaptor<Permission> captor = ArgumentCaptor.forClass(Permission.class);
    verify(repository).save(captor.capture());
    Permission saved = captor.getValue();
    assertThat(saved.getId()).isNotNull();
    assertThat(saved.getState()).isEqualTo(PermissionState.ACTIVE);
    assertThat(saved.getCreatedAt()).isEqualTo(NOW);
    assertThat(saved.getUpdatedAt()).isEqualTo(NOW);
    assertThat(saved.getCriticality()).isEqualTo(PermissionCriticality.HIGH);
    assertThat(saved.isOwnerOnly()).isTrue();

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.CREATION);
    assertThat(audit.getValue().targetType()).isEqualTo(AuditTargetType.PERMISSION);
    assertThat(audit.getValue().targetId()).isEqualTo(saved.getId().toString());
    assertThat(audit.getValue().actorId()).isEqualTo(ACTOR);
    assertThat(audit.getValue().beforeState()).isNull();
    assertThat(audit.getValue().afterState()).containsEntry("code", "organization.custom");
  }

  @Test
  void createRejectsDuplicateCodeWithoutSaving() {
    when(repository.existsByCode("organization.read")).thenReturn(true);

    assertThatThrownBy(
            () ->
                provider.create(
                    new PermissionCreateRequest(
                        "organization.read",
                        "organization",
                        "read",
                        null,
                        null,
                        PermissionCriticality.LOW,
                        false),
                    ACTOR))
        .isInstanceOf(DuplicateResourceException.class);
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
    Permission entity =
        Permission.builder()
            .id(UUID.randomUUID())
            .code("project.read")
            .domain("project")
            .action("read")
            .resource("project")
            .description("ancienne")
            .criticality(PermissionCriticality.LOW)
            .ownerOnly(false)
            .state(PermissionState.ACTIVE)
            .createdAt(NOW)
            .updatedAt(NOW)
            .build();
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(repository.save(any(Permission.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(Permission.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.update(
        entity.getId(),
        new PermissionUpdateRequest("project", "nouvelle", PermissionCriticality.HIGH, true),
        ACTOR);

    assertThat(entity.getDescription()).isEqualTo("nouvelle");
    assertThat(entity.getCriticality()).isEqualTo(PermissionCriticality.HIGH);
    assertThat(entity.isOwnerOnly()).isTrue();
    assertThat(entity.getUpdatedAt()).isEqualTo(NOW);

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.UPDATE);
    assertThat(audit.getValue().beforeState()).containsEntry("description", "ancienne");
    assertThat(audit.getValue().afterState()).containsEntry("description", "nouvelle");
  }

  @Test
  void changeStateToInactiveAuditsDeactivation() {
    Permission entity =
        Permission.builder()
            .id(UUID.randomUUID())
            .code("project.read")
            .domain("project")
            .action("read")
            .state(PermissionState.ACTIVE)
            .criticality(PermissionCriticality.LOW)
            .createdAt(NOW)
            .updatedAt(NOW)
            .build();
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(repository.save(any(Permission.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(Permission.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.changeState(entity.getId(), PermissionState.INACTIVE, ACTOR);

    assertThat(entity.getState()).isEqualTo(PermissionState.INACTIVE);
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.DEACTIVATION);
    assertThat(audit.getValue().afterState()).containsEntry("state", "INACTIVE");
  }

  @Test
  void findAllRejectsNegativePage() {
    assertThatThrownBy(() -> provider.findAll(-1, 10, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    verify(repository, never()).search(any(), any(), any(Pageable.class));
  }

  @Test
  void findAllBoundsOversizedPageAndSortsByCode() {
    when(repository.search(isNull(), isNull(), any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(), PageRequest.of(0, 100), 0));

    provider.findAll(0, 1000, null, null);

    ArgumentCaptor<Pageable> captor = ArgumentCaptor.forClass(Pageable.class);
    verify(repository).search(isNull(), isNull(), captor.capture());
    assertThat(captor.getValue().getPageSize()).isEqualTo(100);
    assertThat(captor.getValue().getSort().getOrderFor("code").getDirection().isAscending())
        .isTrue();
  }

  private static PermissionResponse response(Permission permission) {
    return new PermissionResponse(
        permission.getId(),
        permission.getCode(),
        permission.getDomain(),
        permission.getAction(),
        permission.getResource(),
        permission.getDescription(),
        permission.getCriticality(),
        permission.isOwnerOnly(),
        permission.getState(),
        permission.getVersion(),
        permission.getCreatedAt(),
        permission.getUpdatedAt());
  }
}
