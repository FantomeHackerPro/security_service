package fr.ece.security_service.role.services.providers;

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
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.PermissionCriticality;
import fr.ece.security_service.permission.entities.PermissionState;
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

/** Tests unitaires des roles et de l'association role-permission. */
@ExtendWith(MockitoExtension.class)
class RoleServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-08T10:00:00Z");
  private static final String ACTOR = "admin-1";

  @Mock private RoleRepository repository;
  @Mock private RolePermissionRepository rolePermissionRepository;
  @Mock private RoleMapper mapper;
  @Mock private PermissionService permissionService;
  @Mock private AuditService auditService;
  @Mock private org.springframework.context.ApplicationEventPublisher eventPublisher;

  private RoleServiceProvider provider;

  @BeforeEach
  void setUp() {
    provider =
        new RoleServiceProvider(
            repository,
            rolePermissionRepository,
            mapper,
            permissionService,
            auditService,
            Clock.fixed(NOW, ZoneOffset.UTC),
            eventPublisher);
  }

  @Test
  void createStampsServerFieldsAndAudits() {
    when(repository.existsByCode("PROJECT_MANAGER")).thenReturn(false);
    when(repository.save(any(Role.class))).thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(Role.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.create(new RoleCreateRequest("PROJECT_MANAGER", "Chef de projet", "Role PM"), ACTOR);

    ArgumentCaptor<Role> captor = ArgumentCaptor.forClass(Role.class);
    verify(repository).save(captor.capture());
    Role saved = captor.getValue();
    assertThat(saved.getId()).isNotNull();
    assertThat(saved.getState()).isEqualTo(RoleState.ACTIVE);
    assertThat(saved.getCreatedAt()).isEqualTo(NOW);
    assertThat(saved.getUpdatedAt()).isEqualTo(NOW);

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.CREATION);
    assertThat(audit.getValue().targetType()).isEqualTo(AuditTargetType.ROLE);
    assertThat(audit.getValue().targetId()).isEqualTo(saved.getId().toString());
    assertThat(audit.getValue().actorId()).isEqualTo(ACTOR);
    assertThat(audit.getValue().beforeState()).isNull();
    assertThat(audit.getValue().afterState()).containsEntry("code", "PROJECT_MANAGER");
  }

  @Test
  void createRejectsDuplicateCodeWithoutSaving() {
    when(repository.existsByCode("ADMIN")).thenReturn(true);

    assertThatThrownBy(() -> provider.create(new RoleCreateRequest("ADMIN", "Admin", null), ACTOR))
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
    Role entity = role(UUID.randomUUID(), "ADMIN");
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(repository.save(any(Role.class))).thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(Role.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.update(entity.getId(), new RoleUpdateRequest("Nouveau nom", "modifiee"), ACTOR);

    assertThat(entity.getName()).isEqualTo("Nouveau nom");
    assertThat(entity.getDescription()).isEqualTo("modifiee");
    assertThat(entity.getUpdatedAt()).isEqualTo(NOW);

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.UPDATE);
    assertThat(audit.getValue().beforeState()).containsEntry("name", "Role ADMIN");
    assertThat(audit.getValue().afterState()).containsEntry("name", "Nouveau nom");
  }

  @Test
  void changeStateToInactiveAuditsDeactivation() {
    Role entity = role(UUID.randomUUID(), "ADMIN");
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(repository.save(any(Role.class))).thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(Role.class)))
        .thenAnswer(invocation -> response(invocation.getArgument(0)));

    provider.changeState(entity.getId(), RoleState.INACTIVE, ACTOR);

    assertThat(entity.getState()).isEqualTo(RoleState.INACTIVE);
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.DEACTIVATION);
    assertThat(audit.getValue().afterState()).containsEntry("state", "INACTIVE");
  }

  @Test
  void grantPermissionResolvesCodeAndAuditsAssignment() {
    Role entity = role(UUID.randomUUID(), "ADMIN");
    UUID permissionId = UUID.randomUUID();
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission(permissionId, "project.read"));
    when(rolePermissionRepository.findByRoleIdAndPermissionId(entity.getId(), permissionId))
        .thenReturn(Optional.empty());
    when(rolePermissionRepository.save(any(RolePermission.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(rolePermissionRepository.findByRoleId(entity.getId()))
        .thenReturn(List.of(link(entity.getId(), permissionId)));
    when(permissionService.findAllByIds(List.of(permissionId)))
        .thenReturn(List.of(permission(permissionId, "project.read")));

    RolePermissionsResponse result =
        provider.grantPermission(entity.getId(), "project.read", ACTOR);

    assertThat(result.permissionCodes()).containsExactly("project.read");
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.ASSIGNMENT);
    assertThat(audit.getValue().targetType()).isEqualTo(AuditTargetType.ROLE);
    assertThat(audit.getValue().afterState()).containsEntry("permissionCode", "project.read");
  }

  @Test
  void grantPermissionIsIdempotentWhenAlreadyLinked() {
    Role entity = role(UUID.randomUUID(), "ADMIN");
    UUID permissionId = UUID.randomUUID();
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission(permissionId, "project.read"));
    when(rolePermissionRepository.findByRoleIdAndPermissionId(entity.getId(), permissionId))
        .thenReturn(Optional.of(link(entity.getId(), permissionId)));
    when(rolePermissionRepository.findByRoleId(entity.getId()))
        .thenReturn(List.of(link(entity.getId(), permissionId)));
    when(permissionService.findAllByIds(List.of(permissionId)))
        .thenReturn(List.of(permission(permissionId, "project.read")));

    RolePermissionsResponse result =
        provider.grantPermission(entity.getId(), "project.read", ACTOR);

    assertThat(result.permissionCodes()).containsExactly("project.read");
    verify(rolePermissionRepository, never()).save(any());
    verify(auditService, never()).recordChange(any());
  }

  @Test
  void revokePermissionIsIdempotentWhenAbsent() {
    Role entity = role(UUID.randomUUID(), "ADMIN");
    UUID permissionId = UUID.randomUUID();
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission(permissionId, "project.read"));
    when(rolePermissionRepository.findByRoleIdAndPermissionId(entity.getId(), permissionId))
        .thenReturn(Optional.empty());
    when(rolePermissionRepository.findByRoleId(entity.getId())).thenReturn(List.of());
    when(permissionService.findAllByIds(List.of())).thenReturn(List.of());

    RolePermissionsResponse result =
        provider.revokePermission(entity.getId(), "project.read", ACTOR);

    assertThat(result.permissionCodes()).isEmpty();
    verify(rolePermissionRepository, never()).delete(any());
    verify(auditService, never()).recordChange(any());
  }

  @Test
  void revokePermissionAuditsRevocation() {
    Role entity = role(UUID.randomUUID(), "ADMIN");
    UUID permissionId = UUID.randomUUID();
    RolePermission existing = link(entity.getId(), permissionId);
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(permissionService.findByCode("project.read"))
        .thenReturn(permission(permissionId, "project.read"));
    when(rolePermissionRepository.findByRoleIdAndPermissionId(entity.getId(), permissionId))
        .thenReturn(Optional.of(existing));
    when(rolePermissionRepository.findByRoleId(entity.getId())).thenReturn(List.of());
    when(permissionService.findAllByIds(List.of())).thenReturn(List.of());

    provider.revokePermission(entity.getId(), "project.read", ACTOR);

    verify(rolePermissionRepository).delete(existing);
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.REVOCATION);
    assertThat(audit.getValue().beforeState()).containsEntry("permissionCode", "project.read");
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

  @Test
  void grantPermissionRejectsUnknownCodeWithoutWriting() {
    Role entity = role(UUID.randomUUID(), "ADMIN");
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(permissionService.findByCode("inconnue"))
        .thenThrow(new ResourceNotFoundException("Permission introuvable: inconnue"));

    assertThatThrownBy(() -> provider.grantPermission(entity.getId(), "inconnue", ACTOR))
        .isInstanceOf(ResourceNotFoundException.class);
    verify(rolePermissionRepository, never()).save(any());
    verify(auditService, never()).recordChange(any());
  }

  private static Role role(UUID id, String code) {
    return Role.builder()
        .id(id)
        .code(code)
        .name("Role " + code)
        .description("d")
        .state(RoleState.ACTIVE)
        .createdAt(NOW)
        .updatedAt(NOW)
        .build();
  }

  private static RolePermission link(UUID roleId, UUID permissionId) {
    return RolePermission.builder()
        .id(UUID.randomUUID())
        .roleId(roleId)
        .permissionId(permissionId)
        .grantedBy(ACTOR)
        .grantedAt(NOW)
        .build();
  }

  private static PermissionResponse permission(UUID id, String code) {
    return new PermissionResponse(
        id,
        code,
        "project",
        "read",
        "project",
        "d",
        PermissionCriticality.LOW,
        false,
        PermissionState.ACTIVE,
        0L,
        NOW,
        NOW);
  }

  private static RoleResponse response(Role role) {
    return new RoleResponse(
        role.getId(),
        role.getCode(),
        role.getName(),
        role.getDescription(),
        role.getState(),
        role.getVersion(),
        role.getCreatedAt(),
        role.getUpdatedAt());
  }
}
