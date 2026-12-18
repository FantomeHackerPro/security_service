package fr.ece.security_service.assignment.services.providers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import fr.ece.security_service.assignment.dtos.request.RoleAssignmentCreateRequest;
import fr.ece.security_service.assignment.dtos.response.AssignmentResponse;
import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.assignment.entities.SubjectRoleAssignment;
import fr.ece.security_service.assignment.mapper.AssignmentMapper;
import fr.ece.security_service.assignment.repository.SubjectRoleAssignmentRepository;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.services.AuditService;
import fr.ece.security_service.configs.InvalidRequestException;
import fr.ece.security_service.configs.ResourceNotFoundException;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.role.dtos.response.RolePermissionsResponse;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.entities.RoleState;
import fr.ece.security_service.role.services.RoleService;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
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
import org.springframework.security.access.AccessDeniedException;

/** Tests unitaires des affectations de roles. */
@ExtendWith(MockitoExtension.class)
class AssignmentServiceProviderTest {

  private static final Instant NOW = Instant.parse("2026-12-08T10:00:00Z");
  private static final String ACTOR = "admin-1";

  @Mock private SubjectRoleAssignmentRepository repository;
  @Mock private RoleService roleService;
  @Mock private AssignmentMapper mapper;
  @Mock private AuditService auditService;
  @Mock private org.springframework.context.ApplicationEventPublisher eventPublisher;

  private AssignmentServiceProvider provider;

  @BeforeEach
  void setUp() {
    provider =
        new AssignmentServiceProvider(
            repository,
            roleService,
            mapper,
            auditService,
            Clock.fixed(NOW, ZoneOffset.UTC),
            eventPublisher);
  }

  @Test
  void createStampsServerFieldsAndAudits() {
    UUID targetRoleId = UUID.randomUUID();
    UUID adminRoleId = UUID.randomUUID();
    when(roleService.findByCode("PROJECT_MANAGER"))
        .thenReturn(role(targetRoleId, "PROJECT_MANAGER"));
    when(roleService.findPermissions(targetRoleId))
        .thenReturn(new RolePermissionsResponse(targetRoleId, List.of("project.read")));
    when(repository.findEffective(
            ACTOR, ScopeType.PLATFORM, null, ScopeType.PLATFORM, AssignmentState.ACTIVE))
        .thenReturn(List.of(assignment(adminRoleId, ScopeType.PLATFORM, null)));
    when(roleService.findPermissionCodesByRoleIds(List.of(adminRoleId)))
        .thenReturn(Map.of(adminRoleId, List.of("project.read")));
    when(repository.findExisting("subject-1", targetRoleId, ScopeType.PLATFORM, null))
        .thenReturn(Optional.empty());
    when(repository.save(any(SubjectRoleAssignment.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(SubjectRoleAssignment.class), eq("PROJECT_MANAGER")))
        .thenAnswer(invocation -> response(invocation.getArgument(0), "PROJECT_MANAGER"));

    provider.create(
        new RoleAssignmentCreateRequest(
            "subject-1", "PROJECT_MANAGER", ScopeType.PLATFORM, null, null, null),
        ACTOR);

    ArgumentCaptor<SubjectRoleAssignment> captor =
        ArgumentCaptor.forClass(SubjectRoleAssignment.class);
    verify(repository).save(captor.capture());
    SubjectRoleAssignment saved = captor.getValue();
    assertThat(saved.getId()).isNotNull();
    assertThat(saved.getState()).isEqualTo(AssignmentState.ACTIVE);
    assertThat(saved.getGrantedBy()).isEqualTo(ACTOR);
    assertThat(saved.getGrantedAt()).isEqualTo(NOW);
    assertThat(saved.getCreatedAt()).isEqualTo(NOW);
    assertThat(saved.getScopeId()).isNull();

    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.ASSIGNMENT);
    assertThat(audit.getValue().targetType()).isEqualTo(AuditTargetType.ASSIGNMENT);
    assertThat(audit.getValue().actorId()).isEqualTo(ACTOR);
    assertThat(audit.getValue().scopeType()).isEqualTo(ScopeType.PLATFORM);
    assertThat(audit.getValue().afterState()).containsEntry("subjectId", "subject-1");
  }

  @Test
  void createRejectsWhenActorLacksPermission() {
    UUID targetRoleId = UUID.randomUUID();
    UUID adminRoleId = UUID.randomUUID();
    when(roleService.findByCode("ADMIN")).thenReturn(role(targetRoleId, "ADMIN"));
    when(roleService.findPermissions(targetRoleId))
        .thenReturn(
            new RolePermissionsResponse(targetRoleId, List.of("project.read", "project.delete")));
    when(repository.findEffective(
            ACTOR, ScopeType.PLATFORM, null, ScopeType.PLATFORM, AssignmentState.ACTIVE))
        .thenReturn(List.of(assignment(adminRoleId, ScopeType.PLATFORM, null)));
    when(roleService.findPermissionCodesByRoleIds(List.of(adminRoleId)))
        .thenReturn(Map.of(adminRoleId, List.of("project.read")));

    assertThatThrownBy(
            () ->
                provider.create(
                    new RoleAssignmentCreateRequest(
                        "subject-1", "ADMIN", ScopeType.PLATFORM, null, null, null),
                    ACTOR))
        .isInstanceOf(AccessDeniedException.class);
    verify(repository, never()).save(any());
    verify(auditService, never()).recordChange(any());
  }

  @Test
  void createIsIdempotentWhenAlreadyActive() {
    UUID targetRoleId = UUID.randomUUID();
    UUID adminRoleId = UUID.randomUUID();
    SubjectRoleAssignment existing = assignment(targetRoleId, ScopeType.PLATFORM, null);
    when(roleService.findByCode("PROJECT_MANAGER"))
        .thenReturn(role(targetRoleId, "PROJECT_MANAGER"));
    when(roleService.findPermissions(targetRoleId))
        .thenReturn(new RolePermissionsResponse(targetRoleId, List.of("project.read")));
    when(repository.findEffective(
            ACTOR, ScopeType.PLATFORM, null, ScopeType.PLATFORM, AssignmentState.ACTIVE))
        .thenReturn(List.of(assignment(adminRoleId, ScopeType.PLATFORM, null)));
    when(roleService.findPermissionCodesByRoleIds(List.of(adminRoleId)))
        .thenReturn(Map.of(adminRoleId, List.of("project.read")));
    when(repository.findExisting("subject-1", targetRoleId, ScopeType.PLATFORM, null))
        .thenReturn(Optional.of(existing));
    when(mapper.toResponse(any(SubjectRoleAssignment.class), eq("PROJECT_MANAGER")))
        .thenAnswer(invocation -> response(invocation.getArgument(0), "PROJECT_MANAGER"));

    AssignmentResponse result =
        provider.create(
            new RoleAssignmentCreateRequest(
                "subject-1", "PROJECT_MANAGER", ScopeType.PLATFORM, null, null, null),
            ACTOR);

    assertThat(result.state()).isEqualTo(AssignmentState.ACTIVE);
    verify(repository, never()).save(any());
    verify(auditService, never()).recordChange(any());
  }

  @Test
  void createReactivatesInactiveWithoutDuplicating() {
    UUID targetRoleId = UUID.randomUUID();
    UUID adminRoleId = UUID.randomUUID();
    SubjectRoleAssignment existing = assignment(targetRoleId, ScopeType.PLATFORM, null);
    existing.setState(AssignmentState.INACTIVE);
    when(roleService.findByCode("PROJECT_MANAGER"))
        .thenReturn(role(targetRoleId, "PROJECT_MANAGER"));
    when(roleService.findPermissions(targetRoleId))
        .thenReturn(new RolePermissionsResponse(targetRoleId, List.of("project.read")));
    when(repository.findEffective(
            ACTOR, ScopeType.PLATFORM, null, ScopeType.PLATFORM, AssignmentState.ACTIVE))
        .thenReturn(List.of(assignment(adminRoleId, ScopeType.PLATFORM, null)));
    when(roleService.findPermissionCodesByRoleIds(List.of(adminRoleId)))
        .thenReturn(Map.of(adminRoleId, List.of("project.read")));
    when(repository.findExisting("subject-1", targetRoleId, ScopeType.PLATFORM, null))
        .thenReturn(Optional.of(existing));
    when(repository.save(any(SubjectRoleAssignment.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(SubjectRoleAssignment.class), eq("PROJECT_MANAGER")))
        .thenAnswer(invocation -> response(invocation.getArgument(0), "PROJECT_MANAGER"));

    provider.create(
        new RoleAssignmentCreateRequest(
            "subject-1", "PROJECT_MANAGER", ScopeType.PLATFORM, null, null, null),
        ACTOR);

    assertThat(existing.getState()).isEqualTo(AssignmentState.ACTIVE);
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.ASSIGNMENT);
    assertThat(audit.getValue().beforeState()).containsEntry("state", "INACTIVE");
  }

  @Test
  void createRejectsPlatformWithScopeId() {
    assertThatThrownBy(
            () ->
                provider.create(
                    new RoleAssignmentCreateRequest(
                        "subject-1", "ADMIN", ScopeType.PLATFORM, "org-1", null, null),
                    ACTOR))
        .isInstanceOf(InvalidRequestException.class);
    verify(repository, never()).save(any());
  }

  @Test
  void createRejectsOrganizationWithoutScopeId() {
    assertThatThrownBy(
            () ->
                provider.create(
                    new RoleAssignmentCreateRequest(
                        "subject-1", "ADMIN", ScopeType.ORGANIZATION, null, null, null),
                    ACTOR))
        .isInstanceOf(InvalidRequestException.class);
    verify(roleService, never()).findByCode(any());
  }

  @Test
  void createRejectsUnknownRole() {
    when(roleService.findByCode("inconnue"))
        .thenThrow(new ResourceNotFoundException("Role introuvable: inconnue"));

    assertThatThrownBy(
            () ->
                provider.create(
                    new RoleAssignmentCreateRequest(
                        "subject-1", "inconnue", ScopeType.PLATFORM, null, null, null),
                    ACTOR))
        .isInstanceOf(ResourceNotFoundException.class);
    verify(repository, never()).save(any());
  }

  @Test
  void changeStateToInactiveAuditsRevocation() {
    UUID targetRoleId = UUID.randomUUID();
    UUID adminRoleId = UUID.randomUUID();
    SubjectRoleAssignment entity = assignment(targetRoleId, ScopeType.ORGANIZATION, "org-1");
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(roleService.findById(targetRoleId)).thenReturn(role(targetRoleId, "PROJECT_MANAGER"));
    when(roleService.findPermissions(targetRoleId))
        .thenReturn(new RolePermissionsResponse(targetRoleId, List.of("project.read")));
    when(repository.findEffective(
            ACTOR, ScopeType.ORGANIZATION, "org-1", ScopeType.PLATFORM, AssignmentState.ACTIVE))
        .thenReturn(List.of(assignment(adminRoleId, ScopeType.PLATFORM, null)));
    when(roleService.findPermissionCodesByRoleIds(List.of(adminRoleId)))
        .thenReturn(Map.of(adminRoleId, List.of("project.read")));
    when(repository.save(any(SubjectRoleAssignment.class)))
        .thenAnswer(invocation -> invocation.getArgument(0));
    when(mapper.toResponse(any(SubjectRoleAssignment.class), eq("PROJECT_MANAGER")))
        .thenAnswer(invocation -> response(invocation.getArgument(0), "PROJECT_MANAGER"));

    provider.changeState(entity.getId(), AssignmentState.INACTIVE, ACTOR);

    assertThat(entity.getState()).isEqualTo(AssignmentState.INACTIVE);
    ArgumentCaptor<SecurityChangeAuditCommand> audit =
        ArgumentCaptor.forClass(SecurityChangeAuditCommand.class);
    verify(auditService).recordChange(audit.capture());
    assertThat(audit.getValue().changeType()).isEqualTo(ChangeType.REVOCATION);
    assertThat(audit.getValue().scopeType()).isEqualTo(ScopeType.ORGANIZATION);
    assertThat(audit.getValue().scopeId()).isEqualTo("org-1");
  }

  @Test
  void changeStateRejectsWhenActorLacksPermission() {
    UUID targetRoleId = UUID.randomUUID();
    UUID adminRoleId = UUID.randomUUID();
    SubjectRoleAssignment entity = assignment(targetRoleId, ScopeType.PLATFORM, null);
    when(repository.findById(entity.getId())).thenReturn(Optional.of(entity));
    when(roleService.findById(targetRoleId)).thenReturn(role(targetRoleId, "OWNER"));
    when(roleService.findPermissions(targetRoleId))
        .thenReturn(new RolePermissionsResponse(targetRoleId, List.of("organization.delete")));
    when(repository.findEffective(
            ACTOR, ScopeType.PLATFORM, null, ScopeType.PLATFORM, AssignmentState.ACTIVE))
        .thenReturn(List.of(assignment(adminRoleId, ScopeType.PLATFORM, null)));
    when(roleService.findPermissionCodesByRoleIds(List.of(adminRoleId)))
        .thenReturn(Map.of(adminRoleId, List.of("project.read")));

    assertThatThrownBy(() -> provider.changeState(entity.getId(), AssignmentState.INACTIVE, ACTOR))
        .isInstanceOf(AccessDeniedException.class);
    verify(repository, never()).save(any());
  }

  @Test
  void effectiveRightsUnionsPlatformAndScopeAndDeduplicates() {
    UUID roleA = UUID.randomUUID();
    UUID roleB = UUID.randomUUID();
    when(repository.findEffective(
            "subject-1",
            ScopeType.ORGANIZATION,
            "org-1",
            ScopeType.PLATFORM,
            AssignmentState.ACTIVE))
        .thenReturn(
            List.of(
                assignment(roleA, ScopeType.PLATFORM, null),
                assignment(roleB, ScopeType.ORGANIZATION, "org-1")));
    when(roleService.findAllByIds(List.of(roleA, roleB)))
        .thenReturn(List.of(role(roleA, "A"), role(roleB, "B")));
    when(roleService.findPermissionCodesByRoleIds(List.of(roleA, roleB)))
        .thenReturn(Map.of(roleA, List.of("p1"), roleB, List.of("p2", "p1")));

    SubjectEffectiveRightsResponse result =
        provider.effectiveRights("subject-1", ScopeType.ORGANIZATION, "org-1");

    assertThat(result.roleCodes()).containsExactly("A", "B");
    assertThat(result.permissionCodes()).containsExactly("p1", "p2");
  }

  @Test
  void effectiveRightsRejectsBlankSubjectId() {
    assertThatThrownBy(() -> provider.effectiveRights(" ", ScopeType.PLATFORM, null))
        .isInstanceOf(InvalidRequestException.class);
  }

  @Test
  void effectiveRightsRejectsNullScopeType() {
    assertThatThrownBy(() -> provider.effectiveRights("subject-1", null, null))
        .isInstanceOf(InvalidRequestException.class);
  }

  @Test
  void findAllRejectsNegativePage() {
    assertThatThrownBy(() -> provider.findAll(-1, 10, null, null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    verify(repository, never()).search(any(), any(), any(), any(), any(Pageable.class));
  }

  @Test
  void findAllBoundsOversizedPageAndSortsByCreatedAt() {
    when(repository.search(isNull(), isNull(), isNull(), isNull(), any(Pageable.class)))
        .thenReturn(new PageImpl<>(List.of(), PageRequest.of(0, 100), 0));

    provider.findAll(0, 1000, null, null, null, null);

    ArgumentCaptor<Pageable> captor = ArgumentCaptor.forClass(Pageable.class);
    verify(repository).search(isNull(), isNull(), isNull(), isNull(), captor.capture());
    assertThat(captor.getValue().getPageSize()).isEqualTo(100);
    assertThat(captor.getValue().getSort().getOrderFor("createdAt").getDirection().isAscending())
        .isTrue();
  }

  private static RoleResponse role(UUID id, String code) {
    return new RoleResponse(id, code, "Role " + code, "d", RoleState.ACTIVE, 0L, NOW, NOW);
  }

  private static SubjectRoleAssignment assignment(UUID roleId, ScopeType type, String scopeId) {
    return SubjectRoleAssignment.builder()
        .id(UUID.randomUUID())
        .subjectId("subject-" + roleId)
        .roleId(roleId)
        .scopeType(type)
        .scopeId(scopeId)
        .state(AssignmentState.ACTIVE)
        .grantedBy(ACTOR)
        .grantedAt(NOW)
        .createdAt(NOW)
        .updatedAt(NOW)
        .build();
  }

  private static AssignmentResponse response(SubjectRoleAssignment entity, String roleCode) {
    return new AssignmentResponse(
        entity.getId(),
        entity.getSubjectId(),
        roleCode,
        entity.getScopeType(),
        entity.getScopeId(),
        entity.getState(),
        entity.getValidFrom(),
        entity.getValidUntil(),
        entity.getGrantedBy(),
        entity.getGrantedAt(),
        entity.getVersion(),
        entity.getCreatedAt(),
        entity.getUpdatedAt());
  }
}
