package fr.ece.security_service.integration.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.services.AssignmentService;
import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.integration.identity.dtos.response.PermissionsResyncResponse;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class PermissionsSyncServiceProviderTest {

  @Mock private AssignmentService assignmentService;
  @Mock private IdentityPermissionsClient identityPermissionsClient;

  private PermissionsSyncServiceProvider service;
  private SimpleMeterRegistry meterRegistry;

  @BeforeEach
  void setUp() {
    meterRegistry = new SimpleMeterRegistry();
    service =
        new PermissionsSyncServiceProvider(
            assignmentService, identityPermissionsClient, meterRegistry);
  }

  @Test
  void publishForSubjectSendsPlatformEffectiveCodes() {
    when(assignmentService.effectiveRights("sub-1", ScopeType.PLATFORM, null))
        .thenReturn(
            new SubjectEffectiveRightsResponse(
                "sub-1", ScopeType.PLATFORM, null, List.of(), List.of("security.role.read")));

    service.publishForSubject("sub-1");

    verify(identityPermissionsClient).publishPermissions("sub-1", List.of("security.role.read"));
    assertThat(
            meterRegistry
                .counter("security.identity.permissions.publish", "outcome", "success")
                .count())
        .isEqualTo(1.0);
  }

  @Test
  void publishForSubjectIsBestEffortOnFailure() {
    when(assignmentService.effectiveRights("sub-1", ScopeType.PLATFORM, null))
        .thenReturn(
            new SubjectEffectiveRightsResponse(
                "sub-1", ScopeType.PLATFORM, null, List.of(), List.of()));
    doThrow(new IdentityIntegrationException("down"))
        .when(identityPermissionsClient)
        .publishPermissions(eq("sub-1"), any());

    service.publishForSubject("sub-1");

    assertThat(
            meterRegistry
                .counter("security.identity.permissions.publish", "outcome", "failure")
                .count())
        .isEqualTo(1.0);
  }

  @Test
  void publishForRolePublishesEachActiveSubject() {
    UUID roleId = UUID.randomUUID();
    when(assignmentService.findActiveSubjectIdsByRoleId(roleId)).thenReturn(List.of("s1", "s2"));
    when(assignmentService.effectiveRights(any(), eq(ScopeType.PLATFORM), isNull()))
        .thenReturn(
            new SubjectEffectiveRightsResponse(
                "x", ScopeType.PLATFORM, null, List.of(), List.of("c")));

    service.publishForRole(roleId);

    verify(identityPermissionsClient).publishPermissions(eq("s1"), any());
    verify(identityPermissionsClient).publishPermissions(eq("s2"), any());
  }

  @Test
  void resyncAllCountsPublishedAndFailed() {
    when(assignmentService.findAllActiveSubjectIds()).thenReturn(List.of("ok", "ko"));
    when(assignmentService.effectiveRights(any(), eq(ScopeType.PLATFORM), isNull()))
        .thenReturn(
            new SubjectEffectiveRightsResponse(
                "x", ScopeType.PLATFORM, null, List.of(), List.of()));
    doNothing().when(identityPermissionsClient).publishPermissions(any(), any());
    doThrow(new IdentityIntegrationException("down"))
        .when(identityPermissionsClient)
        .publishPermissions(eq("ko"), any());

    PermissionsResyncResponse result = service.resyncAll();

    assertThat(result.subjects()).isEqualTo(2);
    assertThat(result.published()).isEqualTo(1);
    assertThat(result.failed()).isEqualTo(1);
    verify(identityPermissionsClient, never()).publishPermissions(isNull(), any());
  }
}
