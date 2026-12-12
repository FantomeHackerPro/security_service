package fr.ece.security_service.integration.identity;

import fr.ece.security_service.integration.identity.events.RolePermissionsChangedEvent;
import fr.ece.security_service.integration.identity.events.SubjectPermissionsChangedEvent;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Declenche la republication des permissions chez Identity apres le commit des mutations
 * (affectations, roles) : aucun appel reseau dans une transaction SQL. Best-effort assure par
 * {@link PermissionsSyncService}.
 */
@Component
public class PermissionsSyncEventListener {

  private final PermissionsSyncService permissionsSyncService;

  public PermissionsSyncEventListener(PermissionsSyncService permissionsSyncService) {
    this.permissionsSyncService = permissionsSyncService;
  }

  @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
  public void onSubjectPermissionsChanged(SubjectPermissionsChangedEvent event) {
    permissionsSyncService.publishForSubject(event.subjectId());
  }

  @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
  public void onRolePermissionsChanged(RolePermissionsChangedEvent event) {
    permissionsSyncService.publishForRole(event.roleId());
  }
}
