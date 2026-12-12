package fr.ece.security_service.audit.repository;

import fr.ece.security_service.audit.entities.AuthorizationDecisionAudit;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Acces en lecture seule a l'audit des decisions. */
public interface AuthorizationDecisionAuditRepository
    extends JpaRepository<AuthorizationDecisionAudit, UUID> {}
