package fr.ece.security_service.audit.repository;

import fr.ece.security_service.audit.entities.SecurityChangeAudit;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Acces en lecture seule a l'historique des changements. */
public interface SecurityChangeAuditRepository extends JpaRepository<SecurityChangeAudit, UUID> {}
