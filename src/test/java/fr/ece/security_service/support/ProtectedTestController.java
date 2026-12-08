package fr.ece.security_service.support;

import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Endpoint de test uniquement : sert a exercer le refus 403 du controle d'acces (R35) tant que le
 * service n'expose pas encore d'endpoint metier protege par autorite.
 */
@RestController
@RequestMapping("/test/protected")
public class ProtectedTestController {

  @GetMapping
  @PreAuthorize("hasAuthority('test.read')")
  public Map<String, String> read() {
    return Map.of("status", "ok");
  }
}
