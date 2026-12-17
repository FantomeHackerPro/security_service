package fr.ece.security_service.indicator.controllers.api;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import fr.ece.security_service.support.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Tests d'integration du module indicator: exposition controlee des indicateurs agreges
 * (persistance reelle via Testcontainers).
 */
@AutoConfigureMockMvc
class SecurityIndicatorIntegrationTest extends AbstractIntegrationTest {

  private static final String READ = "security.audit.read";

  @Autowired private MockMvc mockMvc;

  @Test
  void exposesIndicatorsForAuditReader() throws Exception {
    mockMvc
        .perform(
            get("/api/v1/security/indicators")
                .with(jwt().authorities(new SimpleGrantedAuthority(READ))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.permissions.total", greaterThanOrEqualTo(1)))
        .andExpect(jsonPath("$.permissions.active", greaterThanOrEqualTo(1)))
        .andExpect(jsonPath("$.roles.total", greaterThanOrEqualTo(0)))
        .andExpect(jsonPath("$.assignments.total", greaterThanOrEqualTo(0)))
        .andExpect(jsonPath("$.policies.total", greaterThanOrEqualTo(0)))
        .andExpect(jsonPath("$.decisions.allow", greaterThanOrEqualTo(0)))
        .andExpect(jsonPath("$.decisions.deny", greaterThanOrEqualTo(0)));
  }

  @Test
  void requiresAuthentication() throws Exception {
    mockMvc.perform(get("/api/v1/security/indicators")).andExpect(status().isUnauthorized());
  }

  @Test
  void requiresAuditAuthority() throws Exception {
    mockMvc
        .perform(get("/api/v1/security/indicators").with(jwt()))
        .andExpect(status().isForbidden());
  }
}
