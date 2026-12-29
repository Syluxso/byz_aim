package com.nyberg.iam.config;

import com.nyberg.iam.admin.AdminAuth;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PlatformAdminClientFilterTest {

    private static final String ORG = "11111111-1111-1111-1111-111111111111";
    private static final String USER = "22222222-2222-2222-2222-222222222222";
    private static final String TENANT = "33333333-3333-3333-3333-333333333333";

    private final PlatformAdminClientFilter filter = new PlatformAdminClientFilter();

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void otherClientIsForbiddenOnOrgList() throws Exception {
        AtomicBoolean continued = new AtomicBoolean();
        MockHttpServletResponse response = invoke("GET", "/api/v1/admin/iam/orgs", "swell-app", continued);
        assertEquals(403, response.getStatus());
        assertTrue(response.getContentAsString().contains("byz-admin"));
        assertFalse(continued.get());
    }

    @Test
    void byzAdminReachesOrgList() throws Exception {
        AtomicBoolean continued = new AtomicBoolean();
        MockHttpServletResponse response = invoke("GET", "/api/v1/admin/iam/orgs", AdminAuth.PLATFORM_CLIENT_ID, continued);
        assertEquals(200, response.getStatus());
        assertTrue(continued.get());
    }

    @Test
    void missingClientIdIsForbidden() throws Exception {
        AtomicBoolean continued = new AtomicBoolean();
        SecurityContextHolder.getContext().setAuthentication(token(null));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/admin/iam/orgs");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, continueChain(continued));
        assertEquals(403, response.getStatus());
        assertFalse(continued.get());
    }

    @Test
    void blankClientIdIsForbidden() throws Exception {
        AtomicBoolean continued = new AtomicBoolean();
        MockHttpServletResponse response = invoke("GET", "/api/v1/admin/db/tables", "  ", continued);
        assertEquals(403, response.getStatus());
        assertFalse(continued.get());
    }

    @Test
    void logsAndMicrosoftConfigRequireByzAdmin() throws Exception {
        AtomicBoolean logs = new AtomicBoolean();
        assertEquals(403, invoke("GET", "/api/v1/admin/logs", "swell-admin", logs).getStatus());
        assertFalse(logs.get());

        AtomicBoolean microsoft = new AtomicBoolean();
        assertEquals(403, invoke("POST", "/api/v1/admin/iam/microsoft-config", "swell-api", microsoft).getStatus());
        assertFalse(microsoft.get());

        AtomicBoolean allowedLogs = new AtomicBoolean();
        invoke("GET", "/api/v1/admin/logs", AdminAuth.PLATFORM_CLIENT_ID, allowedLogs);
        assertTrue(allowedLogs.get());
    }

    @Test
    void roleAssignAndImportStayOperatorOnly() throws Exception {
        AtomicBoolean assign = new AtomicBoolean();
        assertEquals(403, invoke(
                "POST",
                "/api/v1/admin/iam/orgs/" + ORG + "/users/" + USER + "/roles",
                "swell-app",
                assign).getStatus());
        assertFalse(assign.get());

        AtomicBoolean imported = new AtomicBoolean();
        assertEquals(403, invoke(
                "POST",
                "/api/v1/admin/iam/orgs/" + ORG + "/roles/import",
                "swell-app",
                imported).getStatus());
        assertFalse(imported.get());
    }

    @Test
    void directoryRoleSyncKeepsTheCallerClient() throws Exception {
        String orgRole = "/api/v1/admin/iam/orgs/" + ORG + "/users/" + USER + "/org-role";
        String tenantRole = "/api/v1/admin/iam/orgs/" + ORG + "/users/" + USER + "/tenant-roles/" + TENANT;

        AtomicBoolean putOrg = new AtomicBoolean();
        invoke("PUT", orgRole, "swell-app", putOrg);
        assertTrue(putOrg.get());

        AtomicBoolean putTenant = new AtomicBoolean();
        invoke("PUT", tenantRole, "gears-api", putTenant);
        assertTrue(putTenant.get());

        AtomicBoolean deleteTenant = new AtomicBoolean();
        invoke("DELETE", tenantRole, "swell-api", deleteTenant);
        assertTrue(deleteTenant.get());
    }

    @Test
    void orgServiceCanMaintainItsOwnUsers() throws Exception {
        String user = "/api/v1/admin/iam/orgs/" + ORG + "/users/" + USER;
        AtomicBoolean patch = new AtomicBoolean();
        invoke("PATCH", user, "perimeter-api", patch);
        assertTrue(patch.get());

        AtomicBoolean password = new AtomicBoolean();
        invoke("POST", user + "/password", "perimeter-api", password);
        assertTrue(password.get());

        AtomicBoolean invalidate = new AtomicBoolean();
        invoke("POST", user + "/invalidate", "perimeter-api", invalidate);
        assertTrue(invalidate.get());

        AtomicBoolean restore = new AtomicBoolean();
        invoke("POST", user + "/restore", "perimeter-api", restore);
        assertTrue(restore.get());
    }

    @Test
    void orgUserMaintenanceDoesNotOpenOperatorRoutes() throws Exception {
        String user = "/api/v1/admin/iam/orgs/" + ORG + "/users/" + USER;
        AtomicBoolean getUser = new AtomicBoolean();
        assertEquals(403, invoke("GET", user, "perimeter-api", getUser).getStatus());
        assertFalse(getUser.get());

        AtomicBoolean putPassword = new AtomicBoolean();
        assertEquals(403, invoke("PUT", user + "/password", "perimeter-api", putPassword).getStatus());
        assertFalse(putPassword.get());

        AtomicBoolean clients = new AtomicBoolean();
        assertEquals(403, invoke("GET", "/api/v1/admin/iam/orgs/" + ORG + "/clients", "perimeter-api", clients).getStatus());
        assertFalse(clients.get());
    }

    @Test
    void directorySyncDoesNotOpenNearbyAdminRoutes() throws Exception {
        String orgRole = "/api/v1/admin/iam/orgs/" + ORG + "/users/" + USER + "/org-role";
        AtomicBoolean post = new AtomicBoolean();
        assertEquals(403, invoke("POST", orgRole, "swell-app", post).getStatus());
        assertFalse(post.get());

        AtomicBoolean deleteOrgRole = new AtomicBoolean();
        assertEquals(403, invoke("DELETE", orgRole, "swell-app", deleteOrgRole).getStatus());
        assertFalse(deleteOrgRole.get());

        AtomicBoolean getTenant = new AtomicBoolean();
        assertEquals(403, invoke(
                "GET",
                "/api/v1/admin/iam/orgs/" + ORG + "/users/" + USER + "/tenant-roles/" + TENANT,
                "swell-app",
                getTenant).getStatus());
        assertFalse(getTenant.get());

        AtomicBoolean clients = new AtomicBoolean();
        assertEquals(403, invoke(
                "GET",
                "/api/v1/admin/iam/orgs/" + ORG + "/clients",
                "swell-app",
                clients).getStatus());
        assertFalse(clients.get());
    }

    @Test
    void productRoutesAreUntouched() throws Exception {
        AtomicBoolean me = new AtomicBoolean();
        invoke("GET", "/api/v1/me", "swell-app", me);
        assertTrue(me.get());

        AtomicBoolean keys = new AtomicBoolean();
        invoke("POST", "/api/v1/orgs/" + ORG + "/api-keys", "swell-api", keys);
        assertTrue(keys.get());

        AtomicBoolean login = new AtomicBoolean();
        invoke("POST", "/api/v1/login", null, login);
        assertTrue(login.get());
    }

    @Test
    void missingAuthenticationPassesThrough() throws Exception {
        AtomicBoolean continued = new AtomicBoolean();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/admin/iam/orgs");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, continueChain(continued));
        assertTrue(continued.get());
        assertEquals(200, response.getStatus());
    }

    @Test
    void byzAdminMayCrossOrganizationsAndAProductClientMayNot() {
        UUID org = UUID.fromString(ORG);
        UUID other = UUID.fromString(TENANT);
        AdminAuth.requireSameOrgUnlessPlatform(jwtWithOrg(AdminAuth.PLATFORM_CLIENT_ID, other), org);
        AdminAuth.requireSameOrgUnlessPlatform(jwtWithOrg("perimeter-api", org), org);
        ResponseStatusException denied = assertThrows(
                ResponseStatusException.class,
                () -> AdminAuth.requireSameOrgUnlessPlatform(jwtWithOrg("perimeter-api", other), org));
        assertEquals(403, denied.getStatusCode().value());
    }

    @Test
    void contextPathIsStrippedBeforeTheMatch() throws Exception {
        AtomicBoolean continued = new AtomicBoolean();
        SecurityContextHolder.getContext().setAuthentication(token("swell-app"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/iam/api/v1/admin/iam/orgs");
        request.setContextPath("/iam");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, continueChain(continued));
        assertEquals(403, response.getStatus());
        assertFalse(continued.get());
    }

    private MockHttpServletResponse invoke(String method, String path, String clientId, AtomicBoolean continued)
            throws ServletException, IOException {
        if (clientId == null) {
            SecurityContextHolder.clearContext();
        } else {
            SecurityContextHolder.getContext().setAuthentication(token(clientId));
        }
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, continueChain(continued));
        return response;
    }

    private static FilterChain continueChain(AtomicBoolean continued) {
        return (request, response) -> continued.set(true);
    }

    private static JwtAuthenticationToken token(String clientId) {
        return new JwtAuthenticationToken(jwtWithOrg(clientId, null), AuthorityUtils.NO_AUTHORITIES);
    }

    private static Jwt jwtWithOrg(String clientId, UUID organizationId) {
        Instant now = Instant.parse("2026-01-01T00:00:00Z");
        Map<String, Object> claims = new java.util.HashMap<>();
        claims.put("sub", UUID.randomUUID().toString());
        if (clientId != null) {
            claims.put("client_id", clientId);
        }
        if (organizationId != null) {
            claims.put("organization_id", organizationId.toString());
        }
        return new Jwt("header.payload.sig", now, now.plusSeconds(60), Map.of("alg", "none"), claims);
    }
}
