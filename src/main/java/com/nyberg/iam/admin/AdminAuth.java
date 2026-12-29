package com.nyberg.iam.admin;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.server.ResponseStatusException;

import java.util.UUID;

public final class AdminAuth {

    /** Public operator client. Every install has one. Admin routes require this client_id. */
    public static final String PLATFORM_CLIENT_ID = "byz-admin";

    private AdminAuth() {}

    public static Jwt requireJwt() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !(auth.getPrincipal() instanceof Jwt jwt)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        return jwt;
    }

    public static UUID organizationId(Jwt jwt) {
        String raw = jwt.getClaimAsString("organization_id");
        if (raw == null || raw.isBlank()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token missing organization_id");
        }
        return UUID.fromString(raw);
    }

    public static UUID subjectUserId(Jwt jwt) {
        try {
            return UUID.fromString(jwt.getSubject());
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token subject is not a user id");
        }
    }

    /**
     * Product services may change users only inside their own organization.
     * The operator client may act on any organization.
     */
    public static void requireSameOrgUnlessPlatform(Jwt jwt, UUID orgId) {
        String clientId = jwt.getClaimAsString("client_id");
        if (PLATFORM_CLIENT_ID.equals(clientId)) {
            return;
        }
        if (!organizationId(jwt).equals(orgId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Organization mismatch");
        }
    }
}
