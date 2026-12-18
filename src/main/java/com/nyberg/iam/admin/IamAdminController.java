package com.nyberg.iam.admin;

import com.nyberg.iam.dto.MeResponse;
import com.nyberg.iam.dto.UpdateMeRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin/iam")
@RequiredArgsConstructor
public class IamAdminController {

    private final IamAdminService service;

    // ── Orgs ──────────────────────────────────────────────────────────────────

    @GetMapping("/ping")
    public java.util.Map<String, String> ping() {
        return java.util.Map.of("status", "ok", "service", "iam-admin");
    }

    // ── Platform operators (byz-admin org users) ──────────────────────────────

    @GetMapping("/operators")
    public List<OperatorUserResponse> listOperators() {
        Jwt jwt = AdminAuth.requireJwt();
        return service.listOperators(AdminAuth.organizationId(jwt));
    }

    @PostMapping("/operators")
    @ResponseStatus(HttpStatus.CREATED)
    public OperatorUserResponse createOperator(@Valid @RequestBody CreateOperatorUserRequest req) {
        Jwt jwt = AdminAuth.requireJwt();
        return service.createOperator(AdminAuth.organizationId(jwt), req);
    }

    @DeleteMapping("/operators/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deactivateOperator(@PathVariable UUID id) {
        Jwt jwt = AdminAuth.requireJwt();
        service.deactivateOperator(AdminAuth.organizationId(jwt), id, AdminAuth.subjectUserId(jwt));
    }

    @PostMapping("/operators/{id}/restore")
    public OperatorUserResponse restoreOperator(@PathVariable UUID id) {
        Jwt jwt = AdminAuth.requireJwt();
        return service.restoreOperator(AdminAuth.organizationId(jwt), id);
    }

    @PostMapping("/operators/{id}/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void setOperatorPassword(@PathVariable UUID id, @Valid @RequestBody SetOperatorPasswordRequest req) {
        Jwt jwt = AdminAuth.requireJwt();
        service.setOperatorPassword(AdminAuth.organizationId(jwt), id, req);
    }

    @PatchMapping("/orgs/{orgId}/users/{userId}")
    public MeResponse updateOrgUser(
            @PathVariable UUID orgId,
            @PathVariable UUID userId,
            @Valid @RequestBody UpdateMeRequest req
    ) {
        Jwt jwt = AdminAuth.requireJwt();
        if (!AdminAuth.organizationId(jwt).equals(orgId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Organization mismatch");
        }
        return service.updateOrgUser(orgId, userId, req);
    }

    @PostMapping("/orgs/{orgId}/users/{userId}/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void setOrgUserPassword(
            @PathVariable UUID orgId,
            @PathVariable UUID userId,
            @Valid @RequestBody SetOrgUserPasswordRequest req
    ) {
        Jwt jwt = AdminAuth.requireJwt();
        if (!AdminAuth.organizationId(jwt).equals(orgId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Organization mismatch");
        }
        service.setOrgUserPassword(orgId, userId, req.password());
    }

    @PostMapping("/orgs/{orgId}/users/{userId}/invalidate")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void invalidateOrgUser(@PathVariable UUID orgId, @PathVariable UUID userId) {
        Jwt jwt = AdminAuth.requireJwt();
        if (!AdminAuth.organizationId(jwt).equals(orgId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Organization mismatch");
        }
        service.invalidateOrgUser(orgId, userId, jwt.getSubject());
    }

    @PostMapping("/orgs/{orgId}/users/{userId}/restore")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void restoreOrgUser(@PathVariable UUID orgId, @PathVariable UUID userId) {
        Jwt jwt = AdminAuth.requireJwt();
        if (!AdminAuth.organizationId(jwt).equals(orgId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Organization mismatch");
        }
        service.restoreOrgUser(orgId, userId);
    }

    @GetMapping("/orgs")
    public List<OrgResponse> listOrgs() {
        return service.listOrgs();
    }

    @PostMapping("/orgs")
    @ResponseStatus(HttpStatus.CREATED)
    public OrgResponse createOrg(@Valid @RequestBody CreateOrgRequest req) {
        return service.createOrg(req);
    }

    @DeleteMapping("/orgs/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteOrg(@PathVariable UUID id) {
        service.deleteOrg(id);
    }

    // ── Tenants ───────────────────────────────────────────────────────────────

    @GetMapping("/orgs/{orgId}/tenants")
    public List<TenantResponse> listTenants(@PathVariable UUID orgId) {
        return service.listTenants(orgId);
    }

    @PostMapping("/orgs/{orgId}/tenants")
    @ResponseStatus(HttpStatus.CREATED)
    public TenantResponse createTenant(@PathVariable UUID orgId, @Valid @RequestBody CreateTenantRequest req) {
        return service.createTenant(orgId, req);
    }

    @DeleteMapping("/orgs/{orgId}/tenants/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteTenant(@PathVariable UUID orgId, @PathVariable UUID id) {
        service.deleteTenant(orgId, id);
    }

    // ── Clients ───────────────────────────────────────────────────────────────

    @GetMapping("/orgs/{orgId}/clients")
    public List<ClientResponse> listClients(@PathVariable UUID orgId) {
        return service.listClients(orgId);
    }

    @PostMapping("/orgs/{orgId}/clients")
    @ResponseStatus(HttpStatus.CREATED)
    public ClientCreatedResponse createClient(@PathVariable UUID orgId, @Valid @RequestBody CreateClientRequest req) {
        return service.createClient(orgId, req);
    }

    @PatchMapping("/orgs/{orgId}/clients/{id}")
    public ClientResponse updateClient(@PathVariable UUID orgId, @PathVariable UUID id,
                                       @RequestBody UpdateClientRequest req) {
        return service.updateClient(orgId, id, req);
    }

    @PostMapping("/orgs/{orgId}/clients/{id}/rotate-secret")
    public ClientCreatedResponse rotateSecret(@PathVariable UUID orgId, @PathVariable UUID id) {
        return service.rotateSecret(orgId, id);
    }

    @DeleteMapping("/orgs/{orgId}/clients/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteClient(@PathVariable UUID orgId, @PathVariable UUID id) {
        service.deleteClient(orgId, id);
    }
}
