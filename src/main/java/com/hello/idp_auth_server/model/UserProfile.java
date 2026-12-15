package com.hello.idp_auth_server.model;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.hello.idp_auth_server.config.IdpProperties;

public record UserProfile(
        String sub,
        String email,
        String name,
        String preferredUsername,
        List<String> roles,
        String departmentsName,
        String departmentsFullname,
        Integer departmentsId,
        String staffCode,
        String companyTitle,
        String phone) {

    public static UserProfile from(IdpProperties.User user) {
        String preferredUsername = user.getPreferredUsername();
        if (preferredUsername == null || preferredUsername.isBlank()) {
            int atIndex = user.getEmail().indexOf('@');
            preferredUsername = atIndex > 0 ? user.getEmail().substring(0, atIndex) : user.getSub();
        }

        return new UserProfile(
                user.getSub(),
                user.getEmail(),
                user.getName(),
                preferredUsername,
                user.getRoles() != null ? List.copyOf(user.getRoles()) : List.of(),
                defaultString(user.getDepartmentsName()),
                defaultString(user.getDepartmentsFullname()),
                user.getDepartmentsId(),
                defaultString(user.getStaffCode()),
                defaultString(user.getCompanyTitle()),
                defaultString(user.getPhone()));
    }

    public Map<String, Object> toUserInfoClaims() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", sub);
        claims.put("email", email);
        claims.put("name", name);
        claims.put("displayName", name);
        claims.put("preferred_username", preferredUsername);
        claims.put("roles", roles);
        claims.put("fullname", name);
        claims.put("username", preferredUsername);
        claims.put("departments_name", departmentsName);
        claims.put("departments_fullname", departmentsFullname);
        claims.put("departments_id", departmentsId);
        claims.put("staff_code", staffCode);
        claims.put("company_title", companyTitle);
        claims.put("phone", phone);
        return claims;
    }

    private static String defaultString(String value) {
        return value != null ? value : "";
    }
}
