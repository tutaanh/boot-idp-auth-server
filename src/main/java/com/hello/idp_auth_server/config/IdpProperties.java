package com.hello.idp_auth_server.config;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "idp")
public class IdpProperties {

    private int authorizationCodeTtlSeconds = 600;
    private int accessTokenTtlSeconds = 3600;
    private String issuer = "http://localhost:9014";
    private String signingKeyId = "boot-idp-signing-key";
    private String signingPrivateKeyPem;
    private String signingPublicKeyPem;
    private List<Client> clients = new ArrayList<>();
    private List<User> users = new ArrayList<>();

    public int getAuthorizationCodeTtlSeconds() {
        return authorizationCodeTtlSeconds;
    }

    public void setAuthorizationCodeTtlSeconds(int authorizationCodeTtlSeconds) {
        this.authorizationCodeTtlSeconds = authorizationCodeTtlSeconds;
    }

    public int getAccessTokenTtlSeconds() {
        return accessTokenTtlSeconds;
    }

    public void setAccessTokenTtlSeconds(int accessTokenTtlSeconds) {
        this.accessTokenTtlSeconds = accessTokenTtlSeconds;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public String getSigningKeyId() {
        return signingKeyId;
    }

    public void setSigningKeyId(String signingKeyId) {
        this.signingKeyId = signingKeyId;
    }

    public String getSigningPrivateKeyPem() {
        return signingPrivateKeyPem;
    }

    public void setSigningPrivateKeyPem(String signingPrivateKeyPem) {
        this.signingPrivateKeyPem = signingPrivateKeyPem;
    }

    public String getSigningPublicKeyPem() {
        return signingPublicKeyPem;
    }

    public void setSigningPublicKeyPem(String signingPublicKeyPem) {
        this.signingPublicKeyPem = signingPublicKeyPem;
    }

    public List<Client> getClients() {
        return clients;
    }

    public void setClients(List<Client> clients) {
        this.clients = clients;
    }

    public List<User> getUsers() {
        return users;
    }

    public void setUsers(List<User> users) {
        this.users = users;
    }

    public static class Client {

        private String clientId;
        private List<String> redirectUris = new ArrayList<>();

        public String getClientId() {
            return clientId;
        }

        public void setClientId(String clientId) {
            this.clientId = clientId;
        }

        public List<String> getRedirectUris() {
            return redirectUris;
        }

        public void setRedirectUris(List<String> redirectUris) {
            this.redirectUris = redirectUris;
        }
    }

    public static class User {

        private String sub;
        private String email;
        private String name;
        private String password;
        private String preferredUsername;
        private List<String> roles = new ArrayList<>();
        private String departmentsName = "";
        private String departmentsFullname = "";
        private Integer departmentsId;
        private String staffCode = "";
        private String companyTitle = "";
        private String phone = "";

        public String getSub() {
            return sub;
        }

        public void setSub(String sub) {
            this.sub = sub;
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }

        public String getPreferredUsername() {
            return preferredUsername;
        }

        public void setPreferredUsername(String preferredUsername) {
            this.preferredUsername = preferredUsername;
        }

        public List<String> getRoles() {
            return roles;
        }

        public void setRoles(List<String> roles) {
            this.roles = roles;
        }

        public String getDepartmentsName() {
            return departmentsName;
        }

        public void setDepartmentsName(String departmentsName) {
            this.departmentsName = departmentsName;
        }

        public String getDepartmentsFullname() {
            return departmentsFullname;
        }

        public void setDepartmentsFullname(String departmentsFullname) {
            this.departmentsFullname = departmentsFullname;
        }

        public Integer getDepartmentsId() {
            return departmentsId;
        }

        public void setDepartmentsId(Integer departmentsId) {
            this.departmentsId = departmentsId;
        }

        public String getStaffCode() {
            return staffCode;
        }

        public void setStaffCode(String staffCode) {
            this.staffCode = staffCode;
        }

        public String getCompanyTitle() {
            return companyTitle;
        }

        public void setCompanyTitle(String companyTitle) {
            this.companyTitle = companyTitle;
        }

        public String getPhone() {
            return phone;
        }

        public void setPhone(String phone) {
            this.phone = phone;
        }
    }
}
