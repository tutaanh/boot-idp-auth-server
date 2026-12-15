package com.hello.idp_auth_server.service;

import java.util.Optional;

import org.springframework.stereotype.Service;

import com.hello.idp_auth_server.config.IdpProperties;
import com.hello.idp_auth_server.model.UserProfile;

@Service
public class UserDirectory {

    private final IdpProperties properties;

    public UserDirectory(IdpProperties properties) {
        this.properties = properties;
    }

    public Optional<UserProfile> authenticate(String email, String password) {
        return properties.getUsers().stream()
                .filter(user -> user.getEmail().equalsIgnoreCase(email))
                .filter(user -> user.getPassword().equals(password))
                .findFirst()
                .map(UserProfile::from);
    }
}
