package com.example.demo.service;

import com.example.demo.dto.LoginRequest;
import com.example.demo.dto.LoginResponse;
import com.example.demo.entity.RefreshToken;
import com.example.demo.entity.User;
import com.example.demo.repository.RefreshTokenRepository;
import com.example.demo.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;
    private final PasswordEncoder passwordEncoder;

    @Value("${jwt.refresh-token-expiry}")
    private long refreshTokenExpiry;

    @Transactional
    public LoginResponse login(LoginRequest request) {
        // 1. find user by email
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("Invalid email or password"));

        // 2. verify password
        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new RuntimeException("Invalid email or password");
        }

        // 3. generate access token
        String accessToken = jwtService.generateAccessToken(user.getEmail(), user.getUser_id());

        // 4. reuse existing refresh token if valid, otherwise create new one
        String refreshToken = resolveRefreshToken(user);

        return new LoginResponse(accessToken, refreshToken, user.getUser_id(), user.getEmail());
    }

    @Transactional
    public String refresh(String refreshToken) {
        RefreshToken stored = refreshTokenRepository.findByToken(refreshToken)
                .orElseThrow(() -> new RuntimeException("Invalid refresh token"));

        if (stored.isExpired() || stored.getExpiresAt().isBefore(LocalDateTime.now())) {
            stored.setExpired(true);
            refreshTokenRepository.save(stored);
            throw new RuntimeException("Refresh token expired, please login again");
        }

        // generate new access token
        User user = stored.getUser();
        return jwtService.generateAccessToken(user.getEmail(), user.getUser_id());
    }

    @Transactional
    public void logout(String userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("User not found"));
        refreshTokenRepository.deleteByUser(user);
    }

    private String resolveRefreshToken(User user) {
        return refreshTokenRepository.findByUser(user)
                .map(existing -> {
                    boolean isExpiredFlag = existing.isExpired();
                    boolean isExpiredTime = existing.getExpiresAt().isBefore(LocalDateTime.now());

                    if (!isExpiredFlag && !isExpiredTime) {
                        // valid token exists — reuse it
                        return existing.getToken();
                    } else {
                        // expired — mark it and create a fresh one
                        existing.setExpired(true);
                        refreshTokenRepository.save(existing);
                        return createRefreshToken(user);
                    }
                })
                .orElseGet(() -> createRefreshToken(user)); // no token found — create fresh
    }

    private String createRefreshToken(User user) {
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setToken(UUID.randomUUID().toString());
        refreshToken.setUser(user);
        refreshToken.setExpiresAt(LocalDateTime.now().plusSeconds(refreshTokenExpiry / 1000));
        refreshTokenRepository.save(refreshToken);

        return refreshToken.getToken();
    }
}