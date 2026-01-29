package ru.yakovlev.jwt.service;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import ru.yakovlev.jwt.dto.LoginRequest;
import ru.yakovlev.jwt.dto.RefreshTokenRequest;
import ru.yakovlev.jwt.dto.RegisterRequest;
import ru.yakovlev.jwt.dto.TokenPair;
import ru.yakovlev.jwt.exception.UserAlreadyExistsException;
import ru.yakovlev.jwt.model.Role;
import ru.yakovlev.jwt.model.User;
import ru.yakovlev.jwt.repository.UserRepository;
import ru.yakovlev.jwt.util.JwtUtils;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
@Slf4j
@Transactional(readOnly = true)
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtUtils jwtUtils;
    private final OurUserDetailedService ourUserDetailedService;

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCK_TIME_DURATION = 15;

    @Transactional
    public User registerUser(RegisterRequest registerRequest) throws UserAlreadyExistsException {
        if (userRepository.existsByEmail(registerRequest.getEmail())) {
            throw new UserAlreadyExistsException("User with email " + registerRequest.getEmail() + " already exists!");
        }

        User user = new User();
        user.setUsername(registerRequest.getUsername());
        user.setPassword(passwordEncoder.encode(registerRequest.getPassword()));
        user.setEmail(registerRequest.getEmail());
        user.setFailedAttempt(0);
        user.setIsAccountNonLocked(true);
        if (user.getRole() == null) {
            user.setRole(Role.USER);
        }
        log.info("User registered successfully: {}", user.getUsername());
        return userRepository.save(user);
    }

    @Transactional
    public void unblockUser(User user) {
        user.setIsAccountNonLocked(true);
        user.setFailedAttempt(0);
        user.setLockTime(null);
        userRepository.save(user);
        log.info("Account {} has been unlocked", user.getUsername());
    }

    @Transactional
    public void blockUser(User user) {
        user.setIsAccountNonLocked(false);
        user.setLockTime(LocalDateTime.now());
        userRepository.save(user);
        log.info("Account {} has been locked", user.getUsername());
    }

    private boolean isLockTimeExpired(LocalDateTime lockTime) {
        return lockTime.plusMinutes(LOCK_TIME_DURATION).isBefore(LocalDateTime.now());
    }

    public TokenPair login(LoginRequest loginRequest) {
        User user = userRepository.findByUsername(loginRequest.getUsername()).
                orElseThrow(() -> new BadCredentialsException("Invalid username or password"));

        if (user.getLockTime() != null) {
            if (isLockTimeExpired(user.getLockTime())) {
                unblockUser(user);
            } else {
                log.warn("User {} has been unlocked", user.getUsername());
                throw new LockedException("Account is locked! Try again later.");
            }
        }

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginRequest.getUsername(),
                            loginRequest.getPassword()
                    )
            );

            user.setFailedAttempt(0);
            user.setLockTime(null);
            userRepository.save(user);

            log.info("Successful login for user: {}", loginRequest.getUsername());
            SecurityContextHolder.getContext().setAuthentication(authentication);
            return jwtUtils.generateTokenPair(authentication);
        } catch (BadCredentialsException e) {
            user.setFailedAttempt(user.getFailedAttempt() + 1);
            log.warn("Failed login attempt for user: {}. Attempt: {}",
                    loginRequest.getUsername(), user.getFailedAttempt());
            if (user.getFailedAttempt() >= MAX_FAILED_ATTEMPTS) {
                blockUser(user);
                log.warn("Account {} locked due to {} failed attempts",
                        user.getUsername(), MAX_FAILED_ATTEMPTS);
                throw new LockedException("Account locked due to too many failed attempts");
            }
            userRepository.save(user);
            throw new BadCredentialsException("Invalid username or password");
        } catch (AuthenticationException e) {
            log.error("Authentication error for user: {}", loginRequest.getUsername(), e);
            throw e;
        }
    }

    public TokenPair refreshToken(@Valid RefreshTokenRequest request) {

        String refreshToken = request.getRefreshToken();

        if (!jwtUtils.isRefreshToken(refreshToken)) {
            throw new IllegalArgumentException("Invalid refresh token");
        }

        String user = jwtUtils.extractUsernameFromToken(refreshToken);
        UserDetails userDetails = ourUserDetailedService.loadUserByUsername(user);

        if (userDetails == null) {
            throw new IllegalArgumentException("User not found");
        }

        UsernamePasswordAuthenticationToken authentication =
                new UsernamePasswordAuthenticationToken(userDetails,
                        null,
                        userDetails.getAuthorities()
                );

        String accessToken = jwtUtils.generateAccessToken(authentication);
        return new  TokenPair(accessToken, refreshToken);

    }
}