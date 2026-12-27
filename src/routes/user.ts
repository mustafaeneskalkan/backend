import express from 'express';
import UserController from '../controllers/user.js';
import { authenticateToken, authenticateRefreshToken, requireEmailVerification } from '../middleware/auth.js';
import { requireCsrf } from '../middleware/csrf.js';
import { requireStrings } from '../middleware/require-strings.js';
import { loginRateLimit } from '../middleware/login-rate-limit.js';
import {
  changeEmailRateLimit,
  passwordResetRateLimit,
  registerRateLimit,
  resendVerificationRateLimit,
} from '../middleware/email-rate-limit.js';

const router = express.Router();

// CSRF double-submit protection (no-op for GET/HEAD/OPTIONS)
router.use(requireCsrf);

// Public routes (no authentication required)
router.post('/register', requireStrings('username', 'email', 'password'), registerRateLimit, UserController.register.bind(UserController));
router.post('/login', requireStrings('usernameOrEmail', 'password'), loginRateLimit, UserController.login.bind(UserController));
router.post('/refresh-token', authenticateRefreshToken, UserController.refreshToken.bind(UserController));
router.post('/verify-email', requireStrings('token'), UserController.verifyEmail.bind(UserController));
router.post('/verify-email-change', requireStrings('token'), UserController.verifyEmailChange.bind(UserController));
router.post('/resend-verification', requireStrings('email'), resendVerificationRateLimit, UserController.resendVerification.bind(UserController));

// No authentication: logout has to clear the cookies of an expired or revoked session too
router.post('/logout', UserController.logout.bind(UserController));

// Protected routes (authentication required)
router.post('/logout-all', authenticateToken, UserController.logoutAll.bind(UserController));
router.get('/session', authenticateToken, UserController.getSession.bind(UserController));
router.get('/sessions', authenticateToken, UserController.getSessions.bind(UserController));
router.delete('/sessions/:sessionId', authenticateToken, UserController.terminateSession.bind(UserController));

router.post('/change-email', authenticateToken, requireEmailVerification, requireStrings('newEmail'), changeEmailRateLimit, UserController.changeEmail.bind(UserController));
router.post('/change-password', authenticateToken, requireStrings('currentPassword', 'newPassword'), UserController.changePassword.bind(UserController));
router.post('/request-password-change', requireStrings('email'), passwordResetRateLimit, UserController.requestPasswordReset.bind(UserController));
router.post('/reset-password', requireStrings('token', 'newPassword'), UserController.resetPassword.bind(UserController));


export default router;
