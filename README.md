# Backend Template

A robust and production-ready backend template with user authentication, session management, and comprehensive security features. Built with Node.js, Express, TypeScript, and MongoDB.

## Features

### 🔐 Security & Authentication
- **JWT-based Authentication** with access + refresh tokens stored in **httpOnly cookies**
- **Session Management** with multiple device support (up to 5 concurrent sessions)
- **CSRF Protection** using the **double-submit cookie** pattern (`/csrf-token` + `x-xsrf-token` header)
- **CORS Configuration** with credentials support
- **Helmet Security** headers for protection
- **Email Verification** required for sensitive operations
- **Role-based Access Control** (supports an `Admin` role; other roles are app-defined)
- **Password Change Protection** (invalidates all sessions)

### 📊 Logging & Monitoring
- **Winston Logging** with structured JSON format
- **Comprehensive Debug Logs** for authentication flows
- **Request Tracking** with unique request IDs
- **Security Event Monitoring** for failed authentications
- **Performance Metrics** with operation duration tracking

### 🔧 Session Management
- **Automatic Session Cleanup** (hourly scheduled cleanup)
- **Session Statistics** for administrators
- **Device Tracking** with IP address and user agent
- **Session Termination** (single session or all sessions)
- **Session Validation** with activity updates

### 📧 Email Integration
- **Nodemailer Integration** for email verification
- **Email Templates** for user notifications
- **Verification Token System** with JWT-based tokens

## Tech Stack

- **Runtime**: Node.js with TypeScript
- **Framework**: Express.js
- **Database**: MongoDB with Mongoose ODM
- **Authentication**: JWT (jsonwebtoken)
- **Security**: Helmet, CORS, CSRF, bcryptjs
- **Logging**: Winston with Morgan
- **Email**: Nodemailer
- **Scheduling**: node-cron for cleanup tasks
- **Development**: tsx watch for hot reloading

## Project Structure

```
backend/
├── src/
│   ├── controllers/
│   │   └── user.ts              # User authentication & management
│   ├── middleware/
│   │   └── auth.ts              # Authentication middleware
│   ├── models/
│   │   └── user.ts              # User MongoDB schema
│   ├── routes/
│   │   ├── admin.ts             # Admin routes (sessions management)
│   │   └── user.ts              # User routes (auth, profile)
│   ├── types/
│   │   └── custom.d.ts          # TypeScript custom type definitions
│   ├── utils/
│   │   ├── db.ts                # MongoDB connection utility
│   │   ├── logger.ts            # Winston logger configuration
│   │   ├── nodemailer.ts        # Email service configuration
│   │   └── session-cleanup.ts   # Automated session cleanup
│   └── index.ts                 # Application entry point
├── logs/
│   ├── combined.log             # All application logs
│   └── error.log                # Error logs only
├── SESSION_MANAGEMENT.md        # Session management API documentation
├── package.json
├── tsconfig.json
└── README.md
```

## Installation

### Prerequisites
- Node.js (v22.13 or higher)
- MongoDB instance
- SMTP server for email functionality

### Setup

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd backend
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Environment Configuration**
   
   Create a `.env` file in the root directory:
  ```env
  # Server Configuration
  PORT=4000
  NODE_ENV=development

  # Database
  MONGODB_URI=mongodb://localhost:27017/backend

  # JWT Secrets (use strong, unique secrets in production)
  JWT_ACCESS_SECRET=your-super-secret-jwt-key-for-access-tokens
  JWT_REFRESH_SECRET=your-super-secret-jwt-key-for-refresh-tokens

  # Optional: separate secret for email verification tokens
  JWT_EMAIL_VERIFY_SECRET=your-super-secret-jwt-key-for-email-verification

  # Optional: separate secret for password reset tokens
  JWT_PASSWORD_RESET_SECRET=your-super-secret-jwt-key-for-password-reset

  # Optional: HMAC secret for hashing refresh tokens at rest
  REFRESH_TOKEN_HASH_SECRET=your-super-secret-hmac-key

  # CORS Configuration
  CORS_ORIGIN=http://localhost:3000

  # Frontend base URL for the links in emails (see "Frontend pages for email links")
  FRONTEND_URL=http://localhost:3000

  # CSRF Configuration
  CSRF_COOKIE_NAME=XSRF-TOKEN

  # Optional: cookie config
  # COOKIE_SAME_SITE=lax|strict|none
  # COOKIE_SECURE=true|false
  # COOKIE_DOMAIN=example.com

  # Optional: admin auth hardening (only allow /api/admin/auth/* from this origin)
  # CMS_ORIGIN=https://cms.example.com

  # Optional: path of the admin refresh/session cookies as the browser sees it
  # (change it only if a proxy serves this API under another prefix)
  # ADMIN_COOKIE_PATH=/api/admin/auth

  # Optional: session tuning
  # MAX_ACTIVE_SESSIONS_PER_USER=5
  # SESSION_ACTIVITY_THROTTLE_SECONDS=300

  # Optional: failed logins allowed in each window, per account + IP, per IP,
  # and per account from any IP
  # LOGIN_RATE_LIMIT_WINDOW_MINUTES=15
  # LOGIN_RATE_LIMIT_MAX=10
  # LOGIN_RATE_LIMIT_IP_MAX=100
  # LOGIN_RATE_LIMIT_ACCOUNT_MAX=50

  # Optional: requests that send email, allowed in each window: per email address, and
  # per IP. Links in emails work for 2 hours, so keep the window shorter than that.
  # EMAIL_RATE_LIMIT_WINDOW_MINUTES=60
  # EMAIL_RATE_LIMIT_MAX=5
  # EMAIL_RATE_LIMIT_IP_MAX=100

  # Only when all traffic comes through proxies you control (see "Client IP addresses")
  # TRUST_PROXY=1

  # Email (SMTP)
  SMTP_HOST=smtp.example.com
  SMTP_PORT=587
  SMTP_SECURE=false
  SMTP_USER=your-email@example.com
  SMTP_PASS=your-smtp-password
  # Optional: friendly display name in From header
  SMTP_USERNAME=Backend Template

  # Logging
  LOG_LEVEL=debug
  ```

4. **Start the development server**
   ```bash
   npm run dev
   ```

   Or build and start for production:
   ```bash
   npm run build
   npm start
   ```

## API Documentation

### OpenAPI (bundled)

- Source spec (modular): `docs/openapi.yaml` (references `docs/paths/*` + `docs/components/*`)
- Bundle to a single file: `npm run openapi:bundle` → `docs/openapi.bundle.yaml`
- Lint/validate: `npm run openapi:lint`

CSRF uses the double-submit pattern: the server sets an `XSRF-TOKEN` cookie and expects the matching header `x-xsrf-token` on non-GET requests.

Auth is cookie-based: after login/register the server sets `accessToken` / `refreshToken` / `sessionId` as **httpOnly** cookies. Your frontend should send requests with `credentials: 'include'`.

### Authentication Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/users/register` | Register new user | No |
| POST | `/api/users/login` | User login | No |
| POST | `/api/users/logout` | Logout current session (clears the cookies even if the session has expired) | No |
| POST | `/api/users/logout-all` | Logout all sessions | Yes |
| POST | `/api/users/refresh-token` | Refresh access token | No |
| POST | `/api/users/verify-email` | Verify email address | No |
| POST | `/api/users/resend-verification` | Resend verification email | No |

### Frontend pages for email links

Links in emails open these pages under `FRONTEND_URL`. The frontend has to serve them, read `token` from the query string, and send it to the API:

| Page | Sends the token to |
|------|--------------------|
| `/verify-email` | `POST /api/users/verify-email` with `{ token }` |
| `/verify-email-change` | `POST /api/users/verify-email-change` with `{ token }` |
| `/reset-password` | `POST /api/users/reset-password` with `{ token, newPassword }` |

### User Management Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/api/users/session` | Get current session info | Yes |
| GET | `/api/users/sessions` | Get all user sessions | Yes |
| DELETE | `/api/users/sessions/:sessionId` | Terminate specific session | Yes |

### Admin Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/admin/auth/refresh-token` | Refresh admin access token | No |
| GET | `/api/admin/sessions/stats` | Get session statistics | Admin |
| POST | `/api/admin/sessions/cleanup` | Manual session cleanup | Admin |

### System Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/health` | Health check | No |
| GET | `/csrf-token` | Get CSRF token | No |

## Usage Examples

### Get CSRF Token
All non-GET `/api/*` routes require CSRF. Fetch a token first:

```javascript
const csrfRes = await fetch('/csrf-token', { credentials: 'include' });
const { csrfToken } = await csrfRes.json();
```

### Registration
```javascript
const response = await fetch('/api/users/register', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'x-xsrf-token': csrfToken,
  },
  credentials: 'include',
  body: JSON.stringify({
    username: 'johndoe',
    email: 'john@example.com',
    password: 'SecurePass123'
  })
});
```

### Login
```javascript
const response = await fetch('/api/users/login', {
  method: 'POST',
  headers: { 
    'Content-Type': 'application/json',
    'x-xsrf-token': csrfToken,
  },
  credentials: 'include',
  body: JSON.stringify({
    usernameOrEmail: 'john@example.com',
    password: 'SecurePass123'
  })
});
```

### Authenticated Request
```javascript
const response = await fetch('/api/users/session', {
  credentials: 'include',
  headers: { 'X-Request-ID': 'unique-request-id' }
});
```

## Development

### Available Scripts

- `npm run dev` - Start development server with hot reloading
- `npm run build` - Build TypeScript to JavaScript
- `npm start` - Start production server
- `npm test` - Run tests (Jest)

Some tests use a temporary MongoDB that `npm test` starts itself. The first run downloads it. To use an installed MongoDB instead, set `MONGOMS_SYSTEM_BINARY` to the path of `mongod`.

### Pull Request Checks

GitHub Actions (`.github/workflows/ci.yml`) builds the project, runs the tests and validates the OpenAPI files on every pull request and every push to `main`. A separate check runs `npm audit` and fails on high or critical vulnerabilities. Both also run every Monday, so newly published vulnerabilities show up between changes.

### TypeScript Configuration

The project uses strict TypeScript configuration with:
- **Target**: ES2022
- **Module**: Node16
- **Strict Mode**: Enabled
- **Source Maps**: Generated for debugging
- **Declaration Files**: Generated for library usage

### Logging

The application features comprehensive logging:

- **Debug Level**: Detailed authentication flows and session management
- **Request Tracking**: Each request gets a unique ID for tracing
- **Security Events**: Failed authentications and permission denials
- **Performance Metrics**: Operation duration tracking

Set `LOG_LEVEL=debug` for detailed logs during development.

### Database Schema

#### User Model
```typescript
{
  username: string (unique, required)
  email: string (unique, required)
  password: string (hashed, required)
  name?: string
  role: string (default: 'Student')
  emailVerification: {
    emailVerified: boolean
    verificationToken?: string
    verificationTokenExpires?: Date
  }
  emailChange?: {
    pendingEmail?: string
    token?: string
    tokenExpires?: Date
  }
  passwordChange?: {
    token?: string
    tokenExpires?: Date
  }
  preferences: {
    theme: 'light' | 'dark'
    email: {
      newsletter: boolean
      productUpdates: boolean
      securityAlerts: boolean
      motivational: boolean
    }
  }
  lastLoginAt?: Date
  passwordChangedAt: Date
  createdAt: Date
  updatedAt: Date
}
```

#### Session Model
Sessions are stored in a dedicated collection:

```typescript
{
  userId: ObjectId
  sessionId: string (uuid)
  refreshTokenHash: string
  expiresAt: Date
  isActive: boolean
  lastActivity: Date
  userAgent?: string
  ipAddress?: string
  createdAt: Date
  updatedAt: Date
}
```

## Security Considerations

### Token Management
- **Access Tokens**: 15-minute expiration
- **Refresh Tokens**: 7-day expiration with rotation
- **Session Limits**: Maximum 5 concurrent sessions per user

### Password Security
- **bcryptjs Hashing**: Secure password storage
- **Password Change Detection**: Invalidates all sessions when password changes

### Request Security
- **CSRF Protection**: Token-based CSRF protection for state-changing operations
- **CORS Configuration**: Configurable origins with credentials support
- **Login Rate Limiting**: Login returns `429` with code `TOO_MANY_ATTEMPTS`, a `retryAfter` value in seconds and a `Retry-After` header after too many failed logins within 15 minutes: 10 for one account from one IP address, 100 from one IP address, or 50 for one account from anywhere. User and admin login share the count, and successful logins don't use it up
  - A browser that has logged in to the account before holds a signed `loginDevice` cookie and gets its own 10 attempts, so failed logins made elsewhere can't lock the owner out there. While an account is over its limit, new devices have to wait
  - Counts are kept in memory, so they reset on restart and each server process has its own. With several instances, give `src/middleware/login-rate-limit.ts` a shared [`express-rate-limit` store](https://express-rate-limit.mintlify.app/reference/stores)
- **Email Rate Limiting**: `/register`, `/resend-verification`, `/request-password-change` and `/change-email` give the same `429` answer after 5 requests for one email address within an hour. The first three also allow 100 from one IP address, and `/change-email` allows 5 from one account. Each route has its own count, and rejected requests don't use it up
  - `/resend-verification` and `/request-password-change` count requests for unknown accounts too, so the `429` does not reveal whether an account exists
  - Registration and email change count `me+tag@example.com` as `me@example.com`, and ignore dots in Gmail addresses
  - When all visitors share one IP address (see below), the 100 is a total for the whole site. Set `TRUST_PROXY` if you can, or raise `EMAIL_RATE_LIMIT_IP_MAX`
  - These counts are kept in memory too, in `src/middleware/email-rate-limit.ts`
- **Account Privacy**: Login gives the same answer for an unknown account and a wrong password (`401`, code `INVALID_CREDENTIALS`). `/resend-verification` and `/request-password-change` answer `200` for every well-formed email, so a mail failure only shows in the logs. Registration and email change still say when a username or email is taken
- **Server Errors**: Unexpected errors return `500` with `Internal Server Error` and code `INTERNAL_ERROR`. The cause is only logged, under the response's `x-request-id`
- **Input Types**: Body fields that must be text are rejected with `400` and code `INVALID_FIELD_TYPE` when they are anything else. Add `requireStrings(...)` to new routes that read text from the body

### Client IP addresses
Login and email limits and session records use the client's IP address. By default that is the address that connected to the API, so behind a proxy, or a frontend server that forwards requests, all clients share one address.

`TRUST_PROXY` makes the API read the address from the `X-Forwarded-For` header instead. A client can send that header itself, so set `TRUST_PROXY` only when both of these are true:

1. Clients can't reach the API directly, only through your proxies.
2. The proxy that faces the internet overwrites `X-Forwarded-For` with the address that connected to it, or appends that address. Passing on the client's own header is not enough. This includes a frontend server, such as a CMS, that faces the internet and forwards requests to the API.

Set it to the number of entries at the end of the header that your proxies write. For one internet-facing server that overwrites the header, that is `1`.

### Data Protection
- **Sensitive Data Exclusion**: Passwords and tokens never logged
- **Request Tracking**: Non-sensitive request metadata for debugging
- **Session Cleanup**: Automatic removal of expired sessions

## Monitoring

### Log Analysis
```bash
# Monitor failed authentications
grep "Invalid token\|Token expired" logs/combined.log

# Check session activity
grep "Session found and validated" logs/combined.log

# Monitor role permission denials
grep "Insufficient permissions" logs/combined.log
```

### Health Monitoring
```bash
# Check application health
curl http://localhost:4000/health
```

### Session Statistics (Admin)
```bash
# Admin endpoints are also cookie-authenticated.
# Use a browser/Postman (cookie jar) or a client that supports cookies + CSRF.
# Endpoint: GET http://localhost:4000/api/admin/sessions/stats
```

## Production Deployment

### Environment Preparation
1. **Secure Secrets**: Use strong, unique secrets for JWT tokens
2. **Database Security**: Configure MongoDB with authentication
3. **HTTPS**: Enable HTTPS for all communications
4. **Log Rotation**: Implement log rotation to manage disk space
5. **Process Management**: Use PM2 or similar for process management

### Recommended Production Settings
```env
NODE_ENV=production
LOG_LEVEL=warn
CORS_ORIGIN=https://yourdomain.com
COOKIE_SAME_SITE=strict
COOKIE_SECURE=true
# Only to share cookies across subdomains
# COOKIE_DOMAIN=.yourdomain.com
```

### Docker Support
Consider adding Dockerfile for containerized deployment:
```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY dist ./dist
EXPOSE 4000
CMD ["node", "dist/index.js"]
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-feature`)
3. Commit changes (`git commit -am 'Add new feature'`)
4. Push to branch (`git push origin feature/new-feature`)
5. Create Pull Request

### Development Guidelines
- Follow TypeScript strict mode requirements
- Add comprehensive logging for new features
- Include error handling for all operations
- Update documentation for API changes
- Maintain backward compatibility when possible

## License

ISC License - see package.json for details

## Author

MEK

## Support

For detailed information on specific features:
- [Session Management Documentation](./SESSION_MANAGEMENT.md)

For issues and questions, please open an issue in the repository.