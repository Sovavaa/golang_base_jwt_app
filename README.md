# 🩺 Medods Auth Service

---

## Tech Stack

- **Go (Golang)**
- **PostgreSQL**
- **JWT (JSON Web Tokens)**
- **Docker & Docker Compose**
- **bcrypt for secure hashing**
- **Webhook notifications**

---

## Project Structure

```
Golang-jwt-auth-app/
├── internal/
│   ├── config/         # Configuration loading
│   ├── models/         # Models
│   ├── repository/     # Postgres repository
│   ├── service/        # Business logic
│   ├── utils/          # JWT, bcrypt, refresh token utilties
├── migrations/         # SQL migrations
├── docker-compose.ym
├── Dockerfile
└── main.go             # Entry point
```

---

## Project starting

### Step: 1

Create `.env` file on root directory with you data

```env
POSTGRES_USER=postgres
POSTGRES_PASSWORD=yourpassword
POSTGRES_DB=medtest_db
JWT_SECRET=your_jwt_secret
WEBHOOK_URL=https://your.webhook.url/endpoint
```

---

### Step: 2

Write command above for completing docker containers

```docker.cli
docker-compose -f docker-compose.yml up -d
```

###### *remember that migrations will start automatically

---


## Webhook notification

Webhook notification in case when `IP` address in database ( after `Login` method ) don't match with `IP` in `Refresh` method will looks like:

```json
{
  "user_id": "uuid",
  "old_ip": "192.168.0.1",
  "new_ip": "203.0.113.5",
  "timestamp": "2025-05-19T12:00:00Z"
}
```