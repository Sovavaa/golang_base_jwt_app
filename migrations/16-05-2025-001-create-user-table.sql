CREATE TABLE users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL,
    password TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL
);

INSERT INTO users (id, email, password, created_at, updated_at)
VALUES (
           'e0f9d2c4-1df7-4f2b-95fb-2c4dd5e84123',
           'test@example.com',
           'hashed_password_here',
           CURRENT_TIMESTAMP,
           CURRENT_TIMESTAMP
);