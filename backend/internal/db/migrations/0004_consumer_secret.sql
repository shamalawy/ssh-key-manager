-- Move HTTP consumer tokens out of plaintext consumers.config JSONB into
-- envelope-encrypted columns alongside the other vault-sealed secrets.
ALTER TABLE consumers
    ADD COLUMN IF NOT EXISTS kek_version INT,
    ADD COLUMN IF NOT EXISTS wrapped_dek BYTEA,
    ADD COLUMN IF NOT EXISTS ciphertext  BYTEA;
