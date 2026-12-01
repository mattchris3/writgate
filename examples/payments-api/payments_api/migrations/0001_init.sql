-- Charges and refunds. Money is bigint minor units.
--
-- `seq` orders lists newest first and backs the `starting_after` cursor:
-- ids are random and created_at can repeat, so neither sorts reliably.
-- A refund's `succeeded` state is derived on read (pending and settles_at
-- has passed); only `cancelled` is ever written after insert.

CREATE TABLE charges (
    seq             bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    id              text PRIMARY KEY,
    amount          bigint NOT NULL CHECK (amount > 0),
    currency        char(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    customer_id     text NOT NULL,
    description     text,
    status          text NOT NULL CHECK (status IN ('succeeded', 'failed')),
    failure_reason  text,
    idempotency_key text NOT NULL,
    created_at      timestamptz NOT NULL
);

CREATE INDEX charges_customer_seq ON charges (customer_id, seq DESC);
CREATE INDEX charges_idempotency_key ON charges (idempotency_key);

CREATE TABLE refunds (
    seq             bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    id              text PRIMARY KEY,
    charge_id       text NOT NULL REFERENCES charges (id),
    amount          bigint NOT NULL CHECK (amount > 0),
    currency        char(3) NOT NULL,
    reason          text CHECK (reason IN ('duplicate', 'fraudulent', 'requested_by_customer')),
    status          text NOT NULL CHECK (status IN ('pending', 'succeeded', 'cancelled')),
    idempotency_key text NOT NULL,
    created_at      timestamptz NOT NULL,
    settles_at      timestamptz NOT NULL,
    -- Backstop for a crash between the Postgres insert and the Redis replay
    -- record: a retry with the same key fails instead of refunding twice.
    CONSTRAINT refunds_charge_idempotency_key UNIQUE (charge_id, idempotency_key)
);

CREATE INDEX refunds_charge_seq ON refunds (charge_id, seq DESC);
